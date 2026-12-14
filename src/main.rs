#![windows_subsystem = "windows"]

use windows_sys::Win32::UI::Input::KeyboardAndMouse::*;

use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{BufRead, BufReader};
use std::mem::zeroed;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::ptr::{null, null_mut};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::Graphics::Gdi::*;
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Controls::Dialogs::*;
use windows_sys::Win32::UI::Controls::*;
use windows_sys::Win32::UI::Shell::*;
use windows_sys::Win32::UI::WindowsAndMessaging::*;

const COMMANDS_FILE: &str = "commands.json";
const SETTINGS_FILE: &str = "settings.json";
const EXE_PATH: &str = "warpscout.exe";

const IDC_LIST: usize = 1001;
const IDC_MANUAL_EDIT: usize = 1002;
const IDC_MANUAL_RUN: usize = 1003;
const IDC_RUN_SELECTED: usize = 1004;
const IDC_RELEASES: usize = 1005;
const IDC_PROXY_BTN: usize = 1006;
const IDC_LOG_EDIT: usize = 1007;
const IDC_REPORT_BTN: usize = 1008;
const IDC_FOLDER_BTN: usize = 1009;
const IDC_CLEAR_BTN: usize = 1010;
const IDC_ADD_BTN: usize = 1011;
const IDC_DEL_BTN: usize = 1012;

const TIMER_POLL: usize = 1;
const CREATE_NO_WINDOW: u32 = 0x08000000;

#[derive(Serialize, Deserialize, Clone)]
struct CommandItem {
    #[serde(rename = "Name")]
    name: String,
    #[serde(rename = "Desc")]
    desc: String,
    #[serde(rename = "Param")]
    param: String,
}

#[derive(Serialize, Deserialize, Default)]
struct SettingsData {
    #[serde(default)]
    last_config: String,
}

fn default_commands() -> Vec<CommandItem> {
    vec![
        CommandItem { name: "Регистрация".into(), desc: "Регистрация в системе".into(), param: "register".into() },
        CommandItem { name: "Сканер AWG".into(), desc: "Сканирование с протоколом AWG".into(), param: "scan -p awg".into() },
        CommandItem { name: "Сканер QUIC".into(), desc: "Сканирование с протоколом QUIC".into(), param: "scan -p awg -gen-i1 quic".into() },
        CommandItem { name: "Сканер AWG (исключая DME)".into(), desc: "Найти все эндпоинты кроме узла DME".into(), param: "scan -p awg -exclude-node DME".into() },
        CommandItem { name: "Сканер AWG (открытые порты, искл. DME)".into(), desc: "Сканирование с проверкой открытых портов, исключая DME".into(), param: "scan -p awg -sweep-ports open -exclude-node DME".into() },
        CommandItem { name: "Поиск SNI для MASQUE".into(), desc: "find-sni -p masque-h2".into(), param: "find-sni -p masque-h2".into() },
        CommandItem { name: "Поиск SNI для MASQUE (HTTP/3)".into(), desc: "find-sni -p masque".into(), param: "find-sni -p masque".into() },
        CommandItem { name: "Сканер MASQUE".into(), desc: "masque-h2 -masque-sni".into(), param: "scan -p masque-h2 -masque-sni 4pda.to".into() },
    ]
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

unsafe fn get_win_text(hwnd: HWND) -> String {
    let len = GetWindowTextLengthW(hwnd);
    if len <= 0 {
        return String::new();
    }
    let mut buf = vec![0u16; (len + 1) as usize];
    let read = GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32);
    String::from_utf16_lossy(&buf[..read.max(0) as usize])
}

unsafe fn set_win_text(hwnd: HWND, text: &str) {
    SetWindowTextW(hwnd, wide(text).as_ptr());
}

unsafe fn append_log_text(edit: HWND, text: &str) {
    let normalized = text.replace("\r\n", "\n").replace('\n', "\r\n");
    let len = GetWindowTextLengthW(edit);
    SendMessageW(edit, EM_SETSEL, len as usize, len as isize);
    SendMessageW(edit, EM_REPLACESEL, 0, wide(&normalized).as_ptr() as isize);
    SendMessageW(edit, WM_VSCROLL, SB_BOTTOM as usize, 0);
}

struct AppState {
    commands: Vec<CommandItem>,
    list_hwnd: HWND,
    manual_edit: HWND,
    run_sel_btn: HWND,
    log_edit: HWND,
    bg_brush: HBRUSH,
    input_brush: HBRUSH,
    log_brush: HBRUSH,
    ui_font: HFONT,
    mono_font: HFONT,
    rx: Option<Receiver<String>>,
    running: bool,
}

impl AppState {
    unsafe fn load_commands(&mut self) {
        if Path::new(COMMANDS_FILE).exists() {
            if let Ok(content) = fs::read_to_string(COMMANDS_FILE) {
                if let Ok(parsed) = serde_json::from_str::<Vec<CommandItem>>(&content) {
                    self.commands = parsed;
                } else {
                    self.commands = default_commands();
                }
            } else {
                self.commands = default_commands();
            }
        } else {
            self.commands = default_commands();
            self.save_commands();
        }
        self.refresh_list();
    }

    fn save_commands(&self) {
        if let Ok(json) = serde_json::to_string_pretty(&self.commands) {
            let _ = fs::write(COMMANDS_FILE, json);
        }
    }

    unsafe fn refresh_list(&self) {
        SendMessageW(self.list_hwnd, LB_RESETCONTENT, 0, 0);
        for item in &self.commands {
            let label = format!("• {}", item.name);
            SendMessageW(self.list_hwnd, LB_ADDSTRING, 0, wide(&label).as_ptr() as isize);
        }
    }

    unsafe fn start_process(&mut self, hwnd: HWND, params: &str) {
        if self.running {
            MessageBoxW(hwnd, wide("Процесс уже выполняется.").as_ptr(), wide("Warpscout").as_ptr(), MB_ICONWARNING | MB_OK);
            return;
        }
        if !Path::new(EXE_PATH).exists() {
            MessageBoxW(
                hwnd,
                wide(&format!("Файл {EXE_PATH} не найден в текущей папке!")).as_ptr(),
                wide("Ошибка").as_ptr(),
                MB_ICONERROR | MB_OK,
            );
            return;
        }

        self.running = true;
        EnableWindow(self.run_sel_btn, 0);
        set_win_text(self.log_edit, "");
        append_log_text(self.log_edit, &format!("[INFO] Запуск: {params}...\nДождитесь окончания процесса.\n\n"));

        let args: Vec<String> = params.split_whitespace().map(str::to_string).collect();
        let (tx, rx) = mpsc::channel::<String>();
        self.rx = Some(rx);

        SetTimer(hwnd, TIMER_POLL, 60, None);

        thread::spawn(move || {
            let mut cmd = Command::new(EXE_PATH);
            cmd.args(&args)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .creation_flags(CREATE_NO_WINDOW);

            match cmd.spawn() {
                Ok(mut child) => {
                    let tx_err = tx.clone();
                    let err_handle = child.stderr.take().map(|stderr| {
                        thread::spawn(move || {
                            let reader = BufReader::new(stderr);
                            for line in reader.lines().map_while(Result::ok) {
                                let _ = tx_err.send(format!("{line}\n"));
                            }
                        })
                    });

                    if let Some(stdout) = child.stdout.take() {
                        let reader = BufReader::new(stdout);
                        for line in reader.lines().map_while(Result::ok) {
                            let _ = tx.send(format!("{line}\n"));
                        }
                    }

                    if let Some(h) = err_handle {
                        let _ = h.join();
                    }
                    let _ = child.wait();
                }
                Err(e) => {
                    let _ = tx.send(format!("[ОШИБКА] {e}\n"));
                }
            }
            let _ = tx.send("__DONE__".to_string());
        });
    }

    unsafe fn poll_output(&mut self, hwnd: HWND) {
        let mut finished = false;
        if let Some(rx) = &self.rx {
            while let Ok(msg) = rx.try_recv() {
                if msg == "__DONE__" {
                    finished = true;
                    break;
                }
                append_log_text(self.log_edit, &msg);
            }
        }
        if finished {
            KillTimer(hwnd, TIMER_POLL);
            self.rx = None;
            self.running = false;
            append_log_text(self.log_edit, "\n[OK] Процесс завершен!\n");
            let sel = SendMessageW(self.list_hwnd, LB_GETCURSEL, 0, 0);
            EnableWindow(self.run_sel_btn, if sel >= 0 { 1 } else { 0 });
        }
    }
}

fn find_latest_report() -> Option<PathBuf> {
    let entries = fs::read_dir(".").ok()?;
    let mut best: Option<(SystemTime, PathBuf)> = None;
    for entry in entries.flatten() {
        let path = entry.path();
        if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
            if name.starts_with("warpscout-report-") && name.ends_with(".txt") {
                if let Ok(meta) = entry.metadata() {
                    if let Ok(modified) = meta.modified() {
                        match &best {
                            Some((t, _)) if *t >= modified => {}
                            _ => best = Some((modified, path)),
                        }
                    }
                }
            }
        }
    }
    best.map(|(_, p)| p)
}

fn load_last_config() -> String {
    fs::read_to_string(SETTINGS_FILE)
        .ok()
        .and_then(|s| serde_json::from_str::<SettingsData>(&s).ok())
        .map(|d| d.last_config)
        .unwrap_or_default()
}

fn save_last_config(path: &str) {
    let data = SettingsData { last_config: path.to_string() };
    if let Ok(json) = serde_json::to_string_pretty(&data) {
        let _ = fs::write(SETTINGS_FILE, json);
    }
}

fn extract_robot_addr(line: &str) -> Option<String> {
    let marker = "- name: \"[🤖] ";
    let idx = line.find(marker)?;
    let rest = &line[idx + marker.len()..];
    let end = rest.find('"')?;
    Some(rest[..end].trim().to_string())
}

unsafe fn update_proxies_logic(
    log_edit: HWND,
    report_file: &str,
    config_file: &str,
    clean_mode: bool,
    append_mode: bool,
) {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let backup_file = format!("{config_file}.backup-{stamp}");

    if !Path::new(report_file).exists() || !Path::new(config_file).exists() {
        append_log_text(log_edit, "[ОШИБКА] Один из файлов не найден для обновления прокси!\n");
        return;
    }

    let report_content = match fs::read_to_string(report_file) {
        Ok(c) => c,
        Err(e) => {
            append_log_text(log_edit, &format!("[ОШИБКА] Не удалось прочитать отчет: {e}\n"));
            return;
        }
    };

    let mut addresses: Vec<String> = Vec::new();
    for line in report_content.lines() {
        let trimmed = line.trim();
        let token = trimmed.split_whitespace().next().unwrap_or(trimmed);
        if let Some((ip, port)) = token.split_once(':') {
            let octets: Vec<&str> = ip.split('.').collect();
            if octets.len() == 4
                && octets.iter().all(|o| !o.is_empty() && o.chars().all(|c| c.is_ascii_digit()))
                && !port.is_empty()
                && port.chars().all(|c| c.is_ascii_digit())
            {
                addresses.push(token.to_string());
            }
        }
    }

    if addresses.is_empty() {
        append_log_text(log_edit, "[ОШИБКА] В отчете не найдено IP:PORT адресов!\n");
        return;
    }

    let config_content = match fs::read_to_string(config_file) {
        Ok(c) => c,
        Err(e) => {
            append_log_text(log_edit, &format!("[ОШИБКА] Не удалось прочитать конфиг: {e}\n"));
            return;
        }
    };

    if let Err(e) = fs::copy(config_file, &backup_file) {
        append_log_text(log_edit, &format!("[ОШИБКА] Не удалось создать бэкап: {e}\n"));
        return;
    }

    let result: Result<usize, String> = (|| {
        let config_lines: Vec<&str> = config_content.lines().collect();

        let mut indent_level = 2usize;
        for line in &config_lines {
            if line.trim_start().starts_with("- name:") {
                indent_level = line.len() - line.trim_start().len();
                break;
            }
        }
        let indent_spaces = " ".repeat(indent_level);
        let property_spaces = " ".repeat(indent_level + 2);

        let mut existing_proxies: Vec<String> = Vec::new();
        for line in &config_lines {
            if let Some(addr) = extract_robot_addr(line) {
                existing_proxies.push(addr);
            }
        }

        let new_addresses: Vec<String> = if clean_mode || !append_mode {
            addresses.clone()
        } else {
            addresses
                .iter()
                .filter(|addr| !existing_proxies.contains(addr))
                .cloned()
                .collect()
        };

        if new_addresses.is_empty() && !clean_mode {
            return Ok(0);
        }

        let mut filtered_lines: Vec<String> = Vec::new();
        let mut i = 0usize;
        while i < config_lines.len() {
            let line = config_lines[i];
            if let Some(addr) = extract_robot_addr(line) {
                let should_remove = clean_mode || addresses.contains(&addr);
                if should_remove {
                    i += 1;
                    while i < config_lines.len() {
                        let next_l = config_lines[i];
                        let trimmed = next_l.trim_start();
                        if trimmed.starts_with("- name:")
                            || next_l.starts_with("proxy-groups:")
                            || next_l.starts_with("proxies:")
                        {
                            break;
                        }
                        i += 1;
                    }
                    continue;
                }
            }
            filtered_lines.push(line.to_string());
            i += 1;
        }

        let mut block = Vec::new();
        block.push(format!("{indent_spaces}  # ── 🤖 НОВЫЕ РОБОТЫ ИЗ WARPSCOUT ──"));
        for addr in &new_addresses {
            let (ip, port) = addr.split_once(':').ok_or_else(|| "Неверный формат IP:PORT".to_string())?;
            block.push(format!("{indent_spaces}- name: \"[🤖] {addr}\""));
            block.push(format!("{property_spaces}<<: *warp-common"));
            block.push(format!("{property_spaces}server: {ip}"));
            block.push(format!("{property_spaces}port: {port}"));
        }

        let mut insert_idx = filtered_lines
            .iter()
            .position(|l| extract_robot_addr(l).is_some())
            .unwrap_or(usize::MAX);

        if insert_idx == usize::MAX {
            insert_idx = filtered_lines
                .iter()
                .position(|l| l.contains("# === END WARP PROXIES ===") || l.starts_with("proxy-groups:"))
                .unwrap_or(filtered_lines.len());
        }

        let mut out: Vec<String> = Vec::new();
        out.extend(filtered_lines[..insert_idx].iter().cloned());
        out.extend(block);
        out.push(String::new());
        out.extend(filtered_lines[insert_idx..].iter().cloned());

        let mut final_text = out.join("\n");
        if config_content.ends_with('\n') {
            final_text.push('\n');
        }

        fs::write(config_file, final_text).map_err(|e| e.to_string())?;
        Ok(new_addresses.len())
    })();

    match result {
        Ok(0) => {
            let _ = fs::remove_file(&backup_file);
            append_log_text(log_edit, "[OK] Нет новых адресов для добавления в конфиг.\n");
        }
        Ok(count) => {
            let bname = Path::new(&backup_file)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(&backup_file);
            append_log_text(
                log_edit,
                &format!("[OK] Конфиг успешно обновлен! Добавлено прокси: {count}\nБэкап сохранен: {bname}\n"),
            );
        }
        Err(e) => {
            if Path::new(&backup_file).exists() {
                let _ = fs::copy(&backup_file, config_file);
                append_log_text(log_edit, &format!("[ОТКАТ] Конфиг восстановлен из бэкапа из-за ошибки: {e}\n"));
            } else {
                append_log_text(log_edit, &format!("[ОШИБКА] Не удалось обновить прокси: {e}\n"));
            }
        }
    }
}

unsafe fn open_file_dialog(owner: HWND, title: &str, filter: &str) -> Option<String> {
    let mut buf = vec![0u16; 1024];
    let wtitle = wide(title);
    let wfilter = wide(filter);
    let mut ofn: OPENFILENAMEW = zeroed();
    ofn.lStructSize = std::mem::size_of::<OPENFILENAMEW>() as u32;
    ofn.hwndOwner = owner;
    ofn.lpstrFilter = wfilter.as_ptr();
    ofn.lpstrFile = buf.as_mut_ptr();
    ofn.nMaxFile = buf.len() as u32;
    ofn.lpstrTitle = wtitle.as_ptr();
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;

    if GetOpenFileNameW(&mut ofn) != 0 {
        let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        Some(String::from_utf16_lossy(&buf[..end]))
    } else {
        None
    }
}

unsafe fn create_ctl(
    parent: HWND,
    class: &str,
    text: &str,
    style: u32,
    ex_style: u32,
    id: usize,
    rect: [i32; 4],
    font: HFONT,
) -> HWND {
    let hwnd = CreateWindowExW(
        ex_style,
        wide(class).as_ptr(),
        wide(text).as_ptr(),
        WS_CHILD | WS_VISIBLE | style,
        rect[0],
        rect[1],
        rect[2],
        rect[3],
        parent,
        id as HMENU,
        GetModuleHandleW(null()),
        null(),
    );
    if !font.is_null() {
        SendMessageW(hwnd, WM_SETFONT, font as usize, 1);
    }
    hwnd
}

unsafe extern "system" fn add_cmd_proc(hwnd: HWND, msg: u32, w: WPARAM, l: LPARAM) -> LRESULT {
    const ID_NAME: usize = 2001;
    const ID_PARAM: usize = 2002;
    const ID_DESC: usize = 2003;
    const ID_SAVE: usize = 2004;

    match msg {
        WM_CREATE => {
            let cs = &*(l as *const CREATESTRUCTW);
            let main_hwnd = cs.lpCreateParams as HWND;
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, main_hwnd as isize);

            let state = &*(GetWindowLongPtrW(main_hwnd, 0) as *const AppState);
            create_ctl(hwnd, "STATIC", "Название:", 0, 0, 0, [14, 12, 340, 20], state.ui_font);
            create_ctl(hwnd, "EDIT", "", ES_AUTOHSCROLL as u32, WS_EX_CLIENTEDGE, ID_NAME, [14, 34, 340, 26], state.ui_font);
            create_ctl(hwnd, "STATIC", "Параметры:", 0, 0, 0, [14, 68, 340, 20], state.ui_font);
            create_ctl(hwnd, "EDIT", "", ES_AUTOHSCROLL as u32, WS_EX_CLIENTEDGE, ID_PARAM, [14, 90, 340, 26], state.ui_font);
            create_ctl(hwnd, "STATIC", "Описание:", 0, 0, 0, [14, 124, 340, 20], state.ui_font);
            create_ctl(hwnd, "EDIT", "", ES_AUTOHSCROLL as u32, WS_EX_CLIENTEDGE, ID_DESC, [14, 146, 340, 26], state.ui_font);
            create_ctl(hwnd, "BUTTON", "Сохранить", BS_PUSHBUTTON as u32, 0, ID_SAVE, [14, 186, 340, 34], state.ui_font);
        }
        WM_COMMAND => {
            if (w & 0xffff) as usize == ID_SAVE {
                let main_hwnd = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as HWND;
                let state = &mut *(GetWindowLongPtrW(main_hwnd, 0) as *mut AppState);
                let name = get_win_text(GetDlgItem(hwnd, ID_NAME as i32)).trim().to_string();
                let param = get_win_text(GetDlgItem(hwnd, ID_PARAM as i32)).trim().to_string();
                let desc_raw = get_win_text(GetDlgItem(hwnd, ID_DESC as i32)).trim().to_string();
                if !name.is_empty() && !param.is_empty() {
                    let desc = if desc_raw.is_empty() { param.clone() } else { desc_raw };
                    state.commands.push(CommandItem { name, param, desc });
                    state.save_commands();
                    state.refresh_list();
                    DestroyWindow(hwnd);
                }
            }
        }
        WM_CTLCOLORSTATIC | WM_CTLCOLOREDIT => {
            let main_hwnd = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as HWND;
            if !main_hwnd.is_null() {
                let state = &*(GetWindowLongPtrW(main_hwnd, 0) as *const AppState);
                SetBkColor(w as HDC, 0x241e1e);
                SetTextColor(w as HDC, 0xc0b2ab);
                return state.input_brush as isize;
            }
        }
        WM_CLOSE => {
            DestroyWindow(hwnd);
        }
        _ => return DefWindowProcW(hwnd, msg, w, l),
    }
    0
}

unsafe extern "system" fn proxy_dlg_proc(hwnd: HWND, msg: u32, w: WPARAM, l: LPARAM) -> LRESULT {
    const ID_REP_EDIT: usize = 3001;
    const ID_REP_BROWSE: usize = 3002;
    const ID_CFG_EDIT: usize = 3003;
    const ID_CFG_BROWSE: usize = 3004;
    const ID_CHK_CLEAN: usize = 3005;
    const ID_CHK_APPEND: usize = 3006;
    const ID_EXEC: usize = 3007;

    match msg {
        WM_CREATE => {
            let cs = &*(l as *const CREATESTRUCTW);
            let main_hwnd = cs.lpCreateParams as HWND;
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, main_hwnd as isize);

            let state = &*(GetWindowLongPtrW(main_hwnd, 0) as *const AppState);
            let latest_rep = find_latest_report()
                .and_then(|p| p.to_str().map(str::to_string))
                .unwrap_or_default();
            let last_cfg = load_last_config();

            create_ctl(hwnd, "STATIC", "Файл отчета Warpscout:", 0, 0, 0, [16, 14, 510, 20], state.ui_font);
            create_ctl(hwnd, "EDIT", &latest_rep, ES_AUTOHSCROLL as u32, WS_EX_CLIENTEDGE, ID_REP_EDIT, [16, 38, 460, 26], state.ui_font);
            create_ctl(hwnd, "BUTTON", "...", BS_PUSHBUTTON as u32, 0, ID_REP_BROWSE, [484, 38, 42, 26], state.ui_font);

            create_ctl(hwnd, "STATIC", "Конфигурационный файл (YAML):", 0, 0, 0, [16, 76, 510, 20], state.ui_font);
            create_ctl(hwnd, "EDIT", &last_cfg, ES_AUTOHSCROLL as u32, WS_EX_CLIENTEDGE, ID_CFG_EDIT, [16, 100, 460, 26], state.ui_font);
            create_ctl(hwnd, "BUTTON", "...", BS_PUSHBUTTON as u32, 0, ID_CFG_BROWSE, [484, 100, 42, 26], state.ui_font);

            create_ctl(hwnd, "BUTTON", "Чистый режим (удалить старые и пересоздать)", BS_AUTOCHECKBOX as u32, 0, ID_CHK_CLEAN, [16, 142, 510, 24], state.ui_font);
            create_ctl(hwnd, "BUTTON", "Добавочный режим (только новые)", BS_AUTOCHECKBOX as u32, 0, ID_CHK_APPEND, [16, 172, 510, 24], state.ui_font);
            create_ctl(hwnd, "BUTTON", "Выполнить обновление", BS_PUSHBUTTON as u32, 0, ID_EXEC, [16, 214, 510, 38], state.ui_font);
        }
        WM_COMMAND => {
            let main_hwnd = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as HWND;
            match (w & 0xffff) as usize {
                ID_REP_BROWSE => {
                    if let Some(path) = open_file_dialog(hwnd, "Выберите отчет", "Text Files (*.txt)\0*.txt\0All Files (*.*)\0*.*\0") {
                        set_win_text(GetDlgItem(hwnd, ID_REP_EDIT as i32), &path);
                    }
                }
                ID_CFG_BROWSE => {
                    if let Some(path) = open_file_dialog(hwnd, "Выберите конфиг", "YAML Files (*.yaml;*.yml)\0*.yaml;*.yml\0All Files (*.*)\0*.*\0") {
                        set_win_text(GetDlgItem(hwnd, ID_CFG_EDIT as i32), &path);
                    }
                }
                ID_EXEC => {
                    let rep = get_win_text(GetDlgItem(hwnd, ID_REP_EDIT as i32)).trim().to_string();
                    let cfg = get_win_text(GetDlgItem(hwnd, ID_CFG_EDIT as i32)).trim().to_string();
                    if rep.is_empty() || cfg.is_empty() {
                        MessageBoxW(hwnd, wide("Укажите оба файла: отчет и конфигурацию!").as_ptr(), wide("Ошибка").as_ptr(), MB_ICONERROR | MB_OK);
                        return 0;
                    }
                    let clean = SendMessageW(GetDlgItem(hwnd, ID_CHK_CLEAN as i32), BM_GETCHECK, 0, 0) == BST_CHECKED as isize;
                    let append = SendMessageW(GetDlgItem(hwnd, ID_CHK_APPEND as i32), BM_GETCHECK, 0, 0) == BST_CHECKED as isize;
                    save_last_config(&cfg);
                    let state = &*(GetWindowLongPtrW(main_hwnd, 0) as *const AppState);
                    update_proxies_logic(state.log_edit, &rep, &cfg, clean, append);
                    DestroyWindow(hwnd);
                }
                _ => {}
            }
        }
        WM_CTLCOLORSTATIC | WM_CTLCOLOREDIT => {
            let main_hwnd = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as HWND;
            if !main_hwnd.is_null() {
                let state = &*(GetWindowLongPtrW(main_hwnd, 0) as *const AppState);
                SetBkColor(w as HDC, 0x241e1e);
                SetTextColor(w as HDC, 0xc0b2ab);
                return state.input_brush as isize;
            }
        }
        WM_CLOSE => {
            DestroyWindow(hwnd);
        }
        _ => return DefWindowProcW(hwnd, msg, w, l),
    }
    0
}

unsafe extern "system" fn main_wnd_proc(hwnd: HWND, msg: u32, w: WPARAM, l: LPARAM) -> LRESULT {
    match msg {
        WM_CREATE => {
            let state = Box::new(AppState {
                commands: Vec::new(),
                list_hwnd: null_mut(),
                manual_edit: null_mut(),
                run_sel_btn: null_mut(),
                log_edit: null_mut(),
                bg_brush: CreateSolidBrush(0x241e1e),
                input_brush: CreateSolidBrush(0x342c28),
                log_brush: CreateSolidBrush(0x1f1a18),
                ui_font: CreateFontW(-15, 0, 0, 0, FW_NORMAL as i32, 0, 0, 0, DEFAULT_CHARSET as u32, 0, 0, DEFAULT_QUALITY as u32, 0, wide("Segoe UI").as_ptr()),
                mono_font: CreateFontW(-14, 0, 0, 0, FW_NORMAL as i32, 0, 0, 0, DEFAULT_CHARSET as u32, 0, 0, DEFAULT_QUALITY as u32, 0, wide("Consolas").as_ptr()),
                rx: None,
                running: false,
            });
            let state_ptr = Box::into_raw(state);
            SetWindowLongPtrW(hwnd, 0, state_ptr as isize);
            let s = &mut *state_ptr;

            s.list_hwnd = create_ctl(
                hwnd,
                "LISTBOX",
                "",
                (LBS_NOTIFY as u32) | WS_VSCROLL,
                WS_EX_CLIENTEDGE,
                IDC_LIST,
                [12, 12, 706, 135],
                s.ui_font,
            );

            s.manual_edit = create_ctl(
                hwnd,
                "EDIT",
                "",
                ES_AUTOHSCROLL as u32,
                WS_EX_CLIENTEDGE,
                IDC_MANUAL_EDIT,
                [12, 156, 586, 28],
                s.ui_font,
            );
            create_ctl(hwnd, "BUTTON", "Выполнить", BS_PUSHBUTTON as u32, 0, IDC_MANUAL_RUN, [606, 156, 112, 28], s.ui_font);

            s.run_sel_btn = create_ctl(hwnd, "BUTTON", "Запуск выбранной", BS_PUSHBUTTON as u32, 0, IDC_RUN_SELECTED, [12, 194, 226, 30], s.ui_font);
            EnableWindow(s.run_sel_btn, 0);
            create_ctl(hwnd, "BUTTON", "Релизы GitHub", BS_PUSHBUTTON as u32, 0, IDC_RELEASES, [246, 194, 226, 30], s.ui_font);
            create_ctl(hwnd, "BUTTON", "Обновить прокси", BS_PUSHBUTTON as u32, 0, IDC_PROXY_BTN, [480, 194, 238, 30], s.ui_font);

            s.log_edit = create_ctl(
                hwnd,
                "EDIT",
                "",
                ((ES_MULTILINE | ES_AUTOVSCROLL | ES_READONLY) as u32) | WS_VSCROLL,
                WS_EX_CLIENTEDGE,
                IDC_LOG_EDIT,
                [12, 234, 706, 480],
                s.mono_font,
            );

            create_ctl(hwnd, "BUTTON", "Отчет", BS_PUSHBUTTON as u32, 0, IDC_REPORT_BTN, [12, 724, 132, 32], s.ui_font);
            create_ctl(hwnd, "BUTTON", "Папка", BS_PUSHBUTTON as u32, 0, IDC_FOLDER_BTN, [152, 724, 132, 32], s.ui_font);
            create_ctl(hwnd, "BUTTON", "Очистить", BS_PUSHBUTTON as u32, 0, IDC_CLEAR_BTN, [292, 724, 132, 32], s.ui_font);
            create_ctl(hwnd, "BUTTON", "Добавить", BS_PUSHBUTTON as u32, 0, IDC_ADD_BTN, [432, 724, 136, 32], s.ui_font);
            create_ctl(hwnd, "BUTTON", "Удалить", BS_PUSHBUTTON as u32, 0, IDC_DEL_BTN, [576, 724, 142, 32], s.ui_font);

            s.load_commands();
            if !Path::new(EXE_PATH).exists() {
                append_log_text(
                    s.log_edit,
                    &format!("[ВНИМАНИЕ] Файл '{EXE_PATH}' не найден в текущей папке!\nПоложите его сюда для нормальной работы сканера.\n"),
                );
            }
        }
        WM_TIMER => {
            if w == TIMER_POLL {
                let state_ptr = GetWindowLongPtrW(hwnd, 0) as *mut AppState;
                if !state_ptr.is_null() {
                    (*state_ptr).poll_output(hwnd);
                }
            }
        }
        WM_COMMAND => {
            let state_ptr = GetWindowLongPtrW(hwnd, 0) as *mut AppState;
            if state_ptr.is_null() {
                return 0;
            }
            let s = &mut *state_ptr;
            let id = (w & 0xffff) as usize;
            let code = (w >> 16) as u32;

            match id {
                IDC_LIST if code == LBN_SELCHANGE => {
                    let idx = SendMessageW(s.list_hwnd, LB_GETCURSEL, 0, 0) as isize;
                    if idx >= 0 && (idx as usize) < s.commands.len() {
                        let cmd = &s.commands[idx as usize];
                        if !s.running {
                            EnableWindow(s.run_sel_btn, 1);
                        }
                        set_win_text(s.log_edit, "");
                        append_log_text(
                            s.log_edit,
                            &format!("Выбрано: {}\nПараметры: {}\nОписание: {}", cmd.name, cmd.param, cmd.desc),
                        );
                        set_win_text(s.manual_edit, &cmd.param);
                    }
                }
                IDC_MANUAL_RUN => {
                    let params = get_win_text(s.manual_edit).trim().to_string();
                    if params.is_empty() {
                        MessageBoxW(hwnd, wide("Введите параметры команды!").as_ptr(), wide("Предупреждение").as_ptr(), MB_ICONWARNING | MB_OK);
                    } else {
                        s.start_process(hwnd, &params);
                    }
                }
                IDC_RUN_SELECTED => {
                    let idx = SendMessageW(s.list_hwnd, LB_GETCURSEL, 0, 0) as isize;
                    if idx >= 0 && (idx as usize) < s.commands.len() {
                        let params = s.commands[idx as usize].param.clone();
                        s.start_process(hwnd, &params);
                    }
                }
                IDC_RELEASES => {
                    ShellExecuteW(hwnd, wide("open").as_ptr(), wide("https://github.com/vernette/warpscout/releases").as_ptr(), null(), null(), SW_SHOWNORMAL);
                }
                IDC_PROXY_BTN => {
                    let cls = wide("WarpscoutProxyDlg");
                    let wc = WNDCLASSW {
                        lpfnWndProc: Some(proxy_dlg_proc),
                        hInstance: GetModuleHandleW(null()),
                        hCursor: LoadCursorW(null_mut(), IDC_ARROW),
                        hbrBackground: s.bg_brush,
                        lpszClassName: cls.as_ptr(),
                        ..zeroed()
                    };
                    RegisterClassW(&wc);
                    let dlg = CreateWindowExW(
                        WS_EX_DLGMODALFRAME,
                        cls.as_ptr(),
                        wide("Обновление прокси").as_ptr(),
                        WS_POPUP | WS_CAPTION | WS_SYSMENU | WS_VISIBLE,
                        320,
                        220,
                        550,
                        300,
                        hwnd,
                        null_mut(),
                        GetModuleHandleW(null()),
                        hwnd as *mut _,
                    );
                    EnableWindow(hwnd, 0);
                    let mut m: MSG = zeroed();
                    while IsWindow(dlg) != 0 && GetMessageW(&mut m, null_mut(), 0, 0) > 0 {
                        TranslateMessage(&m);
                        DispatchMessageW(&m);
                    }
                    EnableWindow(hwnd, 1);
                    SetActiveWindow(hwnd);
                }
                IDC_REPORT_BTN => {
                    if let Some(latest) = find_latest_report() {
                        append_log_text(s.log_edit, &format!("[OK] Открытие отчета: {}\n", latest.display()));
                        ShellExecuteW(hwnd, wide("open").as_ptr(), wide("notepad.exe").as_ptr(), wide(&format!("\"{}\"", latest.display())).as_ptr(), null(), SW_SHOWNORMAL);
                    } else {
                        MessageBoxW(hwnd, wide("Отчеты не найдены! Сначала запустите сканирование.").as_ptr(), wide("Информация").as_ptr(), MB_ICONINFORMATION | MB_OK);
                    }
                }
                IDC_FOLDER_BTN => {
                    if let Ok(cwd) = std::env::current_dir() {
                        ShellExecuteW(hwnd, wide("open").as_ptr(), wide("explorer.exe").as_ptr(), wide(&format!("\"{}\"", cwd.display())).as_ptr(), null(), SW_SHOWNORMAL);
                    }
                }
                IDC_CLEAR_BTN => {
                    set_win_text(s.log_edit, "");
                }
                IDC_ADD_BTN => {
                    let cls = wide("WarpscoutAddCmdDlg");
                    let wc = WNDCLASSW {
                        lpfnWndProc: Some(add_cmd_proc),
                        hInstance: GetModuleHandleW(null()),
                        hCursor: LoadCursorW(null_mut(), IDC_ARROW),
                        hbrBackground: s.bg_brush,
                        lpszClassName: cls.as_ptr(),
                        ..zeroed()
                    };
                    RegisterClassW(&wc);
                    let dlg = CreateWindowExW(
                        WS_EX_DLGMODALFRAME,
                        cls.as_ptr(),
                        wide("Добавить команду").as_ptr(),
                        WS_POPUP | WS_CAPTION | WS_SYSMENU | WS_VISIBLE,
                        380,
                        240,
                        380,
                        270,
                        hwnd,
                        null_mut(),
                        GetModuleHandleW(null()),
                        hwnd as *mut _,
                    );
                    EnableWindow(hwnd, 0);
                    let mut m: MSG = zeroed();
                    while IsWindow(dlg) != 0 && GetMessageW(&mut m, null_mut(), 0, 0) > 0 {
                        TranslateMessage(&m);
                        DispatchMessageW(&m);
                    }
                    EnableWindow(hwnd, 1);
                    SetActiveWindow(hwnd);
                }
                IDC_DEL_BTN => {
                    let idx = SendMessageW(s.list_hwnd, LB_GETCURSEL, 0, 0) as isize;
                    if idx >= 0 && (idx as usize) < s.commands.len() {
                        let name = s.commands[idx as usize].name.clone();
                        let ans = MessageBoxW(
                            hwnd,
                            wide(&format!("Удалить команду '{name}'?")).as_ptr(),
                            wide("Удаление").as_ptr(),
                            MB_YESNO | MB_ICONQUESTION,
                        );
                        if ans == IDYES as i32 {
                            s.commands.remove(idx as usize);
                            s.save_commands();
                            s.refresh_list();
                            EnableWindow(s.run_sel_btn, 0);
                            set_win_text(s.log_edit, "");
                        }
                    }
                }
                _ => {}
            }
        }
        WM_CTLCOLORSTATIC => {
            let state_ptr = GetWindowLongPtrW(hwnd, 0) as *const AppState;
            if !state_ptr.is_null() {
                let s = &*state_ptr;
                if (l as HWND) == s.log_edit {
                    SetBkColor(w as HDC, 0x181a1f);
                    SetTextColor(w as HDC, 0x79c398);
                    return s.log_brush as isize;
                }
                SetBkColor(w as HDC, 0x241e1e);
                SetTextColor(w as HDC, 0xc0b2ab);
                return s.bg_brush as isize;
            }
        }
        WM_CTLCOLOREDIT | WM_CTLCOLORLISTBOX => {
            let state_ptr = GetWindowLongPtrW(hwnd, 0) as *const AppState;
            if !state_ptr.is_null() {
                let s = &*state_ptr;
                SetBkColor(w as HDC, 0x282c34);
                SetTextColor(w as HDC, 0xc0b2ab);
                return s.input_brush as isize;
            }
        }
        WM_DESTROY => {
            let state_ptr = GetWindowLongPtrW(hwnd, 0) as *mut AppState;
            if !state_ptr.is_null() {
                let s = Box::from_raw(state_ptr);
                DeleteObject(s.bg_brush);
                DeleteObject(s.input_brush);
                DeleteObject(s.log_brush);
                DeleteObject(s.ui_font);
                DeleteObject(s.mono_font);
            }
            PostQuitMessage(0);
        }
        _ => return DefWindowProcW(hwnd, msg, w, l),
    }
    0
}

fn main() {
    unsafe {
        let instance = GetModuleHandleW(null());
        let cls = wide("WarpscoutPanelWindow");
        let wc = WNDCLASSW {
            cbWndExtra: std::mem::size_of::<isize>() as i32,
            lpfnWndProc: Some(main_wnd_proc),
            hInstance: instance,
            hIcon: LoadIconW(instance, 1usize as _),
            hCursor: LoadCursorW(null_mut(), IDC_ARROW),
            hbrBackground: CreateSolidBrush(0x241e1e),
            lpszClassName: cls.as_ptr(),
            ..zeroed()
        };
        if RegisterClassW(&wc) == 0 {
            return;
        }

        let hwnd = CreateWindowExW(
            0,
            cls.as_ptr(),
            wide("Панель управления Warpscout").as_ptr(),
            WS_OVERLAPPEDWINDOW | WS_VISIBLE,
            (GetSystemMetrics(SM_CXSCREEN) - 735) / 2,
            (GetSystemMetrics(SM_CYSCREEN) - 810) / 2,
            735,
            810,
            null_mut(),
            null_mut(),
            instance,
            null(),
        );
        if hwnd.is_null() {
            return;
        }

        let mut msg: MSG = zeroed();
        while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
}
