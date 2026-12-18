#![windows_subsystem = "windows"]

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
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
use windows_sys::Win32::UI::Input::KeyboardAndMouse::*;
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
const IDC_DOWNLOAD_BTN: usize = 1013;
const IDC_PROTON_MERGE_BTN: usize = 1014;
const IDC_LOG_EDIT: usize = 1007;
const IDC_REPORT_BTN: usize = 1008;
const IDC_FOLDER_BTN: usize = 1009;
const IDC_CLEAR_BTN: usize = 1010;
const IDC_ADD_BTN: usize = 1011;
const IDC_DEL_BTN: usize = 1012;

const TIMER_POLL: usize = 1;
const CREATE_NO_WINDOW: u32 = 0x08000000;

// Цвета в формате Win32 COLORREF (0x00BBGGRR)
const COL_WINDOW_BG: u32 = 0x241e1e;
const COL_PANEL_BG: u32 = 0x342c28;
const COL_LOG_BG: u32 = 0x1f1a18;
const COL_BORDER: u32 = 0x52443e;
const COL_TEXT: u32 = 0xbfb2ab;
const COL_ACCENT_BLUE: u32 = 0xefaf61;
const COL_ACCENT_GOLD: u32 = 0x7bc0e5;
const COL_ACCENT_CYAN: u32 = 0xc2b656;
const COL_ACCENT_GREEN: u32 = 0x79c398;
const COL_ACCENT_RED: u32 = 0x756ce0;
const COL_BTN_DARK: u32 = 0x4b3f3a;
const COL_BTN_HOVER: u32 = 0x63524b;
const COL_DARK_INK: u32 = 0x241e1e;

const WARP_PROTON_BLOCK: &str = "\
# ===== ОБЩАЯ ЧАСТЬ ДЛЯ Proton =====  \n\
warp-proton: &warp-proton\n\
  type: wireguard  \n\
  ip: 10.2.0.2/32\n\
  ipv6: 2a07:b944::2:2/128\n\
  allowed-ips: ['0.0.0.0/0', '::/0']\n\
  udp: true\n\
  mtu: 1420\n\
  remote-dns-resolve: true\n\
  persistent-keepalive: 25\n\
  dns: [10.2.0.1, 2a07:b944::2:1]\n\
  amnezia-wg-option:\n\
    i1: <b 0xc400000001015c000040570b2e25e1a2fb2e1d5cf2bfdaeb0ca79c3255f6384628e6e6c22adb43440db63fa1d26ad16120d9cbdbf0dc2f7a8eb3525561b193c6b6a0ef44e8d118c3b04a3ae880c081a9b9e97321315915787938abd8b925506b830d>\n\n";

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

#[derive(Clone)]
struct FilterGroupCandidate {
    group_name: String,
    filter_line_indices: Vec<usize>,
    has_robot: bool,
}

struct FilterPickerContext {
    main_hwnd: HWND,
    config_file: String,
    candidates: Vec<FilterGroupCandidate>,
    chk_hwnds: Vec<HWND>,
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

fn download_and_extract_warpscout(tx: std::sync::mpsc::Sender<String>) {
    let ps_script = r#"
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$OutputEncoding = [System.Text.Encoding]::UTF8

$headers = @{ 'User-Agent' = 'Warpscout-GUI' }
$rel = Invoke-RestMethod -Uri 'https://api.github.com/repos/vernette/warpscout/releases/latest' -Headers $headers
$asset = $rel.assets | Where-Object {
    $_.name -match '(?i)(win|windows).*(amd64|x86_64|64)' -and $_.name -match '(?i)\.(zip|exe)$'
} | Select-Object -First 1

if (-not $asset) {
    throw "Не найден подходящий Windows-файл в последнем релизе ($($rel.tag_name))."
}

Write-Output "[INFO] Найден файл: $($asset.name) (релиз $($rel.tag_name))"
$workDir = (Get-Location).Path
$tmpFile = Join-Path $workDir "_warpscout_dl_tmp"

if ($asset.name -match '(?i)\.zip$') {
    $zipPath = "$tmpFile.zip"
    $extractDir = Join-Path $workDir "_warpscout_extract_tmp"
    if (Test-Path $zipPath) { Remove-Item $zipPath -Force }
    if (Test-Path $extractDir) { Remove-Item $extractDir -Recurse -Force }

    Write-Output "[INFO] Скачивание архива..."
    Invoke-WebRequest -Uri $asset.browser_download_url -OutFile $zipPath -Headers $headers

    Write-Output "[INFO] Распаковка..."
    Expand-Archive -Path $zipPath -DestinationPath $extractDir -Force

    $foundExe = Get-ChildItem -Path $extractDir -Filter "warpscout.exe" -Recurse | Select-Object -First 1
    if (-not $foundExe) {
        throw "В архиве не найден warpscout.exe."
    }
    Copy-Item -Path $foundExe.FullName -Destination (Join-Path $workDir "warpscout.exe") -Force
    Remove-Item $zipPath -Force -ErrorAction SilentlyContinue
    Remove-Item $extractDir -Recurse -Force -ErrorAction SilentlyContinue
} else {
    Write-Output "[INFO] Скачивание warpscout.exe..."
    Invoke-WebRequest -Uri $asset.browser_download_url -OutFile (Join-Path $workDir "warpscout.exe") -Headers $headers
}

Write-Output "[OK] warpscout.exe успешно скачан и готов к работе!"
"#;

    let mut cmd = Command::new("powershell.exe");
    cmd.args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", ps_script])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW);

    match cmd.spawn() {
        Ok(mut child) => {
            if let Some(stdout) = child.stdout.take() {
                let reader = BufReader::new(stdout);
                for line in reader.lines().map_while(Result::ok) {
                    let _ = tx.send(format!("{line}\n"));
                }
            }
            if let Some(stderr) = child.stderr.take() {
                let reader = BufReader::new(stderr);
                for line in reader.lines().map_while(Result::ok) {
                    let _ = tx.send(format!("[ОШИБКА] {line}\n"));
                }
            }
            let _ = child.wait();
        }
        Err(e) => {
            let _ = tx.send(format!("[ОШИБКА] Не удалось запустить PowerShell: {e}\n"));
        }
    }
}

struct AppState {
    commands: Vec<CommandItem>,
    list_hwnd: HWND,
    manual_edit: HWND,
    run_sel_btn: HWND,
    download_btn: HWND,
    log_edit: HWND,
    bg_brush: HBRUSH,
    panel_brush: HBRUSH,
    log_brush: HBRUSH,
    ui_font: HFONT,
    title_font: HFONT,
    btn_font: HFONT,
    mono_font: HFONT,
    rx: Option<Receiver<String>>,
    running: bool,
    downloading: bool,
    open_picker_after_proxy: Option<String>,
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

    unsafe fn start_download(&mut self, hwnd: HWND) {
        if self.downloading || self.running {
            MessageBoxW(
                hwnd,
                wide("Операция уже выполняется.").as_ptr(),
                wide("Warpscout").as_ptr(),
                MB_ICONWARNING | MB_OK,
            );
            return;
        }

        self.downloading = true;
        EnableWindow(self.download_btn, 0);
        InvalidateRect(self.download_btn, null(), 0);
        set_win_text(self.log_edit, "");
        append_log_text(self.log_edit, "[INFO] Проверка последнего релиза warpscout на GitHub...\n");

        let (tx, rx) = mpsc::channel::<String>();
        self.rx = Some(rx);
        SetTimer(hwnd, TIMER_POLL, 60, None);

        thread::spawn(move || {
            download_and_extract_warpscout(tx.clone());
            let _ = tx.send("__DONE__".to_string());
        });
    }

    unsafe fn start_process(&mut self, hwnd: HWND, params: &str) {
        if self.running || self.downloading {
            MessageBoxW(hwnd, wide("Процесс уже выполняется.").as_ptr(), wide("Warpscout").as_ptr(), MB_ICONWARNING | MB_OK);
            return;
        }
        if !Path::new(EXE_PATH).exists() {
            MessageBoxW(
                hwnd,
                wide(&format!("Файл {EXE_PATH} не найден в текущей папке! Нажмите «Скачать warpscout» или положите файл вручную.")).as_ptr(),
                wide("Ошибка").as_ptr(),
                MB_ICONERROR | MB_OK,
            );
            return;
        }

        self.running = true;
        EnableWindow(self.run_sel_btn, 0);
        InvalidateRect(self.run_sel_btn, null(), 0);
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
            let was_running = self.running;
            self.running = false;
            self.downloading = false;

            if was_running {
                append_log_text(self.log_edit, "\n[OK] Процесс завершен!\n");
            }
            let sel = SendMessageW(self.list_hwnd, LB_GETCURSEL, 0, 0);
            EnableWindow(self.run_sel_btn, if sel >= 0 { 1 } else { 0 });
            InvalidateRect(self.run_sel_btn, null(), 0);

            EnableWindow(self.download_btn, 1);
            InvalidateRect(self.download_btn, null(), 0);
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

fn extract_proton_entries(yaml_text: &str) -> Vec<(String, String, String, String, String)> {
    let mut entries = Vec::new();
    let mut in_proxies = false;
    let mut cur: Option<(String, String, String, String, String)> = None;

    for raw in yaml_text.lines() {
        let line = raw.trim_end_matches('\r');
        let indent = line.len() - line.trim_start().len();
        let trimmed = line.trim();

        if indent == 0 && !trimmed.is_empty() && !trimmed.starts_with('#') {
            in_proxies = trimmed.starts_with("proxies:");
            if !in_proxies {
                break;
            }
            continue;
        }
        if !in_proxies {
            continue;
        }

        if let Some(rest) = trimmed.strip_prefix("- name:") {
            if let Some(item) = cur.take() {
                entries.push(item);
            }
            let name = rest.trim().trim_matches('"').trim_matches('\'').to_string();
            cur = Some((name, String::new(), String::new(), String::new(), String::new()));
        } else if let Some(ref mut item) = cur {
            if let Some((k, v)) = trimmed.split_once(':') {
                let val = v.trim().trim_matches('"').trim_matches('\'').to_string();
                match k.trim() {
                    "server" => item.1 = val,
                    "port" => item.2 = val,
                    "private-key" => item.3 = val,
                    "public-key" => item.4 = val,
                    _ => {}
                }
            }
        }
    }
    if let Some(item) = cur {
        entries.push(item);
    }
    entries
}

fn remove_section_block(text: &mut String, start_marker: &str, stop_markers: &[&str]) {
    let Some(start) = text.find(start_marker) else {
        return;
    };
    let after_start = start + start_marker.len();
    let mut end = text.len();
    for marker in stop_markers {
        if let Some(pos) = text[after_start..].find(marker) {
            let cand = after_start + pos;
            if cand < end {
                end = cand;
            }
        }
    }
    text.replace_range(start..end, "");
}

unsafe fn merge_proton_into_clash(hwnd: HWND, log_edit: HWND, config_file: &str) {
    if config_file.is_empty() || !Path::new(config_file).exists() {
        append_log_text(log_edit, "[ОШИБКА] Целевой конфиг Clash не найден.\n");
        return;
    }

    let Some(proton_path) = open_file_dialog(
        hwnd,
        "Выберите файл ProtonVPN (YAML)",
        "YAML Files (*.yaml;*.yml)\0*.yaml;*.yml\0All Files (*.*)\0*.*\0",
    ) else {
        return;
    };

    let proton_text = match fs::read_to_string(&proton_path) {
        Ok(t) => t,
        Err(e) => {
            append_log_text(log_edit, &format!("[ОШИБКА] Не удалось прочитать Proton YAML: {e}\n"));
            return;
        }
    };

    let entries = extract_proton_entries(&proton_text);
    if entries.is_empty() {
        append_log_text(log_edit, "[ОШИБКА] В файле Proton не найдено прокси.\n");
        return;
    }

    let mut tgt_text = match fs::read_to_string(config_file) {
        Ok(t) => t,
        Err(e) => {
            append_log_text(log_edit, &format!("[ОШИБКА] Не удалось прочитать конфиг Clash: {e}\n"));
            return;
        }
    };

    let stamp = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let backup_file = format!("{config_file}.proton-bak-{stamp}");
    if let Err(e) = fs::copy(config_file, &backup_file) {
        append_log_text(log_edit, &format!("[ОШИБКА] Не удалось создать бэкап: {e}\n"));
        return;
    }

    let has_proton = tgt_text.contains("# ===== Proton ПРОКСИ =====") || tgt_text.contains("warp-proton:");
    if has_proton {
        let choice = MessageBoxW(
            hwnd,
            wide("В конфиге уже есть Proton.\n\nДа — ЗАМЕНИТЬ старые блоки\nНет — ДОБАВИТЬ к существующим").as_ptr(),
            wide("Секция Proton найдена").as_ptr(),
            MB_YESNOCANCEL | MB_ICONQUESTION,
        );
        if choice == IDCANCEL {
            return;
        }
        if choice == IDYES {
            remove_section_block(
                &mut tgt_text,
                "# ===== ОБЩАЯ ЧАСТЬ ДЛЯ Proton =====",
                &["\nproxies:", "\n# ==="],
            );
            remove_section_block(
                &mut tgt_text,
                "# ===== Proton ПРОКСИ =====",
                &["\n# ===", "\nrule-providers:", "\nproxy-groups:"],
            );
        }
    }

    let mut block = String::from("# ===== Proton ПРОКСИ =====\n");
    for (name, server, port, priv_key, pub_key) in &entries {
        let clean = name.trim().replace("🇳🇱 ", "");
        let final_name = if clean.starts_with("[🛡️]") {
            clean
        } else {
            format!("[🛡️] 🇳🇱 {clean}")
        };
        block.push_str(&format!(
            "- name: \"{final_name}\"\n  <<: *warp-proton\n  server: {server}\n  port: {port}\n  private-key: {priv_key}\n  public-key: {pub_key}\n\n"
        ));
    }

    if !tgt_text.contains("warp-proton:") {
        if let Some(pos) = tgt_text.find("\nproxies:") {
            tgt_text.insert_str(pos + 1, WARP_PROTON_BLOCK);
        } else if tgt_text.starts_with("proxies:") {
            tgt_text.insert_str(0, WARP_PROTON_BLOCK);
        }
    }

    let insert_pos = [
        "\n# === BEGIN RULE-PROVIDERS",
        "\n# === BEGIN PROXY-GROUPS",
        "\nrule-providers:",
        "\nproxy-groups:",
    ]
    .iter()
    .filter_map(|m| tgt_text.find(m))
    .min()
    .map(|p| p + 1)
    .unwrap_or(tgt_text.len());

    tgt_text.insert_str(insert_pos, &format!("{block}\n"));

    match fs::write(config_file, tgt_text) {
        Ok(_) => {
            let bname = Path::new(&backup_file)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(&backup_file);
            append_log_text(
                log_edit,
                &format!(
                    "[OK] Proton-прокси ({}) объединены с конфигом Clash.\nБэкап сохранен: {bname}\n",
                    entries.len()
                ),
            );
        }
        Err(e) => {
            let _ = fs::copy(&backup_file, config_file);
            append_log_text(log_edit, &format!("[ОТКАТ] Запись не удалась, конфиг восстановлен: {e}\n"));
        }
    }
}

fn extract_robot_addr(line: &str) -> Option<String> {
    let marker = "- name: \"[🤖] ";
    let idx = line.find(marker)?;
    let rest = &line[idx + marker.len()..];
    let end = rest.find('"')?;
    Some(rest[..end].trim().to_string())
}

fn parse_group_name(line: &str) -> Option<String> {
    let trimmed = line.trim_start();
    if trimmed.starts_with('#') {
        return None;
    }
    let rest = trimmed.strip_prefix("- name:")?.trim();
    let unquoted = if (rest.starts_with('"') && rest.ends_with('"') && rest.len() >= 2)
        || (rest.starts_with('\'') && rest.ends_with('\'') && rest.len() >= 2)
    {
        &rest[1..rest.len() - 1]
    } else {
        rest
    };
    let name = unquoted.trim();
    if name.is_empty() {
        None
    } else {
        Some(name.to_string())
    }
}

fn line_has_robot_emoji(line: &str) -> bool {
    let trimmed_right = line.trim_end_matches(|c| c == '\r' || c == '\n');
    let trimmed_left = trimmed_right.trim_start();
    if trimmed_left.starts_with('#') || !trimmed_left.starts_with("filter:") {
        return false;
    }
    let after = &trimmed_left["filter:".len()..];
    after.contains('🤖')
}

fn find_groups_with_filter(content: &str) -> Vec<FilterGroupCandidate> {
    let mut order: Vec<String> = Vec::new();
    let mut grouped_lines: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    let mut grouped_has_robot: BTreeMap<String, bool> = BTreeMap::new();
    let mut in_proxy_groups = false;
    let mut current_group: Option<String> = None;

    for (idx, raw_line) in content.lines().enumerate() {
        let line = raw_line.trim_end_matches('\r');
        let indent = line.len() - line.trim_start().len();
        let trimmed = line.trim();

        if indent == 0 && !trimmed.is_empty() && !trimmed.starts_with('#') {
            in_proxy_groups = trimmed.starts_with("proxy-groups:");
            current_group = None;
            continue;
        }

        if !in_proxy_groups || trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        if let Some(gname) = parse_group_name(line) {
            current_group = Some(gname);
            continue;
        }

        if let Some(ref gname) = current_group {
            if trimmed.starts_with("filter:") {
                if !grouped_lines.contains_key(gname) {
                    order.push(gname.clone());
                }
                grouped_lines.entry(gname.clone()).or_default().push(idx);
                let has_bot = line_has_robot_emoji(line);
                let entry = grouped_has_robot.entry(gname.clone()).or_insert(has_bot);
                if !has_bot {
                    *entry = false;
                }
            }
        }
    }

    order
        .into_iter()
        .filter_map(|group_name| {
            let filter_line_indices = grouped_lines.remove(&group_name)?;
            let has_robot = grouped_has_robot.remove(&group_name).unwrap_or(false);
            Some(FilterGroupCandidate {
                group_name,
                filter_line_indices,
                has_robot,
            })
        })
        .collect()
}

fn add_robot_to_filter_line(line: &str) -> Option<String> {
    let trimmed_right = line.trim_end_matches(|c| c == '\r' || c == '\n');
    let line_ending = &line[trimmed_right.len()..];
    let trimmed_left = trimmed_right.trim_start();

    if trimmed_left.starts_with('#') || !trimmed_left.starts_with("filter:") {
        return None;
    }

    let prefix_len = (trimmed_right.len() - trimmed_left.len()) + "filter:".len();
    let prefix = &trimmed_right[..prefix_len];
    let val_part = &trimmed_right[prefix_len..];

    if val_part.contains('🤖') {
        return None;
    }

    let updated_val = if let Some(quote_pos) = val_part.rfind('"') {
        let before_quote = &val_part[..quote_pos];
        let after_quote = &val_part[quote_pos..];
        if before_quote.trim_end().ends_with('|') {
            format!("{before_quote}🤖{after_quote}")
        } else {
            format!("{before_quote}|🤖{after_quote}")
        }
    } else if let Some(quote_pos) = val_part.rfind('\'') {
        let before_quote = &val_part[..quote_pos];
        let after_quote = &val_part[quote_pos..];
        if before_quote.trim_end().ends_with('|') {
            format!("{before_quote}🤖{after_quote}")
        } else {
            format!("{before_quote}|🤖{after_quote}")
        }
    } else {
        let trimmed_val = val_part.trim_end();
        let ws_len = val_part.len() - trimmed_val.len();
        let ws = &val_part[val_part.len() - ws_len..];
        let sep = if trimmed_val.trim().is_empty() || trimmed_val.ends_with('|') {
            ""
        } else {
            "|"
        };
        format!("{trimmed_val}{sep}🤖{ws}")
    };

    Some(format!("{prefix}{updated_val}{line_ending}"))
}

fn remove_robot_from_filter_line(line: &str) -> Option<String> {
    let trimmed_right = line.trim_end_matches(|c| c == '\r' || c == '\n');
    let line_ending = &line[trimmed_right.len()..];
    let trimmed_left = trimmed_right.trim_start();

    if trimmed_left.starts_with('#') || !trimmed_left.starts_with("filter:") {
        return None;
    }

    let prefix_len = (trimmed_right.len() - trimmed_left.len()) + "filter:".len();
    let prefix = &trimmed_right[..prefix_len];
    let val_part = &trimmed_right[prefix_len..];

    if !val_part.contains('🤖') {
        return None;
    }

    let mut updated = val_part
        .replace("|🤖", "")
        .replace("🤖|", "")
        .replace('🤖', "");

    if let Some(q_pos) = updated.rfind('"') {
        let before = updated[..q_pos].trim_end_matches('|').to_string();
        updated = format!("{before}{}", &updated[q_pos..]);
    } else if let Some(q_pos) = updated.rfind('\'') {
        let before = updated[..q_pos].trim_end_matches('|').to_string();
        updated = format!("{before}{}", &updated[q_pos..]);
    }

    Some(format!("{prefix}{updated}{line_ending}"))
}

fn apply_robot_states_to_lines(
    config_file: &str,
    enable_lines: &[usize],
    disable_lines: &[usize],
) -> Result<(usize, usize), String> {
    let content = fs::read_to_string(config_file).map_err(|e| e.to_string())?;
    let mut added = 0usize;
    let mut removed = 0usize;
    let mut out_lines: Vec<String> = Vec::new();

    for (idx, line) in content.split_inclusive('\n').enumerate() {
        if enable_lines.contains(&idx) {
            if let Some(updated) = add_robot_to_filter_line(line) {
                out_lines.push(updated);
                added += 1;
                continue;
            }
        }
        if disable_lines.contains(&idx) {
            if let Some(updated) = remove_robot_from_filter_line(line) {
                out_lines.push(updated);
                removed += 1;
                continue;
            }
        }
        out_lines.push(line.to_string());
    }

    if added > 0 || removed > 0 {
        fs::write(config_file, out_lines.concat()).map_err(|e| e.to_string())?;
    }
    Ok((added, removed))
}

unsafe extern "system" fn filter_picker_proc(hwnd: HWND, msg: u32, w: WPARAM, l: LPARAM) -> LRESULT {
    const ID_ALL_BTN: usize = 4001;
    const ID_APPLY_BTN: usize = 4002;
    const ID_CHK_BASE: usize = 4100;

    match msg {
        WM_CREATE => {
            let cs = &*(l as *const CREATESTRUCTW);
            let ctx = &mut *(cs.lpCreateParams as *mut FilterPickerContext);
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, cs.lpCreateParams as isize);

            let state = &*(GetWindowLongPtrW(ctx.main_hwnd, 0) as *const AppState);
            create_ctl(
                hwnd,
                "STATIC",
                "Отметьте группы, где нужен 🤖 в filter: (снятие галочки уберёт 🤖):",
                0,
                0,
                0,
                [16, 10, 466, 22],
                state.ui_font,
            );

            ctx.chk_hwnds.clear();
            let mut y = 36i32;
            for (i, cand) in ctx.candidates.iter().enumerate() {
                let chk = create_ctl(
                    hwnd,
                    "BUTTON",
                    &cand.group_name,
                    (BS_AUTOCHECKBOX as u32) | WS_TABSTOP,
                    0,
                    ID_CHK_BASE + i,
                    [20, y, 456, 22],
                    state.ui_font,
                );
                if cand.has_robot {
                    SendMessageW(chk, BM_SETCHECK, BST_CHECKED as usize, 0);
                }
                ctx.chk_hwnds.push(chk);
                y += 25;
            }

            let btn_y = y.max(70) + 10;
            create_ctl(
                hwnd,
                "BUTTON",
                "Во все",
                (BS_OWNERDRAW as u32) | WS_TABSTOP,
                0,
                ID_ALL_BTN,
                [16, btn_y, 150, 34],
                state.btn_font,
            );
            create_ctl(
                hwnd,
                "BUTTON",
                "Применить",
                (BS_OWNERDRAW as u32) | WS_TABSTOP,
                0,
                ID_APPLY_BTN,
                [178, btn_y, 298, 34],
                state.btn_font,
            );
        }
        WM_DRAWITEM => {
            let item = &*(l as *const DRAWITEMSTRUCT);
            let ctx_ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const FilterPickerContext;
            if !ctx_ptr.is_null() {
                let main_hwnd = (*ctx_ptr).main_hwnd;
                let state = &*(GetWindowLongPtrW(main_hwnd, 0) as *const AppState);
                match item.CtlID as usize {
                    ID_ALL_BTN => {
                        draw_flat_button(item, COL_BTN_DARK, COL_BTN_HOVER, COL_TEXT, state.btn_font);
                        return 1;
                    }
                    ID_APPLY_BTN => {
                        draw_flat_button(item, COL_ACCENT_GREEN, 0x8fd4ab, COL_DARK_INK, state.btn_font);
                        return 1;
                    }
                    _ => {}
                }
            }
        }
        WM_COMMAND => {
            let ctx_ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut FilterPickerContext;
            if ctx_ptr.is_null() {
                return 0;
            }
            let ctx = &*ctx_ptr;
            match (w & 0xffff) as usize {
                ID_ALL_BTN => {
                    for &chk in &ctx.chk_hwnds {
                        SendMessageW(chk, BM_SETCHECK, BST_CHECKED as usize, 0);
                    }
                }
                ID_APPLY_BTN => {
                    let mut enable_lines = Vec::new();
                    let mut disable_lines = Vec::new();
                    let mut enabled_names = Vec::new();
                    let mut disabled_names = Vec::new();

                    for (i, &chk) in ctx.chk_hwnds.iter().enumerate() {
                        let checked = SendMessageW(chk, BM_GETCHECK, 0, 0) == BST_CHECKED as isize;
                        if let Some(cand) = ctx.candidates.get(i) {
                            if checked {
                                enable_lines.extend(cand.filter_line_indices.iter().copied());
                                enabled_names.push(cand.group_name.as_str());
                            } else {
                                disable_lines.extend(cand.filter_line_indices.iter().copied());
                                disabled_names.push(cand.group_name.as_str());
                            }
                        }
                    }

                    let main_state = &*(GetWindowLongPtrW(ctx.main_hwnd, 0) as *const AppState);
                    match apply_robot_states_to_lines(&ctx.config_file, &enable_lines, &disable_lines) {
                        Ok((added, removed)) => {
                            if added == 0 && removed == 0 {
                                append_log_text(main_state.log_edit, "[INFO] Изменений в строках filter: не потребовалось.\n");
                            } else {
                                if added > 0 {
                                    append_log_text(
                                        main_state.log_edit,
                                        &format!(
                                            "[OK] Эмодзи 🤖 добавлен в filter: строк ({added}), группы: {}\n",
                                            enabled_names.join(", ")
                                        ),
                                    );
                                }
                                if removed > 0 {
                                    append_log_text(
                                        main_state.log_edit,
                                        &format!(
                                            "[OK] Эмодзи 🤖 убран из filter: строк ({removed}), группы: {}\n",
                                            disabled_names.join(", ")
                                        ),
                                    );
                                }
                            }
                        }
                        Err(e) => append_log_text(
                            main_state.log_edit,
                            &format!("[ОШИБКА] Не удалось обновить filter: {e}\n"),
                        ),
                    }
                    DestroyWindow(hwnd);
                }
                _ => {}
            }
        }
        WM_CTLCOLORSTATIC => {
            let ctx_ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const FilterPickerContext;
            if !ctx_ptr.is_null() {
                let main_state = &*(GetWindowLongPtrW((*ctx_ptr).main_hwnd, 0) as *const AppState);
                SetBkColor(w as HDC, COL_WINDOW_BG);
                SetTextColor(w as HDC, COL_TEXT);
                return main_state.bg_brush as isize;
            }
        }
        WM_CLOSE => {
            DestroyWindow(hwnd);
        }
        _ => return DefWindowProcW(hwnd, msg, w, l),
    }
    0
}

unsafe fn open_filter_group_picker(owner: HWND, main_hwnd: HWND, config_file: &str) {
    let main_state = &*(GetWindowLongPtrW(main_hwnd, 0) as *const AppState);
    let Ok(content) = fs::read_to_string(config_file) else {
        append_log_text(main_state.log_edit, "[ОШИБКА] Не удалось прочитать конфиг для проверки filter:.\n");
        return;
    };
    let candidates = find_groups_with_filter(&content);
    if candidates.is_empty() {
        append_log_text(main_state.log_edit, "[INFO] В proxy-groups не найдено групп со строкой filter:.\n");
        return;
    }

    append_log_text(
        main_state.log_edit,
        &format!("[INFO] Найдено групп с filter: {}.\n", candidates.len()),
    );

    let rows = candidates.len() as i32;
    let client_h = 36 + rows * 25 + 10 + 34 + 16;
    let frame_h = GetSystemMetrics(SM_CYCAPTION) + GetSystemMetrics(SM_CYFRAME) * 2;
    let screen_w = GetSystemMetrics(SM_CXSCREEN);
    let screen_h = GetSystemMetrics(SM_CYSCREEN);
    let win_w = 500i32;
    let win_h = (client_h + frame_h).min(screen_h - 48).max(190);
    let pos_x = ((screen_w - win_w) / 2).max(10);
    let pos_y = ((screen_h - win_h) / 2).max(10);

    let cls = wide("WarpscoutFilterPickerDlg");
    let wc = WNDCLASSW {
        lpfnWndProc: Some(filter_picker_proc),
        hInstance: GetModuleHandleW(null()),
        hCursor: LoadCursorW(null_mut(), IDC_ARROW),
        hbrBackground: main_state.bg_brush,
        lpszClassName: cls.as_ptr(),
        ..zeroed()
    };
    RegisterClassW(&wc);

    let mut ctx = FilterPickerContext {
        main_hwnd,
        config_file: config_file.to_string(),
        candidates,
        chk_hwnds: Vec::new(),
    };

    let dlg = CreateWindowExW(
        WS_EX_DLGMODALFRAME,
        cls.as_ptr(),
        wide("Выбор групп для 🤖 в filter:").as_ptr(),
        WS_POPUP | WS_CAPTION | WS_SYSMENU | WS_VISIBLE,
        pos_x,
        pos_y,
        win_w,
        win_h,
        owner,
        null_mut(),
        GetModuleHandleW(null()),
        &mut ctx as *mut _ as *mut _,
    );

    EnableWindow(owner, 0);
    let mut m: MSG = zeroed();
    while IsWindow(dlg) != 0 && GetMessageW(&mut m, null_mut(), 0, 0) > 0 {
        TranslateMessage(&m);
        DispatchMessageW(&m);
    }
    EnableWindow(owner, 1);
    SetActiveWindow(owner);
}

unsafe fn update_proxies_logic(
    log_edit: HWND,
    report_file: &str,
    config_file: &str,
    clean_mode: bool,
    append_mode: bool,
) -> bool {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let backup_file = format!("{config_file}.backup-{stamp}");

    if !Path::new(report_file).exists() || !Path::new(config_file).exists() {
        append_log_text(log_edit, "[ОШИБКА] Один из файлов не найден для обновления прокси!\n");
        return false;
    }

    let report_content = match fs::read_to_string(report_file) {
        Ok(c) => c,
        Err(e) => {
            append_log_text(log_edit, &format!("[ОШИБКА] Не удалось прочитать отчет: {e}\n"));
            return false;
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
        return false;
    }

    let config_content = match fs::read_to_string(config_file) {
        Ok(c) => c,
        Err(e) => {
            append_log_text(log_edit, &format!("[ОШИБКА] Не удалось прочитать конфиг: {e}\n"));
            return false;
        }
    };

    if let Err(e) = fs::copy(config_file, &backup_file) {
        append_log_text(log_edit, &format!("[ОШИБКА] Не удалось создать бэкап: {e}\n"));
        return false;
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
            let trimmed_comment = line.trim();
            if trimmed_comment == "# ── НОВЫЕ УЗЛЫ ИЗ WARPSCOUT ──"
                || trimmed_comment == "# ── 🤖 НОВЫЕ РОБОТЫ ИЗ WARPSCOUT ──"
            {
                i += 1;
                continue;
            }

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
            true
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
            true
        }
        Err(e) => {
            if Path::new(&backup_file).exists() {
                let _ = fs::copy(&backup_file, config_file);
                append_log_text(log_edit, &format!("[ОТКАТ] Конфиг восстановлен из бэкапа из-за ошибки: {e}\n"));
            } else {
                append_log_text(log_edit, &format!("[ОШИБКА] Не удалось обновить прокси: {e}\n"));
            }
            false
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

unsafe fn draw_round_box(dc: HDC, rect: &RECT, fill_col: u32, border_col: u32, radius: i32) {
    let parent_brush = CreateSolidBrush(COL_WINDOW_BG);
    FillRect(dc, rect, parent_brush);
    DeleteObject(parent_brush);

    let brush = CreateSolidBrush(fill_col);
    let pen = CreatePen(PS_SOLID as i32, 1, border_col);
    let old_brush = SelectObject(dc, brush);
    let old_pen = SelectObject(dc, pen);
    RoundRect(dc, rect.left, rect.top, rect.right, rect.bottom, radius, radius);
    SelectObject(dc, old_pen);
    SelectObject(dc, old_brush);
    DeleteObject(pen);
    DeleteObject(brush);
}

unsafe fn draw_flat_button(item: &DRAWITEMSTRUCT, base_bg: u32, hover_bg: u32, fg: u32, font: HFONT) {
    let disabled = item.itemState & ODS_DISABLED != 0;
    let pressed = item.itemState & ODS_SELECTED != 0;
    let mut cursor: POINT = zeroed();
    let hovered = !disabled && GetCursorPos(&mut cursor) != 0 && WindowFromPoint(cursor) == item.hwndItem;

    let fill = if disabled {
        0x3a322e
    } else if pressed || hovered {
        hover_bg
    } else {
        base_bg
    };

    draw_round_box(item.hDC, &item.rcItem, fill, COL_BORDER, 10);

    let old_font = SelectObject(item.hDC, font);
    SetBkMode(item.hDC, TRANSPARENT as i32);
    SetTextColor(item.hDC, if disabled { 0x7a706b } else { fg });

    let mut text = [0u16; 64];
    let len = GetWindowTextW(item.hwndItem, text.as_mut_ptr(), 64);
    let mut rect = item.rcItem;
    if pressed {
        OffsetRect(&mut rect, 1, 1);
    }
    DrawTextW(item.hDC, text.as_ptr(), len, &mut rect, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    SelectObject(item.hDC, old_font);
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
            create_ctl(hwnd, "BUTTON", "Сохранить", (BS_OWNERDRAW as u32) | WS_TABSTOP, 0, ID_SAVE, [14, 186, 340, 34], state.btn_font);
        }
        WM_DRAWITEM => {
            let item = &*(l as *const DRAWITEMSTRUCT);
            let main_hwnd = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as HWND;
            if !main_hwnd.is_null() && item.CtlID as usize == ID_SAVE {
                let state = &*(GetWindowLongPtrW(main_hwnd, 0) as *const AppState);
                draw_flat_button(item, COL_ACCENT_GREEN, 0x8fd4ab, COL_DARK_INK, state.btn_font);
                return 1;
            }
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
        WM_CTLCOLORSTATIC => {
            let main_hwnd = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as HWND;
            if !main_hwnd.is_null() {
                let state = &*(GetWindowLongPtrW(main_hwnd, 0) as *const AppState);
                SetBkColor(w as HDC, COL_WINDOW_BG);
                SetTextColor(w as HDC, COL_TEXT);
                return state.bg_brush as isize;
            }
        }
        WM_CTLCOLOREDIT => {
            let main_hwnd = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as HWND;
            if !main_hwnd.is_null() {
                let state = &*(GetWindowLongPtrW(main_hwnd, 0) as *const AppState);
                SetBkColor(w as HDC, COL_PANEL_BG);
                SetTextColor(w as HDC, COL_TEXT);
                return state.panel_brush as isize;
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
            create_ctl(hwnd, "BUTTON", "...", (BS_OWNERDRAW as u32) | WS_TABSTOP, 0, ID_REP_BROWSE, [484, 38, 42, 26], state.btn_font);

            create_ctl(hwnd, "STATIC", "Конфигурационный файл (YAML):", 0, 0, 0, [16, 76, 510, 20], state.ui_font);
            create_ctl(hwnd, "EDIT", &last_cfg, ES_AUTOHSCROLL as u32, WS_EX_CLIENTEDGE, ID_CFG_EDIT, [16, 100, 460, 26], state.ui_font);
            create_ctl(hwnd, "BUTTON", "...", (BS_OWNERDRAW as u32) | WS_TABSTOP, 0, ID_CFG_BROWSE, [484, 100, 42, 26], state.btn_font);

            create_ctl(hwnd, "BUTTON", "Чистый режим (удалить старые и пересоздать)", BS_AUTOCHECKBOX as u32, 0, ID_CHK_CLEAN, [16, 142, 510, 24], state.ui_font);
            create_ctl(hwnd, "BUTTON", "Добавочный режим (только новые)", BS_AUTOCHECKBOX as u32, 0, ID_CHK_APPEND, [16, 172, 510, 24], state.ui_font);
            create_ctl(hwnd, "BUTTON", "Выполнить обновление", (BS_OWNERDRAW as u32) | WS_TABSTOP, 0, ID_EXEC, [16, 214, 510, 38], state.btn_font);
        }
        WM_DRAWITEM => {
            let item = &*(l as *const DRAWITEMSTRUCT);
            let main_hwnd = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as HWND;
            if !main_hwnd.is_null() {
                let state = &*(GetWindowLongPtrW(main_hwnd, 0) as *const AppState);
                match item.CtlID as usize {
                    ID_REP_BROWSE | ID_CFG_BROWSE => {
                        draw_flat_button(item, COL_BTN_DARK, COL_BTN_HOVER, COL_TEXT, state.btn_font);
                        return 1;
                    }
                    ID_EXEC => {
                        draw_flat_button(item, COL_ACCENT_GREEN, 0x8fd4ab, COL_DARK_INK, state.btn_font);
                        return 1;
                    }
                    _ => {}
                }
            }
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
                    let state = &mut *(GetWindowLongPtrW(main_hwnd, 0) as *mut AppState);
                    let ok = update_proxies_logic(state.log_edit, &rep, &cfg, clean, append);
                    if ok {
                        state.open_picker_after_proxy = Some(cfg);
                    }
                    DestroyWindow(hwnd);
                }
                _ => {}
            }
        }
        WM_CTLCOLORSTATIC => {
            let main_hwnd = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as HWND;
            if !main_hwnd.is_null() {
                let state = &*(GetWindowLongPtrW(main_hwnd, 0) as *const AppState);
                SetBkColor(w as HDC, COL_WINDOW_BG);
                SetTextColor(w as HDC, COL_TEXT);
                return state.bg_brush as isize;
            }
        }
        WM_CTLCOLOREDIT => {
            let main_hwnd = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as HWND;
            if !main_hwnd.is_null() {
                let state = &*(GetWindowLongPtrW(main_hwnd, 0) as *const AppState);
                SetBkColor(w as HDC, COL_PANEL_BG);
                SetTextColor(w as HDC, COL_TEXT);
                return state.panel_brush as isize;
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
                download_btn: null_mut(),
                log_edit: null_mut(),
                bg_brush: CreateSolidBrush(COL_WINDOW_BG),
                panel_brush: CreateSolidBrush(COL_PANEL_BG),
                log_brush: CreateSolidBrush(COL_LOG_BG),
                ui_font: CreateFontW(-15, 0, 0, 0, FW_NORMAL as i32, 0, 0, 0, DEFAULT_CHARSET as u32, 0, 0, DEFAULT_QUALITY as u32, 0, wide("Segoe UI").as_ptr()),
                title_font: CreateFontW(-17, 0, 0, 0, FW_BOLD as i32, 0, 0, 0, DEFAULT_CHARSET as u32, 0, 0, DEFAULT_QUALITY as u32, 0, wide("Segoe UI").as_ptr()),
                btn_font: CreateFontW(-14, 0, 0, 0, FW_BOLD as i32, 0, 0, 0, DEFAULT_CHARSET as u32, 0, 0, DEFAULT_QUALITY as u32, 0, wide("Segoe UI").as_ptr()),
                mono_font: CreateFontW(-14, 0, 0, 0, FW_NORMAL as i32, 0, 0, 0, DEFAULT_CHARSET as u32, 0, 0, DEFAULT_QUALITY as u32, 0, wide("Consolas").as_ptr()),
                rx: None,
                running: false,
                downloading: false,
                open_picker_after_proxy: None,
            });
            let state_ptr = Box::into_raw(state);
            SetWindowLongPtrW(hwnd, 0, state_ptr as isize);
            let s = &mut *state_ptr;

            let list_style = (LBS_NOTIFY as u32) | (LBS_OWNERDRAWFIXED as u32) | WS_VSCROLL | WS_TABSTOP;
            s.list_hwnd = create_ctl(hwnd, "LISTBOX", "", list_style, WS_EX_CLIENTEDGE, IDC_LIST, [12, 42, 706, 126], s.ui_font);
            SendMessageW(s.list_hwnd, LB_SETITEMHEIGHT, 0, 26);

            s.manual_edit = create_ctl(hwnd, "EDIT", "", (ES_AUTOHSCROLL as u32) | WS_TABSTOP, WS_EX_CLIENTEDGE, IDC_MANUAL_EDIT, [12, 178, 586, 30], s.ui_font);
            create_ctl(hwnd, "BUTTON", "▶ Выполнить", (BS_OWNERDRAW as u32) | WS_TABSTOP, 0, IDC_MANUAL_RUN, [606, 178, 112, 30], s.btn_font);

            s.run_sel_btn = create_ctl(hwnd, "BUTTON", "▶ Запуск", (BS_OWNERDRAW as u32) | WS_TABSTOP, 0, IDC_RUN_SELECTED, [12, 218, 118, 32], s.btn_font);
            EnableWindow(s.run_sel_btn, 0);
            create_ctl(hwnd, "BUTTON", "Релизы", (BS_OWNERDRAW as u32) | WS_TABSTOP, 0, IDC_RELEASES, [136, 218, 102, 32], s.btn_font);
            create_ctl(hwnd, "BUTTON", "⚙ Прокси", (BS_OWNERDRAW as u32) | WS_TABSTOP, 0, IDC_PROXY_BTN, [244, 218, 126, 32], s.btn_font);
            create_ctl(hwnd, "BUTTON", "⚡ Proton → Clash", (BS_OWNERDRAW as u32) | WS_TABSTOP, 0, IDC_PROTON_MERGE_BTN, [376, 218, 166, 32], s.btn_font);
            s.download_btn = create_ctl(hwnd, "BUTTON", "⬇ Скачать", (BS_OWNERDRAW as u32) | WS_TABSTOP, 0, IDC_DOWNLOAD_BTN, [548, 218, 170, 32], s.btn_font);

            let log_style = ((ES_MULTILINE | ES_AUTOVSCROLL | ES_READONLY) as u32) | WS_VSCROLL | WS_TABSTOP;
            s.log_edit = create_ctl(hwnd, "EDIT", "", log_style, WS_EX_CLIENTEDGE, IDC_LOG_EDIT, [12, 260, 706, 464], s.mono_font);

            create_ctl(hwnd, "BUTTON", "📄 Отчет", (BS_OWNERDRAW as u32) | WS_TABSTOP, 0, IDC_REPORT_BTN, [12, 734, 132, 34], s.btn_font);
            create_ctl(hwnd, "BUTTON", "📁 Папка", (BS_OWNERDRAW as u32) | WS_TABSTOP, 0, IDC_FOLDER_BTN, [152, 734, 132, 34], s.btn_font);
            create_ctl(hwnd, "BUTTON", "Очистить", (BS_OWNERDRAW as u32) | WS_TABSTOP, 0, IDC_CLEAR_BTN, [292, 734, 132, 34], s.btn_font);
            create_ctl(hwnd, "BUTTON", "+ Добавить", (BS_OWNERDRAW as u32) | WS_TABSTOP, 0, IDC_ADD_BTN, [432, 734, 136, 34], s.btn_font);
            create_ctl(hwnd, "BUTTON", "✕ Удалить", (BS_OWNERDRAW as u32) | WS_TABSTOP, 0, IDC_DEL_BTN, [576, 734, 142, 34], s.btn_font);

            s.load_commands();
            if !Path::new(EXE_PATH).exists() {
                append_log_text(
                    s.log_edit,
                    &format!("[ВНИМАНИЕ] Файл '{EXE_PATH}' не найден в текущей папке!\nНажмите «Скачать» для загрузки или положите файл вручную.\n"),
                );
            }
        }
        WM_PAINT => {
            let mut ps: PAINTSTRUCT = zeroed();
            let dc = BeginPaint(hwnd, &mut ps);
            let mut client: RECT = zeroed();
            GetClientRect(hwnd, &mut client);
            let bg = CreateSolidBrush(COL_WINDOW_BG);
            FillRect(dc, &client, bg);
            DeleteObject(bg);

            let old_font = SelectObject(dc, {
                let p = GetWindowLongPtrW(hwnd, 0) as *const AppState;
                if !p.is_null() { (*p).title_font } else { null_mut() }
            });
            SetBkMode(dc, TRANSPARENT as i32);
            SetTextColor(dc, COL_ACCENT_BLUE);
            let mut title_rect = RECT { left: 12, top: 8, right: client.right - 12, bottom: 36 };
            let title = wide("Панель управления Warpscout");
            DrawTextW(dc, title.as_ptr(), -1, &mut title_rect, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
            SelectObject(dc, old_font);
            EndPaint(hwnd, &ps);
        }
        WM_DRAWITEM => {
            let item = &*(l as *const DRAWITEMSTRUCT);
            let state_ptr = GetWindowLongPtrW(hwnd, 0) as *const AppState;
            if state_ptr.is_null() {
                return 0;
            }
            let s = &*state_ptr;

            if item.CtlID as usize == IDC_LIST {
                let selected = item.itemState & ODS_SELECTED != 0;
                let row_bg = if selected { COL_ACCENT_BLUE } else { COL_PANEL_BG };
                let row_fg = if selected { COL_DARK_INK } else { COL_TEXT };
                let border = if selected { COL_ACCENT_BLUE } else { COL_PANEL_BG };

                let mut padded = item.rcItem;
                padded.left += 4;
                padded.right -= 4;
                padded.top += 1;
                padded.bottom -= 1;

                draw_round_box(item.hDC, &padded, row_bg, border, 8);

                if (item.itemID as usize) < s.commands.len() {
                    let label = format!("• {}", s.commands[item.itemID as usize].name);
                    let wlabel = wide(&label);
                    let old_font = SelectObject(item.hDC, s.ui_font);
                    SetBkMode(item.hDC, TRANSPARENT as i32);
                    SetTextColor(item.hDC, row_fg);
                    let mut r = padded;
                    r.left += 10;
                    DrawTextW(item.hDC, wlabel.as_ptr(), -1, &mut r, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
                    SelectObject(item.hDC, old_font);
                }
                return 1;
            }

            match item.CtlID as usize {
                IDC_MANUAL_RUN => draw_flat_button(item, COL_ACCENT_BLUE, 0xf7c582, COL_DARK_INK, s.btn_font),
                IDC_RUN_SELECTED => draw_flat_button(item, COL_ACCENT_GOLD, 0x99d1f0, COL_DARK_INK, s.btn_font),
                IDC_RELEASES => draw_flat_button(item, COL_BTN_DARK, COL_BTN_HOVER, COL_TEXT, s.btn_font),
                IDC_PROXY_BTN => draw_flat_button(item, COL_ACCENT_CYAN, 0xd6ca6d, COL_DARK_INK, s.btn_font),
                IDC_PROTON_MERGE_BTN => draw_flat_button(item, COL_ACCENT_BLUE, 0xf7c582, COL_DARK_INK, s.btn_font),
                IDC_DOWNLOAD_BTN => draw_flat_button(item, COL_ACCENT_GREEN, 0x8fd4ab, COL_DARK_INK, s.btn_font),
                IDC_REPORT_BTN => draw_flat_button(item, COL_ACCENT_GREEN, 0x8fd4ab, COL_DARK_INK, s.btn_font),
                IDC_FOLDER_BTN | IDC_CLEAR_BTN | IDC_ADD_BTN => draw_flat_button(item, COL_BTN_DARK, COL_BTN_HOVER, COL_TEXT, s.btn_font),
                IDC_DEL_BTN => draw_flat_button(item, COL_ACCENT_RED, 0x8f86f0, 0xffffff, s.btn_font),
                _ => return 0,
            }
            return 1;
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
                        if !s.running && !s.downloading {
                            EnableWindow(s.run_sel_btn, 1);
                            InvalidateRect(s.run_sel_btn, null(), 0);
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
                IDC_DOWNLOAD_BTN => {
                    s.start_download(hwnd);
                }
                IDC_PROTON_MERGE_BTN => {
                    let mut cfg = load_last_config();
                    if cfg.is_empty() || !Path::new(&cfg).exists() {
                        if let Some(picked) = open_file_dialog(
                            hwnd,
                            "Выберите целевой конфиг Clash (YAML)",
                            "YAML Files (*.yaml;*.yml)\0*.yaml;*.yml\0All Files (*.*)\0*.*\0",
                        ) {
                            save_last_config(&picked);
                            cfg = picked;
                        } else {
                            return 0;
                        }
                    }
                    merge_proton_into_clash(hwnd, s.log_edit, &cfg);
                }
                IDC_PROXY_BTN => {
                    s.open_picker_after_proxy = None;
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

                    let pending_cfg = (*state_ptr).open_picker_after_proxy.take();
                    if let Some(cfg) = pending_cfg {
                        open_filter_group_picker(hwnd, hwnd, &cfg);
                    }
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
                            InvalidateRect(s.run_sel_btn, null(), 0);
                            set_win_text(s.log_edit, "");
                        }
                    }
                }
                _ => {}
            }
        }
        WM_CTLCOLORLISTBOX => {
            let state_ptr = GetWindowLongPtrW(hwnd, 0) as *const AppState;
            if !state_ptr.is_null() {
                let s = &*state_ptr;
                SetBkColor(w as HDC, COL_PANEL_BG);
                SetTextColor(w as HDC, COL_TEXT);
                return s.panel_brush as isize;
            }
        }
        WM_CTLCOLOREDIT => {
            let state_ptr = GetWindowLongPtrW(hwnd, 0) as *const AppState;
            if !state_ptr.is_null() {
                let s = &*state_ptr;
                SetBkColor(w as HDC, COL_PANEL_BG);
                SetTextColor(w as HDC, COL_TEXT);
                return s.panel_brush as isize;
            }
        }
        WM_CTLCOLORSTATIC => {
            let state_ptr = GetWindowLongPtrW(hwnd, 0) as *const AppState;
            if !state_ptr.is_null() {
                let s = &*state_ptr;
                if (l as HWND) == s.log_edit {
                    SetBkColor(w as HDC, COL_LOG_BG);
                    SetTextColor(w as HDC, COL_ACCENT_GREEN);
                    return s.log_brush as isize;
                }
                SetBkColor(w as HDC, COL_WINDOW_BG);
                SetTextColor(w as HDC, COL_TEXT);
                return s.bg_brush as isize;
            }
        }
        WM_DESTROY => {
            let state_ptr = GetWindowLongPtrW(hwnd, 0) as *mut AppState;
            if !state_ptr.is_null() {
                let s = Box::from_raw(state_ptr);
                DeleteObject(s.bg_brush);
                DeleteObject(s.panel_brush);
                DeleteObject(s.log_brush);
                DeleteObject(s.ui_font);
                DeleteObject(s.title_font);
                DeleteObject(s.btn_font);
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
            hbrBackground: CreateSolidBrush(COL_WINDOW_BG),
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
            (GetSystemMetrics(SM_CXSCREEN) - 742) / 2,
            (GetSystemMetrics(SM_CYSCREEN) - 815) / 2,
            742,
            815,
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
