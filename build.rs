fn main() {
    println!("cargo:rerun-if-changed=icon.ico");
    let _ = winresource::WindowsResource::new()
        // .set_icon("icon.ico")
        .compile();
}
