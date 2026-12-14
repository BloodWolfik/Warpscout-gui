fn main() {
    println!("cargo:rerun-if-changed=icon.ico");
    if let Err(err) = winresource::WindowsResource::new()
        .set_icon("icon.ico")
        .compile()
    {
        println!("cargo:warning=Не удалось встроить icon.ico: {err}");
    }
}
