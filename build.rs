fn main() {
    println!("cargo:rerun-if-changed=assets/keyguard.ico");
    winresource::WindowsResource::new()
        .set_icon("assets/keyguard.ico")
        .compile()
        .expect("не вдалося вбудувати іконку");
}
