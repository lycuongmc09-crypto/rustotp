fn main() {
    slint_build::compile("ui/app.slint").expect("failed to compile ui/app.slint");

    // Android 15+ devices can run with 16 KB memory pages. Native code that is
    // only 4 KB aligned fails to dlopen() there (instant crash on launch), so
    // link every segment with 16 KB alignment.
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("android") {
        println!("cargo:rustc-link-arg=-Wl,-z,max-page-size=16384");
        println!("cargo:rustc-link-arg=-Wl,-z,common-page-size=16384");
    }
}
