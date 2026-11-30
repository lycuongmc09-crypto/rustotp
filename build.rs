fn main() {
    slint_build::compile("ui/app.slint").expect("failed to compile ui/app.slint");

    // Android 15+ devices can run with 16 KB memory pages. Native code that is
    // only 4 KB aligned fails to dlopen() there (instant crash on launch), so
    // link every segment with 16 KB alignment.
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("android") {
        println!("cargo:rustc-link-arg=-Wl,-z,max-page-size=16384");
        println!("cargo:rustc-link-arg=-Wl,-z,common-page-size=16384");

        // The Skia renderer is C++. rustc links the cdylib with the C compiler
        // driver (clang), which does not pull in libc++ by itself, so symbols
        // such as std::__ndk1::__hash_memory stayed undefined and dlopen()
        // failed with UnsatisfiedLinkError. Link libc++ statically so the APK
        // does not need libc++_shared.so.
        // clang ignores the GCC-style -static-libstdc++ flag ("argument unused"),
        // so name the archives explicitly. rustc appends native libs after the
        // objects, which is the order static archives need.
        println!("cargo:rustc-link-lib=static=c++_static");
        println!("cargo:rustc-link-lib=static=c++abi");
        println!("cargo:rustc-link-arg=-Wl,--exclude-libs,libc++_static.a");
        println!("cargo:rustc-link-arg=-Wl,--exclude-libs,libc++abi.a");
    }
}
