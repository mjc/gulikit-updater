fn main() {
    println!("cargo:rerun-if-changed=src/macos.m");
    println!("cargo:rerun-if-changed=src/macos_helper.m");
    println!("cargo:rerun-if-changed=src/windows_native.c");
    match std::env::var("CARGO_CFG_TARGET_OS").as_deref() {
        Ok("macos") => {
            cc::Build::new()
                .file("src/macos.m")
                .file("src/macos_helper.m")
                .flag("-fobjc-arc")
                .flag("-fblocks")
                .flag("-Wall")
                .flag("-Wextra")
                .flag("-Werror")
                .compile("gulikit_macos");
            for framework in [
                "Foundation",
                "IOKit",
                "IOUSBHost",
                "DiskArbitration",
                "Security",
                "ServiceManagement",
            ] {
                println!("cargo:rustc-link-lib=framework={framework}");
            }
        }
        Ok("windows") => {
            let mut build = cc::Build::new();
            build.file("src/windows_native.c");
            if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
                build.flag("/W4").flag("/WX").flag("/std:c11");
            } else {
                build
                    .flag("-std=c11")
                    .flag("-Wall")
                    .flag("-Wextra")
                    .flag("-Werror");
            }
            build.compile("gulikit_windows");
            for lib in ["setupapi", "cfgmgr32", "advapi32"] {
                println!("cargo:rustc-link-lib={lib}");
            }
        }
        _ => {}
    }
}
