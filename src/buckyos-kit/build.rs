fn main() {
    println!("cargo:rerun-if-env-changed=VERSION");
    println!("cargo:rerun-if-env-changed=CHANNEL");
    println!("cargo:rerun-if-env-changed=TARGET");
    println!("cargo:rerun-if-env-changed=VERSION_EXTEND");
    println!("cargo:rerun-if-env-changed=BUILDDATE");
    println!(
        "cargo:rustc-env=VERSION={}",
        std::env::var("VERSION").unwrap_or("0".to_owned())
    );
    println!(
        "cargo:rustc-env=CHANNEL={}",
        std::env::var("CHANNEL").unwrap_or("nightly".to_owned())
    );
    println!(
        "cargo:rustc-env=TARGET={}",
        std::env::var("TARGET").unwrap()
    );

    // CI sets BUILDDATE once per workflow run, so every platform of a build carries the same
    // version even when one of them is rebuilt on a later day.
    let build_date = std::env::var("BUILDDATE")
        .ok()
        .filter(|date| !date.is_empty())
        .unwrap_or_else(|| ::chrono::Local::now().format("%y%m%d").to_string());
    assert!(
        build_date.len() == 6 && build_date.bytes().all(|b| b.is_ascii_digit()),
        "BUILDDATE must be YYMMDD, got {build_date:?}"
    );
    println!("cargo:rustc-env=BUILDDATE={}", build_date);
    println!(
        "cargo:rustc-env=VERSION_EXTEND={}",
        std::env::var("VERSION_EXTEND")
            .map(|s| format!(".{}", s))
            .unwrap_or("".to_owned())
    );

    println!("cargo:rerun-if-changed=protos");
}
