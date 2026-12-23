use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=assets/icon.ico");
    println!("cargo:rerun-if-changed=assets/app.rc");
    println!("cargo:rerun-if-changed=assets/app.manifest");

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os != "windows" {
        return;
    }

    let icon_path = PathBuf::from("assets/icon.ico");
    let rc_path = PathBuf::from("assets/app.rc");
    if !icon_path.exists() || !rc_path.exists() {
        println!("cargo:warning=assets/icon.ico or assets/app.rc missing; exe icon skipped.");
        return;
    }

    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    let profile = env::var("PROFILE").unwrap_or_default();
    let require_admin = profile == "release";
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR missing"));

    if target_env == "msvc" {
        let res_file = out_dir.join("proxydesk.res");
        let mut cmd = Command::new("rc.exe");
        cmd.args(["/nologo", "/I", "assets"]);
        if require_admin {
            cmd.arg("/DREQUIRE_ADMIN");
        }
        let status = cmd
            .args([
                "/fo",
                res_file.to_str().expect("invalid OUT_DIR path"),
                "assets/app.rc",
            ])
            .status();

        match status {
            Ok(s) if s.success() => {
                println!("cargo:rustc-link-arg-bin=ProxyDesk={}", res_file.display());
            }
            _ => {
                println!("cargo:warning=rc.exe failed; exe icon was not embedded.");
            }
        }
    } else {
        let res_obj = out_dir.join("proxydesk_res.o");
        let mut cmd = Command::new("windres");
        cmd.args(["-I", "assets"]);
        if require_admin {
            cmd.arg("-DREQUIRE_ADMIN");
        }
        let status = cmd
            .args([
                "assets/app.rc",
                "-O",
                "coff",
                "-o",
                res_obj.to_str().expect("invalid OUT_DIR path"),
            ])
            .status();

        match status {
            Ok(s) if s.success() => {
                println!("cargo:rustc-link-arg-bin=ProxyDesk={}", res_obj.display());
            }
            _ => {
                println!("cargo:warning=windres failed; exe icon was not embedded.");
            }
        }
    }
}
