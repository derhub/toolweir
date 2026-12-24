//! Builds the guest module (`guest/`) to wasm32-unknown-unknown and hands its path to
//! the crate. The C sources of QuickJS need a clang with the wasm32 target and LLVM's
//! own archiver: Apple's `ar` writes an empty library for wasm objects.

use std::env;
use std::error::Error;
use std::path::{Path, PathBuf};
use std::process::Command;

const TARGET: &str = "wasm32-unknown-unknown";
const CC: &str = "CC_wasm32_unknown_unknown";
const AR: &str = "AR_wasm32_unknown_unknown";
const CFLAGS: &str = "CFLAGS_wasm32_unknown_unknown";
/// Directories Homebrew's `llvm` formula links nowhere on PATH.
const HOMEBREW_LLVM: [&str; 2] = ["/opt/homebrew/opt/llvm/bin", "/usr/local/opt/llvm/bin"];
/// Set for the host build; each would change or redirect the guest build.
const HOST_ONLY: [&str; 6] = [
    "CARGO_BUILD_TARGET",
    "CARGO_ENCODED_RUSTFLAGS",
    "CARGO_TARGET_DIR",
    "RUSTC_WORKSPACE_WRAPPER",
    "RUSTFLAGS",
    "CARGO_BUILD_RUSTFLAGS",
];

fn main() -> Result<(), Box<dyn Error>> {
    for input in ["src", "include", "Cargo.toml", "Cargo.lock"] {
        println!("cargo::rerun-if-changed=guest/{input}");
    }
    for var in [CC, AR, CFLAGS, "WASI_SDK_PATH", "PATH"] {
        println!("cargo::rerun-if-env-changed={var}");
    }
    let guest = PathBuf::from(env::var("CARGO_MANIFEST_DIR")?).join("guest");
    let target_dir = PathBuf::from(env::var("OUT_DIR")?).join("guest");
    let (cc, ar) = tools()?;

    // Machine paths would otherwise end up in panic messages and C asserts, and with them
    // in the module hash that every run records.
    let (cargo_home, sysroot) = (cargo_home()?, sysroot()?);
    let remap = |flag: &str| {
        [
            (&guest, "guest"),
            (&cargo_home, "cargo"),
            (&sysroot, "rust"),
            (&target_dir, "build"),
        ]
        .map(|(from, to)| format!("{flag}={}={to}", from.display()))
    };
    let cflags = format!(
        "-D__wasi__ -isystem {} {} {}",
        guest.join("include").display(),
        remap("-ffile-prefix-map").join(" "),
        env::var(CFLAGS).unwrap_or_default(),
    );

    let mut cargo = Command::new(env::var("CARGO")?);
    for var in HOST_ONLY {
        cargo.env_remove(var);
    }
    let status = cargo
        .current_dir(&guest)
        .args(["build", "--release", "--locked", "--target", TARGET])
        .arg("--target-dir")
        .arg(&target_dir)
        .env(CC, cc)
        .env(AR, ar)
        .env(CFLAGS, cflags)
        .env(
            "CARGO_ENCODED_RUSTFLAGS",
            remap("--remap-path-prefix").join("\u{1f}"),
        )
        .status()?;
    if !status.success() {
        return Err(format!(
            "building the guest module failed; it needs `rustup target add {TARGET}` and an \
             LLVM clang and llvm-ar (see crates/tw-sandbox/README.md)"
        )
        .into());
    }
    let module = target_dir.join(TARGET).join("release/tw_guest.wasm");
    println!("cargo::rustc-env=TW_GUEST_MODULE={}", module.display());
    Ok(())
}

/// The C compiler and archiver: the caller's `CC_*` and `AR_*`, then wasi-sdk, then an
/// `llvm-ar` on PATH or from Homebrew. A clang beside the archiver is preferred.
fn tools() -> Result<(PathBuf, PathBuf), Box<dyn Error>> {
    let wasi_sdk = env::var_os("WASI_SDK_PATH").map(|sdk| PathBuf::from(sdk).join("bin"));
    let path = env::var_os("PATH").unwrap_or_default();
    let ar = env::var_os(AR).map(PathBuf::from).or_else(|| {
        wasi_sdk
            .into_iter()
            .chain(env::split_paths(&path))
            .chain(HOMEBREW_LLVM.map(PathBuf::from))
            .map(|dir| dir.join("llvm-ar"))
            .find(|tool| tool.is_file())
    });
    let ar = ar.ok_or_else(|| {
        format!("no llvm-ar found: set WASI_SDK_PATH or {AR} (see crates/tw-sandbox/README.md)")
    })?;
    let beside = ar.parent().unwrap_or(Path::new("")).join("clang");
    let cc = match env::var_os(CC) {
        Some(cc) => PathBuf::from(cc),
        None if beside.is_file() => beside,
        None => PathBuf::from("clang"),
    };
    Ok((cc, ar))
}

fn sysroot() -> Result<PathBuf, Box<dyn Error>> {
    let rustc = Command::new(env::var("RUSTC")?)
        .args(["--print", "sysroot"])
        .output()?;
    Ok(PathBuf::from(String::from_utf8(rustc.stdout)?.trim()))
}

fn cargo_home() -> Result<PathBuf, Box<dyn Error>> {
    if let Some(home) = env::var_os("CARGO_HOME") {
        return Ok(PathBuf::from(home));
    }
    let home = env::home_dir().ok_or("no home directory to find the cargo registry in")?;
    Ok(home.join(".cargo"))
}
