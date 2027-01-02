//! Compiles `src/cxx_guard.cpp` for Windows with the MSVC toolchain: the C++
//! exception barrier around calls into `msftedit.dll` (`src/cxx_guard.rs`).
//! Its `try`/`catch` needs MSVC's C++ exception model; with another toolchain
//! the calls are made without it (`nsh_cxx_guard` unset).

// Reviewed explicit source unit-lib test use only. The ordinary product
// compilation never receives this marker; Cargo re-runs this script when
// the marker is removed, so the link argument is absent from product output.
const SOURCE_TEST_MANIFEST: &str = "RF_NSH_SOURCE_LIBTEST_MANIFEST_V1";

/// `RT_MANIFEST`, and `CREATEPROCESS_MANIFEST_RESOURCE_ID`, the one the
/// loader reads for the process.
const RT_MANIFEST: u16 = 24;
const MANIFEST_ID: u16 = 1;

/// A `.res` file: the empty 32-byte entry every file starts with, then one
/// entry for the manifest (a header of the data size, the header size, the
/// type and name as ordinals, the data version, the memory flags
/// (`MOVEABLE | PURE`), the language (neutral), the version and the
/// characteristics, and the data padded to a DWORD).
fn manifest_res(manifest: &[u8]) -> Vec<u8> {
    fn entry(data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend((data.len() as u32).to_le_bytes());
        out.extend(32u32.to_le_bytes());
        for ordinal in [RT_MANIFEST, MANIFEST_ID] {
            out.extend(0xffffu16.to_le_bytes());
            out.extend(ordinal.to_le_bytes());
        }
        out.extend(0u32.to_le_bytes());
        out.extend(0x0030u16.to_le_bytes());
        out.extend(0u16.to_le_bytes());
        out.extend(0u32.to_le_bytes());
        out.extend(0u32.to_le_bytes());
        out.extend(data);
        out.resize(out.len().next_multiple_of(4), 0);
        out
    }
    let mut res = Vec::new();
    // The empty entry: type 0 and name 0.
    res.extend(0u32.to_le_bytes());
    res.extend(32u32.to_le_bytes());
    for _ in 0..2 {
        res.extend(0xffffu16.to_le_bytes());
        res.extend(0u16.to_le_bytes());
    }
    res.extend([0; 16]);
    res.extend(entry(manifest));
    res
}

fn source_test_manifest() {
    use std::{env, fs, path::PathBuf};
    println!("cargo:rerun-if-env-changed={SOURCE_TEST_MANIFEST}");
    let Some(marker) = env::var_os(SOURCE_TEST_MANIFEST) else { return; };
    assert_eq!(marker.to_str(), Some("source-libtest-only-v1"));
    assert_eq!(env::var("TARGET").as_deref(), Ok("x86_64-pc-windows-msvc"));
    assert_eq!(env::var("CARGO_CFG_TARGET_OS").as_deref(), Ok("windows"));
    assert_eq!(env::var("CARGO_CFG_TARGET_ENV").as_deref(), Ok("msvc"));
    assert_eq!(env::var("PROFILE").as_deref(), Ok("release"));
    assert_eq!(env::var("CARGO_PKG_NAME").as_deref(), Ok("nsh-platform-windows"));
    println!("cargo:rerun-if-changed=../nsh-windows-host/windows.manifest");
    let manifest = fs::read(
        PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").unwrap())
            .join("../nsh-windows-host/windows.manifest"),
    ).expect("read reviewed source-test manifest");
    assert_eq!(manifest.len(), 736);
    let res = PathBuf::from(env::var_os("OUT_DIR").unwrap())
        .join("source-libtest-manifest.res");
    fs::write(&res, manifest_res(&manifest)).expect("write source-test manifest resource");
    // The owned caller selects exactly cargo test --lib --no-run. Cargo's
    // rustc-link-arg-tests directive does not select this lib unit harness.
    println!("cargo:rustc-link-arg={}", res.display());
}

fn main() {
    source_test_manifest();
    println!("cargo:rerun-if-changed=src/cxx_guard.cpp");
    println!("cargo::rustc-check-cfg=cfg(nsh_cxx_guard)");
    let os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let env = std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if os == "windows" && env == "msvc" {
        cc::Build::new()
            .cpp(true)
            .file("src/cxx_guard.cpp")
            // Synchronous C++ exceptions, and functions with C linkage may
            // throw: `body` is a Rust function whose callee throws. `/Gy` puts
            // each function in its own COMDAT section so non-test binaries
            // dead-strip `nsh_cxx_guard_test_throw`.
            .flag("/EHs")
            .flag("/EHc-")
            .flag("/Gy")
            .compile("nsh_platform_windows_cxx_guard");
        println!("cargo:rustc-cfg=nsh_cxx_guard");
    }
}
