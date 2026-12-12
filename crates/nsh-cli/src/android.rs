//! Android apps without Gradle: the APK is assembled from the prebuilt
//! runtime (`classes.dex`, `libnsh.so` per ABI) and the app bundle with the
//! SDK's build tools (`aapt2`, `zipalign`, `apksigner`).

use std::{
    env, fs,
    io::{Read as _, Write as _},
    path::{Path, PathBuf},
    process::Command,
};

use anyhow::{Context as _, bail};

/// Minimum Android version (API 28, Android 9), as the runtime is built.
pub(crate) const MIN_SDK: u32 = 28;
const TARGET_SDK: u32 = 35;
/// The ABIs the runtime is built for: `nsh package --abi`'s values.
pub(crate) const ABIS: [&str; 3] = ["arm64-v8a", "armeabi-v7a", "x86_64"];
/// The ABIs `nsh package` puts into an APK unless `--abi` names others:
/// the 64-bit and 32-bit processes of phones (`--run` adds the device's,
/// an emulator's `x86_64`).
pub(crate) const DEFAULT_ABIS: [&str; 2] = ["arm64-v8a", "armeabi-v7a"];

/// The Android SDK.
pub(crate) struct Sdk {
    root: PathBuf,
    build_tools: PathBuf,
}

impl Sdk {
    pub(crate) fn find() -> anyhow::Result<Sdk> {
        let root = ["ANDROID_HOME", "ANDROID_SDK_ROOT"]
            .iter()
            .find_map(env::var_os)
            .map(PathBuf::from)
            // Android Studio's default place.
            .or_else(|| {
                if cfg!(windows) {
                    env::var_os("LOCALAPPDATA").map(|d| PathBuf::from(d).join("Android/Sdk"))
                } else {
                    env::var_os("HOME").map(|h| PathBuf::from(h).join("Library/Android/sdk"))
                }
            })
            .filter(|p| p.exists())
            .context("Android SDK not found: install it and set ANDROID_HOME")?;
        let build_tools = newest(&root.join("build-tools"))
            .context("no SDK build-tools: install them with `sdkmanager \"build-tools;35.0.1\"`")?;
        Ok(Sdk { root, build_tools })
    }

    fn android_jar(&self) -> anyhow::Result<PathBuf> {
        let jar = self
            .root
            .join(format!("platforms/android-{TARGET_SDK}/android.jar"));
        if !jar.exists() {
            bail!(
                "{} missing: install it with `sdkmanager \"platforms;android-{TARGET_SDK}\"`",
                jar.display()
            );
        }
        Ok(jar)
    }

    pub(crate) fn adb(&self) -> PathBuf {
        self.root.join("platform-tools/adb")
    }

    /// A cargo command set up to cross-compile for `triple` with the NDK
    /// (`ANDROID_NDK_HOME`, else the newest NDK of the SDK): an app's own
    /// `libnsh.so` (`rust_app.rs`).
    pub(crate) fn ndk_cargo(&self, triple: &str) -> anyhow::Result<Command> {
        let toolchain = self.ndk_toolchain()?;
        let bin = toolchain.join("bin");
        // On Windows the NDK's per-target compilers are batch files.
        let script = if cfg!(windows) { ".cmd" } else { "" };
        // ARMv7's compilers are named `armv7a-linux-androideabi`, the
        // others after Rust's triple.
        let clang_target = match triple {
            "armv7-linux-androideabi" => "armv7a-linux-androideabi",
            other => other,
        };
        let clang = bin.join(format!("{clang_target}{MIN_SDK}-clang{script}"));
        let env_triple = triple.replace('-', "_");
        let mut cmd = Command::new(env::var_os("CARGO").unwrap_or_else(|| "cargo".into()));
        cmd.env(format!("CC_{env_triple}"), &clang)
            .env(format!("AR_{env_triple}"), bin.join("llvm-ar"))
            .env(
                format!("CARGO_TARGET_{}_LINKER", env_triple.to_uppercase()),
                &clang,
            )
            // bindgen splits this variable like a shell: quoted, with forward slashes,
            // so that the backslashes and spaces of a Windows path survive.
            .env(
                format!("BINDGEN_EXTRA_CLANG_ARGS_{env_triple}"),
                format!(
                    "--sysroot=\"{}\" --target={}28 -resource-dir=\"{}\"",
                    toolchain
                        .join("sysroot")
                        .display()
                        .to_string()
                        .replace('\\', "/"),
                        clang_target,
                    env::var("LIBCLANG_RESOURCE_DIR").expect("LIBCLANG_RESOURCE_DIR is required")
                ),
            );
        Ok(cmd)
    }

    /// The NDK's LLVM toolchain (`ANDROID_NDK_HOME`, else the newest NDK of
    /// the SDK).
    fn ndk_toolchain(&self) -> anyhow::Result<PathBuf> {
        let ndk = match env::var_os("ANDROID_NDK_HOME") {
            Some(ndk) => PathBuf::from(ndk),
            None => newest(&self.root.join("ndk"))
                .context("no NDK in the SDK: install it with `sdkmanager \"ndk;<version>\"`")?,
        };
        // The NDK's "darwin-x86_64" toolchain is universal.
        let host = if cfg!(target_os = "macos") {
            "darwin-x86_64"
        } else if cfg!(windows) {
            "windows-x86_64"
        } else {
            "linux-x86_64"
        };
        Ok(ndk.join("toolchains/llvm/prebuilt").join(host))
    }

    /// Writes `library` to `to` without the symbols nothing links against
    /// (the dynamic ones, `JNI_OnLoad` and the natives, stay): an app's
    /// release `libnsh.so`, which APKs store uncompressed.
    pub(crate) fn strip(&self, library: &Path, to: &Path) -> anyhow::Result<()> {
        run(Command::new(self.ndk_toolchain()?.join("bin/llvm-strip"))
            .arg("--strip-unneeded")
            .arg("-o")
            .arg(to)
            .arg(library))
    }

    fn tool(&self, name: &str) -> PathBuf {
        // On Windows, the Java tools are batch files.
        if cfg!(windows) && name == "apksigner" {
            return self.build_tools.join("apksigner.bat");
        }
        self.build_tools.join(name)
    }
}

fn newest(dir: &Path) -> Option<PathBuf> {
    let mut versions: Vec<PathBuf> = fs::read_dir(dir)
        .ok()?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.is_dir())
        .collect();
    versions.sort_by_key(|p| {
        p.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
            .split(['.', '-'])
            .map(|part| part.parse::<u64>().unwrap_or(0))
            .collect::<Vec<_>>()
    });
    versions.pop()
}

/// What goes into an APK.
pub(crate) struct Apk<'a> {
    pub(crate) package: &'a str,
    pub(crate) label: &'a str,
    pub(crate) version_name: &'a str,
    pub(crate) version_code: u32,
    /// `com.longbridge.nsh.DevActivity` or `com.longbridge.nsh.AppActivity`.
    pub(crate) activity: &'a str,
    /// Development builds: debuggable, cleartext HTTP (the dev server).
    pub(crate) dev: bool,
    /// Let a packaged app connect to user-configured HTTP servers.
    pub(crate) allow_cleartext: bool,
    /// A Rust app: its `libnsh.so` has the root, which `AppActivity` runs
    /// instead of a bundle (manifest meta-data `com.longbridge.nsh.RUST`).
    pub(crate) rust: bool,
    /// `nsh.json` `"appearance": "dark"`: the window's theme is dark from
    /// the start (no light flash before the first frame).
    pub(crate) dark: bool,
    /// `classes.dex` and `lib/<abi>/libnsh.so`.
    pub(crate) runtime: &'a Path,
    /// The ABIs whose `libnsh.so` goes in, each of which the runtime must
    /// have (empty: every one it has).
    pub(crate) abis: &'a [String],
    /// Launcher icon (square PNG).
    pub(crate) icon: Option<&'a Path>,
    /// Android TV launcher banner (16:9 PNG).
    pub(crate) tv_banner: Option<&'a Path>,
    /// Files under `assets/` in the APK: (path in the APK, contents).
    pub(crate) assets: Vec<(String, Vec<u8>)>,
    pub(crate) signing: Signing,
}

/// How to sign the APK.
pub(crate) enum Signing {
    /// `~/.android/debug.keystore`, created if missing.
    Debug,
    /// A release keystore.
    Keystore {
        path: PathBuf,
        alias: String,
        password: String,
    },
}

pub(crate) fn build_apk(sdk: &Sdk, apk: &Apk<'_>, out: &Path) -> anyhow::Result<()> {
    let work = out.with_extension("apk-work");
    if work.exists() {
        fs::remove_dir_all(&work)?;
    }
    fs::create_dir_all(&work)?;

    // Resources: the launcher icon and, when configured, the TV banner.
    let mut flat = Vec::new();
    let compiled = work.join("compiled");
    if apk.icon.is_some() || apk.tv_banner.is_some() {
        fs::create_dir_all(&compiled)?;
    }
    if let Some(icon) = apk.icon {
        let res = work.join("res").join("mipmap-xxxhdpi");
        fs::create_dir_all(&res)?;
        resize_png(icon, &res.join("ic_launcher.png"), 192)?;
        run(Command::new(sdk.tool("aapt2"))
            .arg("compile")
            .arg(res.join("ic_launcher.png"))
            .arg("-o")
            .arg(&compiled))?;
        for entry in fs::read_dir(&compiled)? {
            flat.push(entry?.path());
        }
    }
    if let Some(banner) = apk.tv_banner {
        let res = work.join("res").join("drawable-xhdpi").join("tv_banner.png");
        copy_tv_banner(banner, &res)?;
        run(Command::new(sdk.tool("aapt2"))
            .arg("compile")
            .arg(&res)
            .arg("-o")
            .arg(&compiled))?;
        for entry in fs::read_dir(&compiled)? {
            let path = entry?.path();
            if !flat.contains(&path) {
                flat.push(path);
            }
        }
    }

    let manifest = work.join("AndroidManifest.xml");
    fs::write(&manifest, manifest_xml(apk))?;
    let base = work.join("base.apk");
    let mut link = Command::new(sdk.tool("aapt2"));
    link.arg("link")
        .arg("-o")
        .arg(&base)
        .arg("-I")
        .arg(sdk.android_jar()?)
        .arg("--manifest")
        .arg(&manifest)
        .args(["--min-sdk-version", &MIN_SDK.to_string()])
        .args(["--target-sdk-version", &TARGET_SDK.to_string()])
        .args(["--version-code", &apk.version_code.to_string()])
        .args(["--version-name", apk.version_name]);
    if apk.dev {
        link.arg("--debug-mode");
    }
    link.args(&flat);
    run(&mut link)?;

    // Code, native libraries and app files.
    let unaligned = work.join("unaligned.apk");
    add_files(&base, &unaligned, apk)?;
    let aligned = work.join("aligned.apk");
    // `-P 16`: shared libraries on 16 KB pages (Android 15 devices).
    run(Command::new(sdk.tool("zipalign"))
        .args(["-P", "16", "-f", "4"])
        .arg(&unaligned)
        .arg(&aligned))?;
    sign(sdk, &apk.signing, &aligned)?;
    fs::rename(&aligned, out)?;
    fs::remove_dir_all(&work)?;
    Ok(())
}

fn manifest_xml(apk: &Apk<'_>) -> String {
    let icon = if apk.icon.is_some() {
        r#" android:icon="@mipmap/ic_launcher""#
    } else {
        ""
    };
    let cleartext = if apk.dev || apk.allow_cleartext {
        r#" android:usesCleartextTraffic="true""#
    } else {
        ""
    };
    let (tv_features, banner, tv_launcher) = if apk.tv_banner.is_some() {
        (
            r#"
    <uses-feature android:name="android.software.leanback" android:required="false" />
    <uses-feature android:name="android.hardware.touchscreen" android:required="false" />"#,
            r#" android:banner="@drawable/tv_banner""#,
            r#"
            <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <category android:name="android.intent.category.LEANBACK_LAUNCHER" />
            </intent-filter>"#,
        )
    } else {
        ("", "", "")
    };
    let rust = if apk.rust {
        "\n        <meta-data android:name=\"com.longbridge.nsh.RUST\" android:value=\"true\" />"
    } else {
        ""
    };
    let label = apk
        .label
        .replace('&', "&amp;")
        .replace('"', "&quot;")
        .replace('<', "&lt;");
    format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="{package}">{tv_features}
    <uses-permission android:name="android.permission.INTERNET" />
    <uses-permission android:name="android.permission.ACCESS_NETWORK_STATE" />
    <uses-permission android:name="android.permission.FOREGROUND_SERVICE" />
    <uses-permission android:name="android.permission.FOREGROUND_SERVICE_DATA_SYNC" />
    <uses-permission android:name="android.permission.FOREGROUND_SERVICE_MEDIA_PLAYBACK" />
    <uses-permission android:name="android.permission.POST_NOTIFICATIONS" />
    <uses-permission android:name="android.permission.RUN_USER_INITIATED_JOBS" />
    <uses-permission android:name="android.permission.RECEIVE_BOOT_COMPLETED" />
    <application android:label="{label}"{icon}{cleartext}{banner}
        android:extractNativeLibs="false"
        android:enableOnBackInvokedCallback="true"
        android:supportsRtl="true"
        android:theme="@android:style/Theme.Material{theme}.NoActionBar">{rust}
        <activity android:name="{activity}" android:exported="true"
            android:supportsPictureInPicture="true"
            android:windowSoftInputMode="adjustResize"
            android:configChanges="orientation|screenSize|screenLayout|smallestScreenSize|keyboard|keyboardHidden|navigation|uiMode|density|fontScale|locale|layoutDirection">
            <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <category android:name="android.intent.category.LAUNCHER" />
            </intent-filter>
{tv_launcher}
        </activity>
        <service android:name="com.longbridge.nsh.PlaybackForegroundService"
            android:exported="false" android:stopWithTask="false"
            android:foregroundServiceType="mediaPlayback" />
        <service android:name="com.longbridge.nsh.DownloadForegroundService"
            android:exported="false" android:stopWithTask="false"
            android:foregroundServiceType="dataSync" />
        <service android:name="com.longbridge.nsh.DownloadJobService"
            android:permission="android.permission.BIND_JOB_SERVICE"
            android:exported="false" />
    </application>
</manifest>
"#,
        package = apk.package,
        activity = apk.activity,
        theme = if apk.dark { "" } else { ".Light" },
        tv_features = tv_features,
        banner = banner,
        tv_launcher = tv_launcher,
    )
}

/// Checks the geometry of the landscape PNG shown by Android TV launchers.
fn validate_tv_banner_dimensions(src: &Path, width: u32, height: u32) -> anyhow::Result<()> {
    if width < 320 || height < 180 || u64::from(width) * 9 != u64::from(height) * 16 {
        bail!(
            "Android TV banner {} must be a 16:9 PNG at least 320 × 180 (got {width} × {height})",
            src.display()
        );
    }
    Ok(())
}

/// Reads and decodes a PNG by its contents, regardless of its file extension.
fn read_tv_banner(src: &Path) -> anyhow::Result<image::DynamicImage> {
    let mut reader = image::ImageReader::open(src)
        .with_context(|| format!("read Android TV banner {}", src.display()))?;
    // `ImageReader::open` guesses from the extension. Clear that guess before
    // examining the file signature so a renamed or mislabeled file cannot
    // masquerade as a PNG.
    reader.clear_format();
    let reader = reader
        .with_guessed_format()
        .with_context(|| format!("detect Android TV banner format {}", src.display()))?;
    if reader.format() != Some(image::ImageFormat::Png) {
        bail!("Android TV banner {} must contain PNG image data", src.display());
    }
    reader
        .decode()
        .with_context(|| format!("decode Android TV banner {}", src.display()))
}

/// Validates the authored banner and writes its xhdpi 320 × 180 resource.
fn copy_tv_banner(src: &Path, dest: &Path) -> anyhow::Result<()> {
    let image = read_tv_banner(src)?;
    let (width, height) = (image.width(), image.height());
    validate_tv_banner_dimensions(src, width, height)?;
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)?;
    }
    image
        .resize_exact(320, 180, image::imageops::FilterType::Lanczos3)
        .save_with_format(dest, image::ImageFormat::Png)
        .with_context(|| format!("write Android TV banner {}", dest.display()))?;
    Ok(())
}

/// Copies `base` (manifest, resources) and adds the dex, the libraries
/// (stored: the system maps them in place) and the assets.
fn add_files(base: &Path, out: &Path, apk: &Apk<'_>) -> anyhow::Result<()> {
    use zip::{CompressionMethod, ZipArchive, ZipWriter, write::SimpleFileOptions};
    let mut input = ZipArchive::new(fs::File::open(base)?)?;
    let mut zip = ZipWriter::new(fs::File::create(out)?);
    for i in 0..input.len() {
        zip.raw_copy_file(input.by_index_raw(i)?)?;
    }
    let deflate = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
    let stored = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
    zip.start_file("classes.dex", deflate)?;
    let mut dex = Vec::new();
    fs::File::open(apk.runtime.join("classes.dex"))
        .context("runtime classes.dex missing")?
        .read_to_end(&mut dex)?;
    zip.write_all(&dex)?;
    let libs = apk.runtime.join("lib");
    let mut available = Vec::new();
    for entry in fs::read_dir(&libs).with_context(|| format!("read {}", libs.display()))? {
        let abi_dir = entry?.path();
        if abi_dir.join("libnsh.so").exists() {
            available.push(
                abi_dir
                    .file_name()
                    .context("abi")?
                    .to_string_lossy()
                    .into_owned(),
            );
        }
    }
    available.sort();
    if available.is_empty() {
        bail!("no libnsh.so in {}", libs.display());
    }
    let abis = if apk.abis.is_empty() {
        &available[..]
    } else {
        apk.abis
    };
    for abi in abis {
        if !available.contains(abi) {
            bail!(
                "the Android runtime has no libnsh.so for {abi} (it has {})",
                available.join(", ")
            );
        }
        let abi_dir = libs.join(abi);
        let mut libraries = Vec::new();
        for entry in fs::read_dir(&abi_dir)? {
            let entry = entry?;
            let path = entry.path();
            if entry.file_type()?.is_file()
                && path.extension().is_some_and(|extension| extension == "so")
            {
                libraries.push(path);
            }
        }
        libraries.sort();
        for library in libraries {
            let name = library.file_name().context("native library name")?;
            zip.start_file(format!("lib/{abi}/{}", name.to_string_lossy()), stored)?;
            zip.write_all(&fs::read(&library)?)?;
        }
    }
    for (path, bytes) in &apk.assets {
        // Bytecode and images are compressed already or small.
        zip.start_file(format!("assets/{path}"), deflate)?;
        zip.write_all(bytes)?;
    }
    zip.finish()?;
    Ok(())
}

fn sign(sdk: &Sdk, signing: &Signing, apk: &Path) -> anyhow::Result<()> {
    let (keystore, alias, password) = match signing {
        Signing::Debug => (
            debug_keystore()?,
            "androiddebugkey".to_owned(),
            "android".to_owned(),
        ),
        Signing::Keystore {
            path,
            alias,
            password,
        } => (path.clone(), alias.clone(), password.clone()),
    };
    run(Command::new(sdk.tool("apksigner"))
        .args(["sign", "--ks"])
        .arg(&keystore)
        .args(["--ks-key-alias", &alias])
        .args(["--ks-pass", &format!("pass:{password}")])
        .args(["--key-pass", &format!("pass:{password}")])
        .arg(apk))
}

/// The standard debug keystore, created like Android Studio does.
fn debug_keystore() -> anyhow::Result<PathBuf> {
    let home = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
    let dir = PathBuf::from(env::var_os(home).context(home)?).join(".android");
    let path = dir.join("debug.keystore");
    if !path.exists() {
        fs::create_dir_all(&dir)?;
        run(Command::new("keytool")
            .args(["-genkeypair", "-keystore"])
            .arg(&path)
            .args([
                "-storepass",
                "android",
                "-alias",
                "androiddebugkey",
                "-keypass",
                "android",
                "-keyalg",
                "RSA",
                "-keysize",
                "2048",
                "-validity",
                "10000",
                "-dname",
                "CN=Android Debug,O=Android,C=US",
            ]))
        .context("create the debug keystore (is a JDK installed?)")?;
    }
    Ok(path)
}

fn resize_png(src: &Path, dest: &Path, size: u32) -> anyhow::Result<()> {
    let image = image::open(src).with_context(|| format!("read {}", src.display()))?;
    image
        .resize_exact(size, size, image::imageops::FilterType::Lanczos3)
        .save(dest)?;
    Ok(())
}

fn run(cmd: &mut Command) -> anyhow::Result<()> {
    let output = cmd
        .output()
        .with_context(|| format!("run {:?}", cmd.get_program()))?;
    if !output.status.success() {
        bail!(
            "{} failed:\n{}{}",
            Path::new(cmd.get_program()).display(),
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
    Ok(())
}

/// The serial of a running device or emulator (the first one).
pub(crate) fn device(sdk: &Sdk) -> anyhow::Result<String> {
    let output = Command::new(sdk.adb()).arg("devices").output()?;
    let text = String::from_utf8_lossy(&output.stdout);
    text.lines()
        .skip(1)
        .filter_map(|l| l.split_once('\t'))
        .find(|(_, state)| *state == "device")
        .map(|(serial, _)| serial.to_owned())
        .context("no Android device or emulator connected (see `adb devices`)")
}

/// The ABIs `serial` runs, preferred first (`ro.product.cpu.abilist`).
pub(crate) fn device_abis(sdk: &Sdk, serial: &str) -> anyhow::Result<Vec<String>> {
    let list = adb(sdk, serial, &["shell", "getprop", "ro.product.cpu.abilist"])?;
    Ok(list
        .trim()
        .split(',')
        .filter(|abi| !abi.is_empty())
        .map(str::to_owned)
        .collect())
}

/// A port of the device forwarded to this machine (`adb reverse`), removed
/// when dropped, however the command ends (Ctrl-C too: it is
/// [`ui::Stoppable`] meanwhile): a dev host left on the device would
/// otherwise reach the next dev server on that port, of whatever app.
pub(crate) struct Reverse {
    adb: PathBuf,
    serial: String,
    port: String,
    _stoppable: crate::ui::Stoppable,
}

impl Reverse {
    pub(crate) fn add(sdk: &Sdk, serial: &str, port: u16) -> anyhow::Result<Reverse> {
        let port = format!("tcp:{port}");
        adb(sdk, serial, &["reverse", &port, &port])?;
        Ok(Reverse {
            adb: sdk.adb(),
            serial: serial.to_owned(),
            port,
            _stoppable: crate::ui::Stoppable::new(),
        })
    }
}

impl Drop for Reverse {
    fn drop(&mut self) {
        let removed = Command::new(&self.adb)
            .args(["-s", &self.serial, "reverse", "--remove", &self.port])
            .output();
        if !removed.is_ok_and(|o| o.status.success()) {
            crate::ui::debug(format!(
                "could not remove the adb reverse of {} on {}",
                self.port, self.serial
            ));
        }
    }
}

pub(crate) fn adb(sdk: &Sdk, serial: &str, args: &[&str]) -> anyhow::Result<String> {
    let output = Command::new(sdk.adb())
        .args(["-s", serial])
        .args(args)
        .output()
        .context("run adb")?;
    if !output.status.success() {
        bail!(
            "adb {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

#[cfg(test)]
mod tests {
    use std::fs;

    #[test]
    fn a_rust_app_runs_its_root() {
        let apk = |rust| super::Apk {
            package: "com.example.app",
            label: "App",
            version_name: "1.0",
            version_code: 1,
            activity: "com.longbridge.nsh.AppActivity",
            dev: false,
            allow_cleartext: false,
            rust,
            dark: false,
            runtime: std::path::Path::new("."),
            abis: &[],
            icon: None,
            tv_banner: None,
            assets: Vec::new(),
            signing: super::Signing::Debug,
        };
        // `AppActivity` reads it from the application's meta-data.
        let flag = r#"<meta-data android:name="com.longbridge.nsh.RUST" android:value="true" />"#;
        let manifest = super::manifest_xml(&apk(true));
        assert!(manifest.contains(flag), "{manifest}");
        let application = manifest.find("<application").unwrap();
        let activity = manifest.find("<activity").unwrap();
        let at = manifest.find(flag).unwrap();
        assert!(application < at && at < activity, "{manifest}");
        assert!(!super::manifest_xml(&apk(false)).contains("com.longbridge.nsh.RUST"));
    }

    fn base_apk() -> super::Apk<'static> {
        super::Apk {
            package: "com.example.app",
            label: "App",
            version_name: "1.0",
            version_code: 1,
            activity: "com.longbridge.nsh.AppActivity",
            dev: false,
            allow_cleartext: false,
            rust: false,
            dark: false,
            runtime: std::path::Path::new("."),
            abis: &[],
            icon: None,
            tv_banner: None,
            assets: Vec::new(),
            signing: super::Signing::Debug,
        }
    }

    #[test]
    fn cleartext_is_opt_in_and_tv_launcher_is_additive() {
        let baseline = super::manifest_xml(&base_apk());
        assert!(!baseline.contains("usesCleartextTraffic=\"true\""));
        assert!(baseline.contains("android.intent.category.LAUNCHER"));
        assert!(!baseline.contains("LEANBACK_LAUNCHER"));

        let opted_in = super::Apk {
            allow_cleartext: true,
            ..base_apk()
        };
        assert!(super::manifest_xml(&opted_in).contains("usesCleartextTraffic=\"true\""));

        let dev = super::Apk {
            dev: true,
            ..base_apk()
        };
        assert!(super::manifest_xml(&dev).contains("usesCleartextTraffic=\"true\""));

        let tv = super::Apk {
            tv_banner: Some(std::path::Path::new("banner.png")),
            ..base_apk()
        };
        let manifest = super::manifest_xml(&tv);
        assert!(manifest.contains("android.software.leanback"));
        assert!(manifest.contains("android.hardware.touchscreen\" android:required=\"false\""));
        assert!(manifest.contains("android:banner=\"@drawable/tv_banner\""));
        assert!(manifest.contains("android.intent.category.LEANBACK_LAUNCHER"));
        assert!(manifest.contains("android.intent.category.LAUNCHER"));
    }

    #[test]
    fn manifest_declares_network_state_for_uidt_network_constraint() {
        let manifest = super::manifest_xml(&base_apk());
        assert!(manifest.contains(
            r#"<uses-permission android:name="android.permission.ACCESS_NETWORK_STATE" />"#
        ));
    }

    #[test]
    fn tv_banner_dimensions_are_minimum_16_by_9() {
        assert!(
            super::validate_tv_banner_dimensions(std::path::Path::new("banner.png"), 1280, 720)
                .is_ok()
        );
        assert!(
            super::validate_tv_banner_dimensions(std::path::Path::new("banner.png"), 320, 181)
                .is_err()
        );
        assert!(
            super::validate_tv_banner_dimensions(std::path::Path::new("banner.png"), 160, 90)
                .is_err()
        );
    }

    #[test]
    fn tv_banner_format_is_detected_from_image_contents() {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "nsh-tv-banner-format-{}-{unique}",
            std::process::id()
        ));
        fs::create_dir(&root).unwrap();

        // A real PNG with a misleading extension remains accepted.
        let png_named_jpg = root.join("actual-png.jpg");
        image::RgbaImage::from_pixel(320, 180, image::Rgba([0, 0, 0, 255]))
            .save_with_format(&png_named_jpg, image::ImageFormat::Png)
            .unwrap();
        assert_eq!(
            {
                let image = super::read_tv_banner(&png_named_jpg).unwrap();
                (image.width(), image.height())
            },
            (320, 180)
        );

        // A non-image carrying the expected suffix is rejected by its bytes.
        let mislabeled = root.join("not-a-png.png");
        fs::write(&mislabeled, b"not a PNG image").unwrap();
        let error = super::read_tv_banner(&mislabeled).unwrap_err();
        assert!(error.to_string().contains("must contain PNG"), "{error:#}");

        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn tv_banner_is_resized_for_xhdpi_without_changing_source() {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "nsh-tv-banner-xhdpi-{}-{unique}",
            std::process::id()
        ));
        fs::create_dir(&root).unwrap();

        let source = root.join("source.png");
        image::RgbaImage::from_pixel(1280, 720, image::Rgba([16, 32, 48, 255]))
            .save_with_format(&source, image::ImageFormat::Png)
            .unwrap();
        let original = fs::read(&source).unwrap();
        let destination = root.join("drawable-xhdpi/tv_banner.png");
        super::copy_tv_banner(&source, &destination).unwrap();

        assert_eq!(image::image_dimensions(&destination).unwrap(), (320, 180));
        assert_eq!(fs::read(&source).unwrap(), original);
        fs::remove_dir_all(&root).unwrap();
    }
}
