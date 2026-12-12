//! Android runtime builds: Rust (`libnsh.so`) with the NDK, Java with
//! `javac` + `d8` from the SDK, and Kotlin host sources with the compiler in
//! `KOTLIN_HOME`. No Gradle.

use std::{
    env, fs,
    io::Read as _,
    path::{Path, PathBuf},
    process::Command,
};

use anyhow::{Context as _, bail};
use sha2::{Digest as _, Sha256};

use crate::term;

/// ABIs built by default: phones' 64-bit and 32-bit processes, and the
/// emulators of x86-64 hosts.
pub(crate) const ABIS: [&str; 3] = ["arm64-v8a", "armeabi-v7a", "x86_64"];
/// Minimum Android API level (Android 9): hardware-accelerated shadow
/// layers and the `Typeface` weight API.
pub(crate) const MIN_SDK: u32 = 28;
/// The SDK platform compiled against.
pub(crate) const COMPILE_SDK: u32 = 35;

// Keep the Android host recipe in one place so its cache identity describes
// the flags actually passed to Kotlin, javac and d8. Bump the version if the
// compile order or generated artifacts change beyond these arguments.
const ANDROID_HOST_RECIPE_VERSION: u32 = 3;
const KOTLIN_CLASSPATH_FLAG: &str = "-classpath";
const KOTLIN_JAVA_SOURCE_ROOTS_FLAG: &str = "-Xjava-source-roots=";
const KOTLIN_JVM_TARGET_FLAG: &str = "-jvm-target";
const KOTLIN_JVM_TARGET: &str = "17";
const KOTLIN_OUTPUT_FLAG: &str = "-d";
const JAVAC_FLAGS: [&str; 5] = ["--release", "17", "-Xlint:-options", "-encoding", "UTF-8"];
const JAVAC_CLASSPATH_FLAG: &str = "-classpath";
const JAVAC_OUTPUT_FLAG: &str = "-d";
const JAR_CREATE_FLAG: &str = "cf";
const JAR_CHANGE_DIR_FLAG: &str = "-C";
const JAR_CLASSES_ENTRY: &str = ".";
const D8_MIN_API_FLAG: &str = "--min-api";
const D8_LIB_FLAG: &str = "--lib";
const D8_OUTPUT_FLAG: &str = "--output";
const STDLIB_PACKAGING_RECIPE: &str = "classes-jar-excludes-stdlib;dex-includes-stdlib-v1";

/// Locations of the Android SDK and NDK.
pub(crate) struct Sdk {
    pub(crate) root: PathBuf,
    pub(crate) ndk: PathBuf,
    pub(crate) build_tools: PathBuf,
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
            .context("Android SDK not found: set ANDROID_HOME")?;
        let ndk = match env::var_os("ANDROID_NDK_HOME") {
            Some(ndk) => PathBuf::from(ndk),
            None => {
                newest(&root.join("ndk")).context("no NDK in the SDK: install `ndk;<version>`")?
            }
        };
        let build_tools = newest(&root.join("build-tools")).context("no SDK build-tools")?;
        Ok(Sdk {
            root,
            ndk,
            build_tools,
        })
    }

    pub(crate) fn android_jar(&self) -> PathBuf {
        self.root
            .join(format!("platforms/android-{COMPILE_SDK}/android.jar"))
    }

    fn toolchain(&self) -> PathBuf {
        // The NDK's "darwin-x86_64" toolchain is universal.
        let host = if cfg!(target_os = "macos") {
            "darwin-x86_64"
        } else if cfg!(windows) {
            "windows-x86_64"
        } else {
            "linux-x86_64"
        };
        self.ndk.join("toolchains/llvm/prebuilt").join(host)
    }
}

/// The highest version-named subdirectory of `dir`.
fn newest(dir: &Path) -> Option<PathBuf> {
    let mut versions: Vec<PathBuf> = fs::read_dir(dir)
        .ok()?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.is_dir())
        .collect();
    let key = |p: &PathBuf| -> Vec<u64> {
        p.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
            .split(['.', '-'])
            .map(|part| part.parse().unwrap_or(0))
            .collect()
    };
    versions.sort_by_key(key);
    versions.pop()
}

fn triple(abi: &str) -> anyhow::Result<&'static str> {
    Ok(match abi {
        "arm64-v8a" => "aarch64-linux-android",
        "armeabi-v7a" => "armv7-linux-androideabi",
        "x86_64" => "x86_64-linux-android",
        other => bail!("unsupported ABI {other} (arm64-v8a, armeabi-v7a, x86_64)"),
    })
}

/// Repository root (this crate lives in `crates/xtask`).
pub(crate) fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// Builds `libnsh.so` for `abis` and `classes.dex` into
/// `target/android/<profile>[-dev]`, returning that directory.
///
/// Release libraries go into `lib/<abi>` without their symbol tables and
/// debug info, which APKs store uncompressed (a quarter of each library);
/// `symbols/<abi>` keeps them whole, for `ndk-stack`, Play Console and the
/// AAR (Gradle strips what it packages and keeps the symbols itself).
pub(crate) fn build(release: bool, dev: bool, abis: &[String]) -> anyhow::Result<PathBuf> {
    let sdk = Sdk::find()?;
    let profile = if release { "release" } else { "debug" };
    let out = root().join("target/android").join(if dev {
        format!("{profile}-dev")
    } else {
        profile.to_owned()
    });
    for abi in abis {
        let triple = triple(abi)?;
        let so = cargo_lib(&sdk, triple, abi, release, dev)?;
        check_alignment(&sdk, &so)?;
        let dest = out.join("lib").join(abi);
        fs::create_dir_all(&dest)?;
        // Unchanged files keep their times: `nsh run` rebuilds and
        // reinstalls the development host when they change.
        let dest = dest.join("libnsh.so");
        let symbols = out.join("symbols").join(abi).join("libnsh.so");
        if up_to_date(&dest, std::slice::from_ref(&so)) && (!release || symbols.exists()) {
            continue;
        }
        if release {
            fs::create_dir_all(symbols.parent().context("symbols directory")?)?;
            fs::copy(&so, &symbols)?;
            strip(&sdk, &so, &dest)?;
            check_alignment(&sdk, &dest)?;
        } else {
            fs::copy(&so, &dest)?;
        }
    }
    let host_dir = root().join("crates/nsh-platform-android");
    let java_dir = host_dir.join("java");
    let kotlin_dir = host_dir.join("kotlin");
    let mut sources = Vec::new();
    collect(&java_dir, &mut sources)?;
    if kotlin_dir.is_dir() {
        collect(&kotlin_dir, &mut sources)?;
    }
    // The directories too: removing a source changes its directory.
    let mut inputs = sources.clone();
    collect_dirs(&java_dir, &mut inputs)?;
    if kotlin_dir.is_dir() {
        collect_dirs(&kotlin_dir, &mut inputs)?;
    }
    let has_kotlin = sources
        .iter()
        .any(|source| source.extension().is_some_and(|e| e == "kt"));
    let kotlin_home = if has_kotlin {
        Some(
            env::var_os("KOTLIN_HOME")
                .map(PathBuf::from)
                .context("Android Kotlin sources require KOTLIN_HOME")?,
        )
    } else {
        None
    };
    let toolchain_identity = android_host_toolchain_identity(&sdk, kotlin_home.as_deref())?;
    let toolchain_stamp = out.join("android-host-toolchain.txt");
    let toolchain_matches =
        fs::read_to_string(&toolchain_stamp).is_ok_and(|saved| saved == toolchain_identity);
    let kotlin_output_ready = !has_kotlin || out.join("kotlin-stdlib.jar").exists();
    if !up_to_date(&out.join("classes.dex"), &inputs)
        || !out.join("classes.jar").exists()
        || !kotlin_output_ready
        || !toolchain_matches
    {
        let step = term::Step::start("compiling the Android host");
        java(&sdk, &out, &sources, kotlin_home.as_deref(), &java_dir)?;
        fs::write(&toolchain_stamp, toolchain_identity)?;
        step.done("compiled the Android host");
    }
    term::note(out.strip_prefix(root()).unwrap_or(&out).display());
    Ok(out)
}

fn android_host_toolchain_identity(
    sdk: &Sdk,
    kotlin_home: Option<&Path>,
) -> anyhow::Result<String> {
    let android_jar = sdk.android_jar();
    let android_jar_sha256 = sha256_file(&android_jar)?;
    let java = java_executable();
    let java_version = tool_version(Command::new(&java).arg("-version"), "Java")?;
    let javac = java_tool("javac");
    let javac_version = tool_version(Command::new(&javac).arg("-version"), "javac")?;
    let jar = java_tool("jar");
    let jar_version = tool_version(Command::new(&jar).arg("--version"), "jar")?;
    let d8_sha256 = sha256_file(&sdk.build_tools.join("lib/d8.jar"))?;
    let kotlin_classpath_recipe = if kotlin_home.is_some() {
        "<android.jar>;<classes>"
    } else {
        "<android.jar>"
    };
    let javac_classpath_recipe = if kotlin_home.is_some() {
        "all-java=<android.jar>;<classes>"
    } else {
        "<android.jar>"
    };
    let java_partition_recipe = if kotlin_home.is_some() {
        "kotlinc-javaSourceRoots=<java-root>;javac-after-kotlin=all-java"
    } else {
        "none"
    };
    let recipe = format!(
        "hostRecipeVersion={ANDROID_HOST_RECIPE_VERSION}\ncompileSdk={COMPILE_SDK}\nminSdk={MIN_SDK}\nkotlinFlags={KOTLIN_CLASSPATH_FLAG} {kotlin_classpath_recipe} {KOTLIN_JAVA_SOURCE_ROOTS_FLAG}<java-root> {KOTLIN_JVM_TARGET_FLAG} {KOTLIN_JVM_TARGET} {KOTLIN_OUTPUT_FLAG} <classes>\njavacFlags={} {JAVAC_CLASSPATH_FLAG} {javac_classpath_recipe} {JAVAC_OUTPUT_FLAG} <classes>\njavaPartition={java_partition_recipe}\njarFlags={JAR_CREATE_FLAG} {JAR_CHANGE_DIR_FLAG} <classes> {JAR_CLASSES_ENTRY}\nd8Flags={D8_MIN_API_FLAG} {MIN_SDK} {D8_LIB_FLAG} <android.jar> {D8_OUTPUT_FLAG} <host-out> <classes.jar> [kotlin-stdlib.jar]\nstdlibPackaging={STDLIB_PACKAGING_RECIPE}\n",
        JAVAC_FLAGS.join(" "),
    );
    let mut identity = format!(
        "format=2\n{recipe}androidJar={}\nandroidJarSha256={android_jar_sha256}\njava={}\njavaVersion={java_version}\njavac={}\njavacVersion={javac_version}\njar={}\njarVersion={jar_version}\nbuildTools={}\nd8Sha256={d8_sha256}\n",
        android_jar.display(),
        java.display(),
        javac.display(),
        jar.display(),
        sdk.build_tools.display(),
    );
    if let Some(home) = kotlin_home {
        let lib = home.join("lib");
        let stdlib = lib.join("kotlin-stdlib.jar");
        if !stdlib.is_file() {
            bail!(
                "KOTLIN_HOME has no lib/kotlin-stdlib.jar: {}",
                home.display()
            );
        }
        let entries = fs::read_dir(&lib)
            .with_context(|| format!("read Kotlin compiler libraries in {}", lib.display()))?
            .collect::<Result<Vec<_>, _>>()?;
        let mut compiler_jars = entries
            .into_iter()
            .map(|entry| entry.path())
            .filter(|path| path.extension().is_some_and(|extension| extension == "jar"))
            .collect::<Vec<_>>();
        compiler_jars.sort();
        let compiler_version = kotlin_compiler_version(&java, home)?;
        let compiler_classpath_sha256 = sha256_files(&compiler_jars)?;
        let stdlib_sha256 = sha256_file(&stdlib)?;
        identity.push_str(&format!(
            "kotlinHome={}\nkotlinCompilerVersion={compiler_version}\nkotlinClasspathSha256={compiler_classpath_sha256}\nkotlinStdlib={}\nkotlinStdlibSha256={stdlib_sha256}\n",
            home.display(),
            stdlib.display(),
        ));
    }
    Ok(identity)
}

fn java_executable() -> PathBuf {
    env::var_os("JAVA_HOME")
        .map(PathBuf::from)
        .map(|home| {
            home.join("bin")
                .join(if cfg!(windows) { "java.exe" } else { "java" })
        })
        .unwrap_or_else(|| "java".into())
}

fn java_tool(name: &str) -> PathBuf {
    env::var_os("JAVA_HOME")
        .map(PathBuf::from)
        .map(|home| {
            home.join("bin").join(if cfg!(windows) {
                format!("{name}.exe")
            } else {
                name.to_owned()
            })
        })
        .unwrap_or_else(|| name.into())
}

fn tool_version(command: &mut Command, name: &str) -> anyhow::Result<String> {
    let output = command
        .output()
        .with_context(|| format!("query {name} version"))?;
    if !output.status.success() {
        bail!(
            "{name} version query failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let text = format!(
        "{} {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(text.split_whitespace().collect::<Vec<_>>().join(" "))
}

fn kotlin_compiler_version(java: &Path, home: &Path) -> anyhow::Result<String> {
    let output = Command::new(java)
        .arg("-cp")
        .arg(home.join("lib/*"))
        .arg("org.jetbrains.kotlin.cli.jvm.K2JVMCompiler")
        .arg("-version")
        .output()
        .with_context(|| format!("query Kotlin compiler version in {}", home.display()))?;
    if !output.status.success() {
        bail!(
            "Kotlin compiler version query failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let text = format!(
        "{} {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(text.split_whitespace().collect::<Vec<_>>().join(" "))
}

fn sha256_file(path: &Path) -> anyhow::Result<String> {
    let mut hasher = Sha256::new();
    update_sha256_file(&mut hasher, path)?;
    Ok(format!("{:x}", hasher.finalize()))
}

fn sha256_files(paths: &[PathBuf]) -> anyhow::Result<String> {
    let mut hasher = Sha256::new();
    for path in paths {
        update_sha256_file(&mut hasher, path)?;
    }
    Ok(format!("{:x}", hasher.finalize()))
}

fn update_sha256_file(hasher: &mut Sha256, path: &Path) -> anyhow::Result<()> {
    hasher.update(path.to_string_lossy().as_bytes());
    hasher.update([0]);
    let mut file = fs::File::open(path).with_context(|| format!("open {}", path.display()))?;
    let mut buffer = [0; 64 * 1024];
    loop {
        let count = file
            .read(&mut buffer)
            .with_context(|| format!("read {}", path.display()))?;
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
    }
    hasher.update([0xff]);
    Ok(())
}

/// Writes `library` to `to` without the symbols nothing links against: the
/// dynamic ones (`JNI_OnLoad`, the `Java_*` natives) stay.
fn strip(sdk: &Sdk, library: &Path, to: &Path) -> anyhow::Result<()> {
    term::run(
        Command::new(sdk.toolchain().join("bin/llvm-strip"))
            .arg("--strip-unneeded")
            .arg("-o")
            .arg(to)
            .arg(library),
    )
}

/// Check the linked ELF, before it is copied into a runtime or an AAR.
fn check_alignment(sdk: &Sdk, library: &Path) -> anyhow::Result<()> {
    let output = Command::new(sdk.toolchain().join("bin/llvm-objdump"))
        .arg("-p")
        .arg(library)
        .output()
        .with_context(|| format!("inspect ELF alignment of {}", library.display()))?;
    if !output.status.success() {
        bail!(
            "llvm-objdump failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    check_load_alignment(&String::from_utf8(output.stdout)?)
        .with_context(|| format!("{} is not 16 KB aligned", library.display()))
}

fn check_load_alignment(headers: &str) -> anyhow::Result<()> {
    let mut loads = 0;
    for line in headers
        .lines()
        .filter(|line| line.split_whitespace().next() == Some("LOAD"))
    {
        let (_, exponent) = line
            .rsplit_once("align 2**")
            .context("missing LOAD alignment")?;
        let exponent: u32 = exponent.trim().parse().context("invalid LOAD alignment")?;
        if exponent < 14 {
            bail!("LOAD alignment is 2**{exponent}; expected at least 2**14");
        }
        loads += 1;
    }
    if loads == 0 {
        bail!("no ELF LOAD segments found");
    }
    Ok(())
}

/// The NDK's name of `triple` in its compilers' names: ARMv7's is
/// `armv7a-linux-androideabi`, the others are Rust's.
fn clang_target(triple: &str) -> &str {
    match triple {
        "armv7-linux-androideabi" => "armv7a-linux-androideabi",
        other => other,
    }
}

/// A cargo command set up to cross-compile for `triple` with the NDK.
fn ndk_cargo(sdk: &Sdk, triple: &str) -> Command {
    let toolchain = sdk.toolchain();
    let bin = toolchain.join("bin");
    // On Windows the NDK's per-target compilers are batch files.
    let script = if cfg!(windows) { ".cmd" } else { "" };
    let clang = bin.join(format!("{}{MIN_SDK}-clang{script}", clang_target(triple)));
    let env_triple = triple.replace('-', "_");
    let mut cmd = Command::new(env::var_os("CARGO").unwrap_or_else(|| "cargo".into()));
    cmd.current_dir(root())
        .env(format!("CC_{env_triple}"), &clang)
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
                    clang_target(triple),
                env::var("LIBCLANG_RESOURCE_DIR").expect("LIBCLANG_RESOURCE_DIR is required")
            ),
        );
    cmd
}

/// Clippy on the Android crate (it is empty on other targets): with every
/// feature, and as a Rust app's library (no JS).
pub(crate) fn clippy() -> anyhow::Result<()> {
    let sdk = Sdk::find()?;
    for features in ["--all-features", "--no-default-features"] {
        let status = ndk_cargo(&sdk, "aarch64-linux-android")
            .args([
                "clippy",
                "-p",
                "nsh-platform-android",
                "--target",
                "aarch64-linux-android",
                features,
                "--",
                "-D",
                "warnings",
            ])
            .status()?;
        if !status.success() {
            bail!("clippy found problems ({features})");
        }
    }
    Ok(())
}

fn cargo_lib(
    sdk: &Sdk,
    triple: &str,
    abi: &str,
    release: bool,
    dev: bool,
) -> anyhow::Result<PathBuf> {
    let mut cmd = ndk_cargo(sdk, triple);
    cmd.args(["build", "-p", "nsh-platform-android", "--target", triple]);
    if release {
        cmd.arg("--release");
    }
    if dev {
        cmd.args(["--features", "dev"]);
    }
    term::cargo(&mut cmd, &format!("libnsh.so for {abi}"))?;
    let profile = if release { "release" } else { "debug" };
    Ok(root()
        .join("target")
        .join(triple)
        .join(profile)
        .join("libnsh.so"))
}

/// Whether `file` exists and is newer than each of `sources`.
fn up_to_date(file: &Path, sources: &[PathBuf]) -> bool {
    let modified = |p: &Path| fs::metadata(p).and_then(|m| m.modified()).ok();
    let Some(built) = modified(file) else {
        return false;
    };
    sources
        .iter()
        .all(|s| modified(s).is_some_and(|m| m <= built))
}

/// Compiles the Java and Kotlin runtime (`sources`) to `out/classes.dex`.
fn java(
    sdk: &Sdk,
    out: &Path,
    sources: &[PathBuf],
    kotlin_home: Option<&Path>,
    java_source_root: &Path,
) -> anyhow::Result<()> {
    let kotlin_sources: Vec<_> = sources
        .iter()
        .filter(|source| source.extension().is_some_and(|e| e == "kt"))
        .collect();
    let java_sources: Vec<_> = sources
        .iter()
        .filter(|source| source.extension().is_some_and(|e| e == "java"))
        .collect();
    let classes = out.join("classes");
    if classes.exists() {
        fs::remove_dir_all(&classes)?;
    }
    fs::create_dir_all(&classes)?;
    let mut kotlin_stdlib = None;
    if kotlin_sources.is_empty() {
        compile_java(sdk, &classes, &java_sources, false)?;
    } else {
        // The Java and Kotlin host sources refer to each other. Let kotlinc
        // resolve the Java sources without emitting their classes, then javac
        // the complete Java host against the Kotlin output.
        let kotlin_home = kotlin_home.context("Android Kotlin sources require KOTLIN_HOME")?;
        let stdlib_source = kotlin_home.join("lib/kotlin-stdlib.jar");
        if !stdlib_source.is_file() {
            bail!(
                "KOTLIN_HOME has no lib/kotlin-stdlib.jar: {}",
                kotlin_home.display()
            );
        }
        let classpath = env::join_paths([sdk.android_jar(), classes.clone()])
            .context("build Android Kotlin host classpath")?;
        term::run(
            Command::new(java_executable())
                .arg("-cp")
                .arg(kotlin_home.join("lib/*"))
                .arg("org.jetbrains.kotlin.cli.jvm.K2JVMCompiler")
                .args([KOTLIN_CLASSPATH_FLAG])
                .arg(classpath)
                .arg(format!("{KOTLIN_JAVA_SOURCE_ROOTS_FLAG}{}", java_source_root.display()))
                .args([
                    KOTLIN_JVM_TARGET_FLAG,
                    KOTLIN_JVM_TARGET,
                    KOTLIN_OUTPUT_FLAG,
                ])
                .arg(&classes)
                .args(&kotlin_sources),
        )?;
        compile_java(sdk, &classes, &java_sources, true)?;
        // Keep stdlib as a separate D8 input. Embedding it in classes.jar makes
        // the AAR conflict with consumers that already resolve Kotlin stdlib.
        let output_stdlib = out.join("kotlin-stdlib.jar");
        fs::copy(&stdlib_source, &output_stdlib)?;
        kotlin_stdlib = Some(output_stdlib);
    }
    // One jar for d8 rather than every class file: on Windows `d8.bat` runs
    // through cmd.exe, whose command line ends at 8191 characters. It is
    // also the AAR's `classes.jar` (Gradle projects dex it themselves). Kotlin
    // stdlib stays out of this jar; AAR consumers must declare it separately.
    let jar = out.join("classes.jar");
    let _ = fs::remove_file(&jar);
    term::run(
        Command::new(java_tool("jar"))
            .arg(JAR_CREATE_FLAG)
            .arg(&jar)
            .arg(JAR_CHANGE_DIR_FLAG)
            .arg(&classes)
            .arg(JAR_CLASSES_ENTRY),
    )?;
    let mut d8 = Command::new(
        sdk.build_tools
            .join(if cfg!(windows) { "d8.bat" } else { "d8" }),
    );
    d8.args([D8_MIN_API_FLAG, &MIN_SDK.to_string(), D8_LIB_FLAG])
        .arg(sdk.android_jar())
        .arg(D8_OUTPUT_FLAG)
        .arg(out)
        .arg(&jar);
    if let Some(stdlib) = kotlin_stdlib {
        d8.arg(stdlib);
    }
    term::run(&mut d8)
}

/// Compiles Java host sources against Android and optionally classes emitted earlier.
fn compile_java(
    sdk: &Sdk,
    classes: &Path,
    sources: &[&PathBuf],
    include_classes: bool,
) -> anyhow::Result<()> {
    if sources.is_empty() {
        return Ok(());
    }
    let mut classpath_entries = vec![sdk.android_jar()];
    if include_classes {
        classpath_entries.push(classes.to_owned());
    }
    let classpath = env::join_paths(classpath_entries).context("build Android host classpath")?;
    term::run(
        Command::new(java_tool("javac"))
            .args(JAVAC_FLAGS)
            .arg(JAVAC_CLASSPATH_FLAG)
            .arg(classpath)
            .arg(JAVAC_OUTPUT_FLAG)
            .arg(classes)
            .args(sources),
    )
}

fn collect(dir: &Path, out: &mut Vec<PathBuf>) -> anyhow::Result<()> {
    collect_ext(dir, "java", out)?;
    collect_ext(dir, "kt", out)
}

/// `dir` and the directories in it.
fn collect_dirs(dir: &Path, out: &mut Vec<PathBuf>) -> anyhow::Result<()> {
    out.push(dir.to_owned());
    for entry in fs::read_dir(dir).with_context(|| format!("read {}", dir.display()))? {
        let path = entry?.path();
        if path.is_dir() {
            collect_dirs(&path, out)?;
        }
    }
    Ok(())
}

fn collect_ext(dir: &Path, ext: &str, out: &mut Vec<PathBuf>) -> anyhow::Result<()> {
    for entry in fs::read_dir(dir).with_context(|| format!("read {}", dir.display()))? {
        let path = entry?.path();
        if path.is_dir() {
            collect_ext(&path, ext, out)?;
        } else if path.extension().is_some_and(|e| e == ext) {
            out.push(path);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::check_load_alignment;

    #[test]
    fn load_segments_support_16_kb_pages() {
        let headers = "libnsh.so: file format elf64-littleaarch64\n\
            LOAD off 0x0000 vaddr 0x0000 paddr 0x0000 align 2**14\n\
            LOAD off 0x4000 vaddr 0x4000 paddr 0x4000 align 2**16\n\
            DYNAMIC off 0x4010 vaddr 0x4010 paddr 0x4010 align 2**3\n";
        check_load_alignment(headers).unwrap();
        for exponent in [12, 13] {
            let headers = headers.replace("align 2**16", &format!("align 2**{exponent}"));
            let error = check_load_alignment(&headers).unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains(&format!("LOAD alignment is 2**{exponent}"))
            );
        }
    }

    #[test]
    fn missing_or_invalid_load_headers_fail_the_check() {
        for headers in ["", "LOAD off 0x0000", "LOAD off 0x0000 align 2**invalid"] {
            assert!(check_load_alignment(headers).is_err(), "{headers}");
        }
    }
}
