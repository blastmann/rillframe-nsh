//! Compile the app-specific Kotlin components together with NSH's Java host.
//! The compiler reads the Java declarations and javac then sees the emitted Kotlin classes.
use std::{
    env, fs,
    path::{Path, PathBuf},
    process::Command,
};

use anyhow::{Context as _, bail};
use sha2::{Digest as _, Sha256};

use super::{COMPILE_SDK, MIN_SDK, Sdk, collect_ext, jdk, root};
use crate::term;

pub(super) fn build(sdk: &Sdk, out: &Path) -> anyhow::Result<()> {
    let platform = root().join("crates/nsh-platform-android");
    let java = platform.join("java");
    let mut java_sources = Vec::new();
    let mut kotlin_sources = Vec::new();
    collect_ext(&java, "java", &mut java_sources)?;
    collect_ext(&platform.join("kotlin"), "kt", &mut kotlin_sources)?;
    java_sources.sort();
    kotlin_sources.sort();
    let home = PathBuf::from(
        env::var_os("KOTLIN_HOME").context("set KOTLIN_HOME to the Kotlin compiler directory")?,
    );
    let lib = home.join("lib");
    let stdlib = lib.join("kotlin-stdlib.jar");
    if kotlin_sources.is_empty() || !stdlib.is_file() || !lib.join("kotlin-compiler.jar").is_file()
    {
        bail!(
            "missing Kotlin host sources or compiler in {}",
            home.display()
        );
    }
    let mut jars = Vec::new();
    collect_ext(&lib, "jar", &mut jars)?;
    jars.sort();
    let mut digest = Sha256::new();
    // The recipe is the actual source, including compiler flags and sequencing.
    digest.update(include_bytes!("kotlin_host.rs"));
    digest.update(include_bytes!("../android.rs"));
    for path in java_sources
        .iter()
        .chain(&kotlin_sources)
        .chain(&jars)
        .chain(&[sdk.android_jar(), sdk.build_tools.join("lib/d8.jar")])
    {
        digest.update(path.as_os_str().as_encoded_bytes());
        digest.update([0]);
        digest.update(Sha256::digest(
            fs::read(path).with_context(|| format!("read {}", path.display()))?,
        ));
    }
    for tool in ["java", "javac", "jar"] {
        let mut cmd = jdk(tool);
        let version = cmd.arg("--version").output()?;
        if !version.status.success() {
            bail!("cannot query {tool} --version");
        }
        digest.update(cmd.get_program().as_encoded_bytes());
        digest.update(version.stdout);
        digest.update(version.stderr);
    }
    let identity = format!(
        "hostRecipeVersion=5\ncompileSdk={COMPILE_SDK}\nminSdk={MIN_SDK}\ninputsSha256={}\n",
        digest
            .finalize()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    );
    let stamp = out.join("android-host-toolchain.txt");
    let min_sdk_marker = out.join("android-host-min-sdk.txt");
    let min_sdk_contents = format!("{MIN_SDK}\n");
    let jar = out.join("classes.jar");
    let packaged_stdlib = out.join("kotlin-stdlib.jar");
    let dex = out.join("classes.dex");
    if jar.is_file()
        && packaged_stdlib.is_file()
        && dex.is_file()
        && fs::read_to_string(&min_sdk_marker).is_ok_and(|saved| saved == min_sdk_contents)
        && fs::read_to_string(&stamp).is_ok_and(|saved| saved == identity)
    {
        return Ok(());
    }
    let step = term::Step::start("compiling the Android host");
    let classes = out.join("classes");
    if classes.exists() {
        fs::remove_dir_all(&classes)?;
    }
    fs::create_dir_all(&classes)?;
    // Invalidate a previous stamp before writing anything it attested.
    fs::write(&stamp, "")?;
    term::run(
        jdk("java")
            .arg("-cp")
            .arg(lib.join("*"))
            .arg("org.jetbrains.kotlin.cli.jvm.K2JVMCompiler")
            .arg("-kotlin-home")
            .arg(&home)
            .arg("-classpath")
            .arg(sdk.android_jar())
            .arg(format!("-Xjava-source-roots={}", java.display()))
            .args(["-jvm-target", "17", "-d"])
            .arg(&classes)
            .args(&kotlin_sources),
    )?;
    term::run(
        jdk("javac")
            .args([
                "--release",
                "17",
                "-Xlint:-options",
                "-encoding",
                "UTF-8",
                "-classpath",
            ])
            .arg(env::join_paths([
                sdk.android_jar(),
                classes.clone(),
                stdlib.clone(),
            ])?)
            .arg("-d")
            .arg(&classes)
            .args(&java_sources),
    )?;
    term::run(
        jdk("jar")
            .arg("cf")
            .arg(&jar)
            .arg("-C")
            .arg(&classes)
            .arg("."),
    )?;
    // Keep the stdlib out of classes.jar so Gradle consumers can supply their own.
    fs::copy(&stdlib, &packaged_stdlib)?;
    let mut d8 = Command::new(
        sdk.build_tools
            .join(if cfg!(windows) { "d8.bat" } else { "d8" }),
    );
    d8.args(["--min-api", &MIN_SDK.to_string(), "--lib"])
        .arg(sdk.android_jar())
        .arg("--output")
        .arg(out)
        .arg(&jar)
        .arg(&packaged_stdlib);
    if let Some(home) = env::var_os("JAVA_HOME").map(PathBuf::from) {
        let mut paths = vec![home.join("bin")];
        paths.extend(env::split_paths(&env::var_os("PATH").unwrap_or_default()));
        d8.env("PATH", env::join_paths(paths)?);
    }
    term::run(&mut d8)?;
    if !dex.is_file() || out.join("classes2.dex").exists() {
        bail!("expected exactly one Android host dex file");
    }
    fs::write(min_sdk_marker, min_sdk_contents)?;
    fs::write(stamp, identity)?;
    step.done("compiled the Android host");
    Ok(())
}
