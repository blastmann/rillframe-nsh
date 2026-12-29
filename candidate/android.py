"""Actions-only clean engine candidate. Never build or fetch a linked host."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import zipfile

from android_aar import ABIS, need, verify_aar
from source import verify, sha as digest
from wire import verify_wire

XTASK = "crates/xtask/src/android.rs"
BEFORE = "617add96602501374292ba5c973845aec8abb5cd171740388956322dd7ba2b99"
AFTER = "664ae40b07f3f899c8e547f5e367d2daeb3027d0a5913c98a4db084ebf92b689"


def mixed_probe(aar):
    # Exercise both directions with an isolated consumer. No fixture in the AAR.
    kotlin = Path(os.environ["KOTLIN_HOME"])
    sdk = Path(os.environ["ANDROID_HOME"])
    with tempfile.TemporaryDirectory() as folder:
        work = Path(folder)
        jar = work / "classes.jar"
        with zipfile.ZipFile(aar) as archive:
            jar.write_bytes(archive.read("classes.jar"))
        cp = os.pathsep.join(map(str, [jar, sdk / "platforms/android-35/android.jar",
                                       kotlin / "lib/kotlin-stdlib.jar"]))
        java = work / "Consumer.java"
        kt = work / "Probe.kt"
        java.write_text("""import com.longbridge.nsh.NshView;
public final class Consumer {
    public static NshView newView(android.content.Context context) { return new NshView(context); }
    public static android.content.Context context(NshView view) { return ProbeKt.current(view); }
}
""", encoding="utf-8")
        kt.write_text("""import com.longbridge.nsh.NshView
fun current(view: NshView): android.content.Context = view.context
fun create(context: android.content.Context): NshView = Consumer.newView(context)
""", encoding="utf-8")
        subprocess.run([kotlin / "bin/kotlinc", "-jvm-target", "17", "-classpath", cp,
                        "-d", work, kt, java], check=True)
        subprocess.run(["javac", "--release", "17", "-classpath", cp + os.pathsep + folder,
                        "-d", work, java], check=True)
        need(all((work / name).is_file() for name in ("ProbeKt.class", "Consumer.class")),
             "Mixed compile incomplete")


def main(source, out):
    need(os.environ.get("GITHUB_ACTIONS") == "true" and
         os.environ.get("GITHUB_REPOSITORY") == "blastmann/rillframe-nsh",
         "Only run on the independent candidate workflow")
    need(not out.exists(), "Require a fresh candidate output")
    receipt = verify(source)
    verify_wire(source)
    platform = source / "crates/nsh-platform-android"
    need(not any((platform / "java").rglob("*.kt")) and not (platform / "kotlin").exists(),
         "Review upstream Kotlin inputs before building")
    task = source / XTASK
    need(digest(task) == BEFORE, "Unexpected xtask input")
    original = task.read_bytes()
    aar = source / "dist/nsh/embed/android/nsh.aar"
    need(not aar.exists() and not (source / "target/android").exists(), "Require clean Android outputs")
    try:
        # One substitution applies to NDK, bindgen, D8 and the release manifest.
        task.write_bytes(original.replace(b"const MIN_SDK: u32 = 26;", b"const MIN_SDK: u32 = 28;"))
        need(digest(task) == AFTER, "Unexpected xtask patch")
        subprocess.run(["cargo", "run", "--locked", "-p", "xtask", "--", "android-embed", "--no-dev",
                        *(arg for abi in ABIS for arg in ("--abi", abi))], cwd=source, check=True)
    finally:
        task.write_bytes(original)
    subprocess.run(["git", "diff", "--exit-code", "--quiet", "HEAD"], cwd=source, check=True)
    sums = verify_aar(aar)
    mixed_probe(aar)
    out.mkdir(parents=True)
    shutil.copyfile(aar, out / "nsh.aar")
    shutil.copyfile(source / "LICENSE-APACHE", out / "LICENSE-APACHE")
    receipt.update({
        "minSdk": 28, "abis": ABIS,
        "xtask": {"path": XTASK, "before": BEFORE, "after": AFTER},
        "aarSha256": digest(out / "nsh.aar"),
        "membersSha256": sums,
        "checks": ["release-aar", "java-kotlin-consumer-compile", "media-session-71-source"],
    })
    data = json.dumps(receipt, indent=2, sort_keys=True)
    (out / "candidate.json").write_text(data + "\n", encoding="utf-8")
    print(data)


if __name__ == "__main__":
    main(*[Path(arg).resolve() for arg in sys.argv[1:]])
