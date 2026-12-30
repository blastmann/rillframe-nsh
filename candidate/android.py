"""Actions-only clean engine candidate. Never build or fetch a linked host."""
import argparse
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
AFTER = "d0b57a7aa6c270a9c3a04df73d04de944adb14035f387f0648f1f8d89ea4f86d"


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


def main(source, out, *, frozen_four_patch=False, quickjs_path=False):
    need(os.environ.get("GITHUB_ACTIONS") == "true" and
         os.environ.get("GITHUB_REPOSITORY") == "blastmann/rillframe-nsh",
         "Only run on the independent candidate workflow")
    need(not out.exists(), "Require a fresh candidate output")
    need(type(quickjs_path) is bool and (not quickjs_path or frozen_four_patch) and os.environ.get("NSH_USE_QUICKJS_PATH_LOCK","false")==("true" if quickjs_path else "false"),"Ambiguous QuickJS lock mode")
    receipt = verify(source, frozen_four_patch=frozen_four_patch,quickjs_path=True) if quickjs_path else verify(source,frozen_four_patch=frozen_four_patch)
    verify_wire(source)
    platform = source / "crates/nsh-platform-android"
    need(not any((platform / "java").rglob("*.kt")) and not (platform / "kotlin").exists(),
         "Review upstream Kotlin inputs before building")
    task = source / XTASK
    need(digest(task) == BEFORE, "Unexpected xtask input")
    compat = Path(__file__).resolve().parents[1] / "rillframe-dist/compat-0111"
    previous = source.parent / "previous"
    revision = "3c40b578ffc4fd377d57264976c4786ddc32c166"
    focus = previous / "crates/nsh-platform-android/kotlin/com/longbridge/nsh/VideoAudioFocus.kt"
    need(subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=previous, text=True).strip() == revision
         and digest(focus) == "097b9acb6fc3fa77a4fda3d4db41d537bb50ad44045c5d1d6e9afdb060366f78",
         "Wrong Kotlin helper")
    patches = [compat / name for name in ("video.patch", "mixed.patch")]
    need(digest(patches[0]) == "c009625c99aa50c580d33c34b00e2d74e81c243e32f55a5d93d0f82ec1f639c0",
         "Review changed video patch")
    stdlib = Path(os.environ["KOTLIN_HOME"]) / "lib/kotlin-stdlib.jar"
    aar = source / "dist/nsh/embed/android/nsh.aar"
    need(not aar.exists() and not (source / "target/android").exists(), "Require clean Android outputs")
    applied = []
    try:
        for patch in patches:
            flags = ["--unidiff-zero"] if patch.name == "mixed.patch" else []
            subprocess.run(["git", "apply", "--whitespace=error-all", *flags, patch], cwd=source, check=True)
            applied.append((patch, flags))
        need(digest(task) == AFTER, "Unexpected xtask patch")
        subprocess.run([sys.executable, "-B", compat / "lifecycle_source.py", source], check=True)
        subprocess.run(["cargo", "run", "--locked", "-p", "xtask", "--", "android-embed", "--no-dev",
                        *(arg for abi in ABIS for arg in ("--abi", abi))], cwd=source, check=True,
                       env=dict(os.environ, NSH_VIDEO_FOCUS=str(focus)))
    finally:
        for patch, flags in reversed(applied):
            subprocess.run(["git", "apply", "-R", *flags, patch], cwd=source, check=True)
    if frozen_four_patch:
        from android_0111_producer_lock import verify_lock
        need((verify_lock(source,use_frozen=True,tracked_only=True,quickjs_path=True) if quickjs_path else verify_lock(source,use_frozen=True,tracked_only=True)) == receipt["lockSelection"],
             "Frozen lock changed during producer")
    else:
        subprocess.run(["git", "diff", "--exit-code", "--quiet", "HEAD"], cwd=source, check=True)
    sums = verify_aar(aar)
    mixed_probe(aar)
    # Re-run the JVM test against the shipped jar, with no second helper on the classpath.
    with tempfile.TemporaryDirectory() as temp:
        jar = Path(temp) / "classes.jar"
        with zipfile.ZipFile(aar) as package:
            jar.write_bytes(package.read("classes.jar"))
        with zipfile.ZipFile(jar) as archive:
            inventory = sorted(n for n in archive.namelist() if n.endswith(".class"))
        sdk = Path(os.environ["ANDROID_HOME"]) / "platforms/android-35/android.jar"
        cp = os.pathsep.join(map(str, [jar, sdk, stdlib]))
        subprocess.run([Path(os.environ["KOTLIN_HOME"]) / "bin/kotlinc", "-jvm-target", "17",
                        f"-Xfriend-paths={jar}", "-classpath", cp, "-d", temp, compat / "FocusTest.kt"],
                       check=True)
        subprocess.run(["java", "-cp", temp + os.pathsep + cp, "com.longbridge.nsh.FocusTestKt"], check=True)
        subprocess.run(["javac", "--release", "17", "-encoding", "UTF-8", "-classpath", cp,
                        "-d", temp, compat / "LifecycleTest.java"], check=True)
        subprocess.run(["java", "-cp", temp + os.pathsep + cp, "com.longbridge.nsh.LifecycleTest"], check=True)
    out.mkdir(parents=True)
    shutil.copyfile(aar, out / "nsh.aar")
    shutil.copyfile(source / "LICENSE-APACHE", out / "LICENSE-APACHE")
    receipt.update({
        "minSdk": 28, "abis": ABIS,
        "xtask": {"path": XTASK, "before": BEFORE, "after": AFTER},
        "aarSha256": digest(out / "nsh.aar"),
        "membersSha256": sums,
        "patchesSha256": {p.name: digest(p) for p in patches},
        "focus": {"revision": revision, "sha256": digest(focus), "path": focus.relative_to(previous).as_posix()},
        "externalKotlinStdlib": {"version": "2.1.20", "sha256": digest(stdlib)},
        "classes": inventory,
        "checks": ["release-aar", "java-kotlin-consumer-compile", "media-session-71-source", "packaged-focus-jvm", "packaged-lifecycle-jvm"],
    })
    data = json.dumps(receipt, indent=2, sort_keys=True)
    (out / "candidate.json").write_text(data + "\n", encoding="utf-8")
    print(data)


if __name__ == "__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source",type=Path)
    parser.add_argument("out",type=Path)
    parser.add_argument("--frozen-four-patch-lock",action="store_true")
    parser.add_argument("--quickjs-path-lock",action="store_true")
    args=parser.parse_args()
    main(args.source.resolve(),args.out.resolve(),frozen_four_patch=args.frozen_four_patch_lock,quickjs_path=args.quickjs_path_lock)
