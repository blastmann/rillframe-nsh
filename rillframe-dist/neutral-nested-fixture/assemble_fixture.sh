#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
root="$1"; source="$2"; sdk="${ANDROID_HOME:?}"; bt="$sdk/build-tools/35.0.1"
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted && "${GITHUB_REPOSITORY:-}" == blastmann/rillframe-nsh && -z "${GH_TOKEN:-}" ]]
for p in "$bt/aapt2" "$bt/d8" "$bt/zipalign" "$bt/apksigner" "$sdk/platforms/android-35/android.jar"; do [[ -f "$p" ]]; done
mkdir "$root/assets" "$root/classes" "$root/dex" "$root/build"
case "${NSH_FROZEN_PAIR:-false}" in
 false) reviewed_cli_sha='4b5c9bdda72f86cabb871f3286adf5a297509d4fad04df37e4a6c3f4b610e94b' ;;
 true) reviewed_cli_sha="$(PYTHONPATH="$source/.." python3 -B -c 'from android_0111_frozen_pair_inputs import load_native_pair; print(load_native_pair()["producers"]["linux"]["productSha256"])')" ;;
 *) exit 2 ;;
esac
printf '%s  %s\n' "$reviewed_cli_sha" "$root/inputs/nsh" | sha256sum -c -
"$root/inputs/nsh" --version | grep -Fx 'nsh 0.11.1 (9b9260c)'
for b in parent child; do
 mkdir "$root/build/$b"
 cp "$source/$b/App.tsx" "$source/$b/nsh.json" "$root/build/$b/"
 out="$root/build/$b/out"
 [[ ! -e "$out" && ! -L "$out" ]]
 # Exact 0.11.1 --out option overrides the real .nsh/out default.
 (cd "$root/build/$b" && timeout 45 "$root/inputs/nsh" build . --release --offline --out "$out")
 python3 -B "$source/verify_bundle_output.py" "$out" "$b" "$root/assets/$b"
done
"$root/inputs/ffmpeg" -version | sed -n '1,2p'
"$root/inputs/ffmpeg" -buildconf
timeout 30 "$root/inputs/ffmpeg" -hide_banner -loglevel error -f lavfi -i color=c=black:s=320x180:r=25 -t 3 -an -c:v libx264 -pix_fmt yuv420p -movflags +faststart -map_metadata -1 -threads 1 "$root/assets/silent.mp4"
[[ $(stat -c %s "$root/assets/silent.mp4") -lt 1048576 ]]
# Inspect and require one stream only, H.264 video; the -an recipe and
# actual decode metadata must agree. Explicit local synthetic content only.
timeout 30 "$root/inputs/ffmpeg" -hide_banner -i "$root/assets/silent.mp4" -f null - 2>"$root/decoded.txt"
[[ $(grep -Ec '^ +Stream #0:0.*Video: h264' "$root/decoded.txt") -ge 1 ]]
! grep -q 'Audio:' "$root/decoded.txt"
sha256sum "$root/assets/silent.mp4"
android="$sdk/platforms/android-35/android.jar"
javac --release 11 -cp "$android:$root/inputs/classes.jar:$root/inputs/kotlin.jar" -d "$root/classes" "$source/java/org/example/nsh/nestedvideo/HostActivity.java" "$source/java/org/example/nsh/nestedvideo/NestedFixture.java"
jar cf "$root/fixture.jar" -C "$root/classes" .
"$bt/d8" --min-api 28 --lib "$android" --output "$root/dex" "$root/fixture.jar" "$root/inputs/classes.jar" "$root/inputs/kotlin.jar"
"$bt/aapt2" link -I "$android" --manifest "$source/AndroidManifest.xml" -A "$root/assets" -o "$root/unsigned.apk"
python3 - "$root" <<'PY'
import pathlib,sys,zipfile
r=pathlib.Path(sys.argv[1])
with zipfile.ZipFile(r/"unsigned.apk","a",compression=zipfile.ZIP_STORED) as z:
 dex=sorted((r/"dex").glob("classes*.dex"));assert dex and len(dex)<=8
 for p in dex:
  assert p.name not in z.namelist();z.write(p,p.name)
 assert "lib/x86_64/libnsh.so" not in z.namelist()
 z.write(r/"inputs/libnsh.so","lib/x86_64/libnsh.so")
PY
"$bt/zipalign" -P 16 -f 4 "$root/unsigned.apk" "$root/aligned.apk"
keytool -genkeypair -keystore "$root/debug.p12" -storetype PKCS12 -storepass testonly -keypass testonly -alias fixture -keyalg RSA -keysize 2048 -validity 2 -dname "CN=Neutral Test Fixture" >/dev/null
"$bt/apksigner" sign --ks "$root/debug.p12" --ks-pass pass:testonly --key-pass pass:testonly --out "$root/fixture.apk" "$root/aligned.apk"
"$bt/apksigner" verify --verbose "$root/fixture.apk"
"$bt/zipalign" -c -P 16 4 "$root/fixture.apk"
"$bt/aapt2" dump badging "$root/fixture.apk" | grep -F "package: name='org.example.nsh.nestedvideo.fixture'"
[[ $(stat -c %s "$root/fixture.apk") -lt 134217728 ]]
sha256sum "$root/fixture.apk" "$android" "$bt/aapt2" "$bt/zipalign" "$bt/d8" "$bt/apksigner" "$bt/lib/d8.jar" "$bt/lib/apksigner.jar"
sha256sum "$root/fixture.apk" > "$root/fixture.apk.sha256"
echo "EXACT_FIXTURE_APK_ASSEMBLY_PASS"
