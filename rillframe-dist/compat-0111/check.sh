#!/usr/bin/env bash
set -euo pipefail
[[ "$GITHUB_ACTIONS" == true && "$GITHUB_REPOSITORY" == blastmann/rillframe-nsh ]]
here=$(realpath "$(dirname "$0")")
focus=previous/crates/nsh-platform-android/kotlin/com/longbridge/nsh/VideoAudioFocus.kt
[[ "$(git -C previous rev-parse HEAD)" == 3c40b578ffc4fd377d57264976c4786ddc32c166 ]]
[[ "$(git hash-object "$focus")" == ae58fea7665aa728b6ce3237374d089932c2b6fd ]]
git -C upstream apply --check --whitespace=error-all "$here/video.patch"
git -C upstream apply "$here/video.patch"
git -C upstream diff --check
android="$ANDROID_HOME/platforms/android-35/android.jar"
work=$(mktemp -d "$RUNNER_TEMP/video.XXXXXX")
runtime="$work/runtime"
mkdir "$runtime"
"$KOTLIN_HOME/bin/kotlinc" -jvm-target 17 -classpath "$android" -d "$runtime" "$focus"
mapfile -t java_sources < <(find upstream/crates/nsh-platform-android/java -type f -name '*.java' | sort)
cp="$runtime:$android:$KOTLIN_HOME/lib/kotlin-stdlib.jar"
javac --release 17 -encoding UTF-8 -classpath "$cp" -d "$runtime" "${java_sources[@]}"
test -f "$runtime/com/longbridge/nsh/VideoBox.class"
test -f "$runtime/com/longbridge/nsh/VideoAudioFocus.class"
"$KOTLIN_HOME/bin/kotlinc" -jvm-target 17 -classpath "$android" -d "$work/test" "$focus" "$here/FocusTest.kt"
java -classpath "$work/test:$android:$KOTLIN_HOME/lib/kotlin-stdlib.jar" com.longbridge.nsh.FocusTestKt

python3 -B "$here/wire_roundtrip.py" upstream
python3 -B "$here/source_test.py" upstream

python3 -B "$here/lifecycle_source.py" upstream
javac --release 17 -encoding UTF-8 -classpath "$cp" -d "$work/test" "$here/LifecycleTest.java"
java -classpath "$work/test:$cp" com.longbridge.nsh.LifecycleTest
# Compile both pan-after-child cases. Running them requires an Android device.
javac --release 17 -encoding UTF-8 -classpath "$cp" -d "$work/test" \
  upstream/crates/nsh-platform-android/tests/java/com/longbridge/nsh/TouchRoutingRegression.java
test -f "$work/test/com/longbridge/nsh/TouchRoutingRegression.class"
echo "TouchRoutingRegression: compiled only, device NOT_RUN"
