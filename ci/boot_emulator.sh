#!/usr/bin/env bash
set -euo pipefail
export PATH="$ANDROID_HOME/cmdline-tools/latest/bin:$ANDROID_HOME/platform-tools:$ANDROID_HOME/emulator:$PATH"
export ANDROID_USER_HOME="$HOME/.android"
export ANDROID_EMULATOR_HOME="$ANDROID_USER_HOME"
export ANDROID_AVD_HOME="$ANDROID_USER_HOME/avd"
mkdir -p "$ANDROID_AVD_HOME"
echo "$ANDROID_HOME/platform-tools" >> "$GITHUB_PATH"
echo "$ANDROID_HOME/emulator" >> "$GITHUB_PATH"
level="${API_LEVEL:-35}"
[[ "$level" = 35 || "$level" = 34 ]]
image="system-images;android-$level;google_apis;x86_64"
test -c /dev/kvm
command -v setfacl >/dev/null || sudo apt-get install -y acl
sudo setfacl -m "u:$USER:rw" /dev/kvm
test -w /dev/kvm
sdkmanager --install "emulator" "platform-tools" "$image" > "$RUNNER_TEMP/sdk.log" 2>&1 || { tail -10 "$RUNNER_TEMP/sdk.log"; exit 1; }
echo no | avdmanager create avd -n hgtest -k "$image" -d pixel_5 --force --path "$ANDROID_AVD_HOME/hgtest.avd"
test -s "$ANDROID_AVD_HOME/hgtest.avd/config.ini"
if [[ ! -f "$ANDROID_AVD_HOME/hgtest.ini" ]]; then
  printf 'avd.ini.encoding=UTF-8\npath=%s\ntarget=android-%s\n' "$ANDROID_AVD_HOME/hgtest.avd" "$level" > "$ANDROID_AVD_HOME/hgtest.ini"
fi
config="$ANDROID_AVD_HOME/hgtest.avd/config.ini"
sed -i '/^hw.lcd.\(width\|height\|density\) *[=]/d' "$config"
printf '\nhw.lcd.width=540\nhw.lcd.height=1080\nhw.lcd.density=220\n' >> "$config"
emulator -list-avds | grep -Fx hgtest
adb start-server
emulator -avd hgtest -no-window -no-audio -gpu swiftshader -feature -Vulkan -no-boot-anim -no-snapshot -memory 2560 -cores 2 -camera-front none -camera-back none >"$RUNNER_TEMP/emulator.log" 2>&1 &
pid=$!
for attempt in $(seq 1 120); do
  if ! kill -0 "$pid" 2>/dev/null; then tail -25 "$RUNNER_TEMP/emulator.log"; exit 1; fi
  if [[ "$(timeout 5 adb shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" == 1 ]]; then break; fi
  sleep 2
done
test "$(adb shell getprop sys.boot_completed | tr -d '\r')" == 1 || { tail -20 "$RUNNER_TEMP/emulator.log"; exit 1; }
adb shell input keyevent KEYCODE_WAKEUP
adb shell wm dismiss-keyguard
adb shell settings put global window_animation_scale 0
adb shell settings put global transition_animation_scale 0
adb shell settings put global animator_duration_scale 0
adb shell settings put secure show_ime_with_hard_keyboard 0
adb shell settings put system screen_off_timeout 1800000
adb shell wm size
adb shell getprop ro.build.version.release
adb shell getprop ro.product.cpu.abilist
adb shell dumpsys webviewupdate | grep -E 'Current WebView package|Preferred WebView package' || true
