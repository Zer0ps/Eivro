#!/usr/bin/env bash
# The emulator is an isolated AOSP phone. Reuse user data across runs.
set -euo pipefail
if [[ -f "${EIVRO_DEV:-$HOME/.local/share/eivro-dev}/env.sh" ]]; then
    source "${EIVRO_DEV:-$HOME/.local/share/eivro-dev}/env.sh"
fi
: "${ANDROID_HOME:?Set ANDROID_HOME first}"
api="${EIVRO_API:-36}"
name="Eivro_API_${api}"
export ANDROID_AVD_HOME="${ANDROID_AVD_HOME:-${ANDROID_USER_HOME:-$HOME/.android}/avd}"
dir="$ANDROID_AVD_HOME/$name.avd"
image_api="$api"
if [[ "$api" == 37 ]]; then image_api=37.0; fi
image="system-images/android-$image_api/default/x86_64/"
[[ "$api" =~ ^[0-9]+$ && -f "$ANDROID_HOME/${image}system.img" ]] || {
    echo "Install the AOSP x86_64 system image for Android API $api." >&2
    exit 1
}
if [[ ! -f "$dir/config.ini" ]]; then
    umask 077
    mkdir -p "$dir"
    cat > "$ANDROID_AVD_HOME/$name.ini" <<INI
avd.ini.encoding=UTF-8
path=$dir
target=android-$api
INI
    cat > "$dir/config.ini" <<INI
AvdId=$name
PlayStore.enabled=false
abi.type=x86_64
avd.ini.displayname=Eivro API $api
avd.ini.encoding=UTF-8
disk.dataPartition.size=6G
fastboot.forceColdBoot=yes
hw.audioInput=no
hw.audioOutput=no
hw.camera.back=none
hw.camera.front=none
hw.cpu.arch=x86_64
hw.cpu.ncore=4
hw.device.manufacturer=Eivro
hw.device.name=EivroPhone
hw.gpu.enabled=yes
hw.gpu.mode=auto
hw.keyboard=yes
hw.lcd.density=420
hw.lcd.height=2340
hw.lcd.width=1080
hw.ramSize=4096
hw.sensors.orientation=yes
hw.dPad=no
hw.mainKeys=no
hw.sdCard=no
image.sysdir.1=$image
runtime.network.latency=none
runtime.network.speed=full
showDeviceFrame=no
skin.dynamic=yes
skin.name=1080x2340
skin.path=_no_skin
tag.display=Default Android System Image
tag.id=default
vm.heapSize=384
INI
fi
"$ANDROID_HOME/emulator/emulator" -accel-check
exec "$ANDROID_HOME/emulator/emulator" -avd "$name" -accel on -gpu host -feature -Vulkan -no-snapshot -no-audio -no-boot-anim -no-metrics "$@"
