#!/usr/bin/env python3
"""Opt-in end-to-end VPN test. Only disposable Eivro AOSP AVDs and the QA app.

The local server accepts an ephemeral test credential and forwards the same
public HTTPS probes the client uses. No real subscription or VPS is involved.
"""
import argparse
import json
import os
from pathlib import Path
import re
import secrets
import socket
import subprocess
import tempfile
import time
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parent.parent
PACKAGE = "io.eivro.client.qa"
APK = ROOT / "android/app/build/outputs/apk/debug/app-debug.apk"


def adb(*args, timeout=30):
    return subprocess.check_output(
        ["adb", "-s", os.environ["ANDROID_SERIAL"], *args], timeout=timeout, text=True
    ).strip()


def shell(*args):
    return adb("shell", *args)


def nodes():
    result = adb("exec-out", "uiautomator", "dump", "/dev/tty", timeout=12)
    if "</hierarchy>" not in result:
        return []
    root = ET.fromstring(result.partition("</hierarchy>")[0] + "</hierarchy>")
    return list(root.iter("node"))


def wait_node(*names, timeout=30):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        for node in nodes():
            if node.get("enabled") == "true" and any(
                n in names for n in (node.get("text"), node.get("content-desc"),
                                     node.get("class"), node.get("resource-id"))
            ):
                return node
    raise RuntimeError(f"Expected control {names[0]!r} not found")


def tap(node):
    x, y, x2, y2 = map(int, re.findall(r"\d+", node.get("bounds")))
    shell("input", "tap", str((x+x2)//2), str((y+y2)//2))
    time.sleep(.25)


def click(*names):
    tap(wait_node(*names))


def vpn_networks():
    # Android 10 reports an owner UID and the older NetworkInfo format.
    # Do not match historical entries in the system event log.
    return [line for line in shell("dumpsys", "connectivity").splitlines()
            if "NetworkAgentInfo{" in line and ("ni{VPN CONNECTED" in line or
                                                 "type: VPN[], state: CONNECTED/" in line)]


def check_device(allow_reset):
    serial = os.environ.get("ANDROID_SERIAL", "")
    if not re.fullmatch(r"emulator-\d+", serial) or shell("getprop", "ro.kernel.qemu") != "1":
        raise RuntimeError("Set ANDROID_SERIAL to an Eivro AVD")
    name = adb("emu", "avd", "name").splitlines()[0]
    if not re.fullmatch(r"Eivro_API_\d+", name):
        raise RuntimeError("Only a dedicated Eivro_API_* device may be used")
    if vpn_networks() or shell("settings", "get", "secure", "always_on_vpn_app") not in ("", "null"):
        raise RuntimeError("Another VPN or Always-on policy is active")
    if not allow_reset and "package:" + PACKAGE in shell("pm", "list", "packages", PACKAGE).splitlines():
        raise RuntimeError("QA app already installed. Use --reset-qa only for disposable QA data")
    aapt = Path(os.environ["ANDROID_HOME"]) / "build-tools/35.0.0/aapt2"
    badging = subprocess.check_output([aapt, "dump", "badging", APK], text=True)
    if f"package: name='{PACKAGE}'" not in badging:
        raise RuntimeError("Build the dedicated -PeivroQa=true debug APK first")
    print(f"Testing {name} via {serial}", flush=True)


def import_fixture(port, password):
    shell("input", "keyevent", "KEYCODE_WAKEUP")
    shell("wm", "dismiss-keyguard")
    print(shell("am", "start", "-W", "-n", PACKAGE + "/io.eivro.client.MainActivity"))
    click("Добавить подключение")
    click("android.widget.EditText")
    key = f"ss://chacha20-ietf-poly1305:{password}@10.0.2.2:{port}#EivroLab"
    shell("input", "text", key)
    if "mInputShown=true" in shell("dumpsys", "input_method"):
        shell("input", "keyevent", "BACK")
    click("Добавить")
    wait_node("EivroLab")
    print("Imported synthetic server", flush=True)


def connect():
    click("Подключиться")
    for _ in range(4):
        item = wait_node("Подключено", "android:id/button1", "OK", "ОК",
                         "com.android.permissioncontroller:id/permission_allow_button")
        if item.get("text") == "Подключено":
            break
        if item.get("package") not in ("com.android.vpndialogs", "com.android.permissioncontroller",
                                        "com.google.android.permissioncontroller", "android"):
            raise RuntimeError("Unexpected permission window")
        tap(item)
    else:
        raise RuntimeError("Could not establish the tunnel")
    packages = shell("pm", "list", "packages", "-U", PACKAGE)
    uid = re.search(rf"package:{re.escape(PACKAGE)} uid:(\d+)", packages)
    if not uid or not any((PACKAGE in line or f"EstablishingAppUid: {uid[1]}]" in line)
                          and "0.0.0.0/0" in line and "::/0" in line for line in vpn_networks()):
        raise RuntimeError("Dual-stack TUN is not owned by the QA app")


def run_test(cycles, port, password, blocked_dns, capture):
    if "Success" not in adb("install", "-r", str(APK), timeout=90):
        raise RuntimeError("QA install failed")
    if "Success" not in shell("pm", "clear", PACKAGE):
        raise RuntimeError("Could not reset the QA fixture")
    import_fixture(port, password)
    for i in range(cycles):
        connect()
        if blocked_dns:
            wait_node("DNS не ответил. Проверьте адрес в маршрутах.", timeout=10)
        if i == 0 and capture:
            with capture.open("xb") as image:
                subprocess.run(
                    ["adb", "-s", os.environ["ANDROID_SERIAL"], "exec-out", "screencap", "-p"],
                    stdout=image, check=True, timeout=15
                )
        if not blocked_dns and i == 0:
            click("Проверка")
            click("Проверить")
            wait_node("Соединение работает")
            click("VPN")
        if i == cycles - 1:
            shell("am", "force-stop", PACKAGE)
        else:
            click("Отключить")
            wait_node("Не подключено")
        for _ in range(20):
            if not vpn_networks():
                break
            time.sleep(.2)
        else:
            raise RuntimeError("Stale VPN interface after disconnect")
        print(f"Dual-stack VPN cycle {i+1}/{cycles} passed", flush=True)
    if password in adb("logcat", "-d", "-t", "5000"):
        raise RuntimeError("Synthetic credential found in logcat")
    scenario = "blocked DNS, HTTPS by IP" if blocked_dns else "DNS and HTTPS"
    print(f"PASS: {scenario}, repeated connect, stop, process death, log check")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reset-qa", action="store_true", help="clear only io.eivro.client.qa")
    parser.add_argument("--blocked-dns", action="store_true",
                        help="reject resolver traffic at the test server, expect VPN with a DNS warning")
    parser.add_argument("--capture", type=Path, help="save a synthetic QA screenshot to a new PNG")
    parser.add_argument("--cycles", type=int, default=3, choices=range(2, 21))
    args = parser.parse_args()
    check_device(args.reset_qa)
    password = secrets.token_hex(16)
    with socket.socket() as reserve:
        reserve.bind(("127.0.0.1", 0))
        port = reserve.getsockname()[1]
    config = {
        "log": {"disabled": True},
        "inbounds": [{"type": "shadowsocks", "listen": "127.0.0.1", "listen_port": port,
                      "method": "chacha20-ietf-poly1305", "password": password}],
        "outbounds": [{"type": "direct", "tag": "direct"}],
        "dns": {"servers": [{"type": "local", "tag": "local"}]},
        "route": {"default_domain_resolver": "local", "rules": [
            {"port": 53, "action": "hijack-dns"}, {"ip_is_private": True, "action": "reject"}]},
    }
    if args.blocked_dns:
        config["route"]["rules"][0] = {"port": [53, 853], "action": "reject"}
        # A domain-based HTTPS probe cannot establish success through this
        # server. Only a certificate-verified numeric HTTPS request can.
        config["route"]["rules"].insert(0, {"domain_regex": [".+"], "action": "reject"})
    with tempfile.TemporaryDirectory() as work:
        path = Path(work) / "fixture.json"
        path.write_text(json.dumps(config))
        with subprocess.Popen([ROOT / "vendor/sing-box", "run", "-c", path]) as server:
            try:
                time.sleep(.3)
                if server.poll() is not None:
                    raise RuntimeError("Fixture server did not start")
                run_test(args.cycles, port, password, args.blocked_dns, args.capture)
            finally:
                server.terminate()
                shell("am", "force-stop", PACKAGE)


if __name__ == "__main__":
    main()
