#!/usr/bin/env python3
"""Exercise installed helper IPC on a disposable macOS CI runner.

Only loopback listeners are started. No TUN, proxy, DNS or public VPN change is
requested; privileged modes are tested only with deliberately invalid grants.
"""
import json
import os
import plistlib
import runpy
import socket
import struct
import subprocess
import time
import tempfile
from pathlib import Path

SOCKET = '/var/run/io.eivro.tun.sock'

def send(sock, value):
    data = json.dumps(value).encode()
    sock.sendall(struct.pack('!I', len(data)) + data)

def read_exact(sock, length):
    data = bytearray()
    while len(data) < length:
        block = sock.recv(length - len(data))
        if not block:
            raise RuntimeError('Helper closed the channel')
        data.extend(block)
    return bytes(data)

def receive(sock):
    size, = struct.unpack('!I', read_exact(sock, 4))
    assert 0 < size <= 131072
    return json.loads(read_exact(sock, size))

def connect(version):
    sock = socket.socket(socket.AF_UNIX)
    sock.settimeout(35)
    sock.connect(SOCKET)
    assert receive(sock) == {'event': 'hello', 'version': version}
    return sock

def free_port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]

def wait_closed(port):
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        with socket.socket() as sock:
            if sock.connect_ex(('127.0.0.1', port)) != 0:
                return
        time.sleep(.05)
    raise AssertionError('Proxy survived release of its owner')

def main():
    if os.uname().sysname != 'Darwin' or os.environ.get('GITHUB_ACTIONS') != 'true' or os.geteuid() == 0:
        raise SystemExit('Run only as the unprivileged user on a disposable macOS Actions runner')
    app = Path('/Applications/Eivro.app/Contents')
    info = plistlib.loads((app / 'Info.plist').read_bytes())
    version = info['CFBundleShortVersionString']
    assert info['CFBundleIdentifier'] == 'io.eivro.Client'
    assert os.uname().machine == 'arm64' and info['LSMinimumSystemVersion'] == '26.0'
    helper = Path('/Library/PrivilegedHelperTools/io.eivro')
    for binary in [helper / 'eivro-tun', helper / 'sing-box', helper / 'xray']:
        assert binary.stat().st_uid == 0 and binary.stat().st_mode & 0o022 == 0
    for exe, expected in ((app / 'MacOS/eivro', f'Eivro {version}'),
                          (helper / 'eivro-tun', f'Eivro TUN {version}')):
        assert subprocess.check_output([exe, '--version'], text=True).strip() == expected
    for name, script, prefix in [('xray', 'fetch-xray.py', ['Xray']),
                                 ('sing-box', 'fetch-core.py', ['sing-box', 'version'])]:
        pin = runpy.run_path(str(Path(__file__).with_name(script)))['VERSION']
        for directory in (app / 'MacOS', helper):
            binary = directory / name
            line = subprocess.check_output([binary, 'version'], text=True).splitlines()[0]
            assert line.split()[:len(prefix) + 1] == [*prefix, pin], line
        print(f'PASS: app and helper use {name} {pin}', flush=True)
    port = free_port()
    request = {'uri': 'ss://chacha20-ietf-poly1305:synthetic@127.0.0.1:9', 'bypass': [], 'port': port}
    # Exercise the same VLESS WS/TLS/Mux URI as the installed client. Local
    # mode only validates/listens; loopback transport tests verify actual data.
    mux_request = dict(request, uri='vless://a3ba7b44-3275-42e7-9a54-30aa2bde0437@127.0.0.1:9'
        '?security=tls&type=ws&sni=ci.invalid&path=%2Fstream&mux=true&muxConcurrency=8',
        bridge_port=free_port())
    while mux_request['bridge_port'] == port:
        mux_request['bridge_port'] = free_port()
    with connect(version) as sock:
        send(sock, {'command': 'interfaces'})
        interfaces = receive(sock)
        assert interfaces['event'] == 'interfaces'
        assert any(link['up'] for link in interfaces['interfaces']), 'No usable native interfaces'
        for mode in ('tun', 'proxy'):
            send(sock, {'command': 'start', 'request': request, 'mode': mode, 'authorization': [0] * 32})
            assert receive(sock)['event'] == 'denied'
        for cycle in range(2):
            print(f'Local cycle {cycle + 1}: start', flush=True)
            send(sock, {'command': 'start', 'request': (request, mux_request)[cycle], 'mode': 'local', 'authorization': None})
            reply = receive(sock)
            assert reply['event'] == 'ready', reply
            print(f'Local cycle {cycle + 1}: ready', flush=True)
            with socket.create_connection(('127.0.0.1', port), timeout=3) as proxy:
                proxy.sendall(b'\x05\x01\x00')
                assert read_exact(proxy, 2) == b'\x05\x00'
            send(sock, {'command': 'stop'})
            assert receive(sock)['event'] == 'stopped'
            wait_closed(port)
            if cycle == 1:
                wait_closed(mux_request['bridge_port'])
        send(sock, {'command': 'start', 'request': request, 'mode': 'local', 'authorization': None})
        assert receive(sock)['event'] == 'ready'
    wait_closed(port)
    # Exercise the actual installed CGL/AppKit application with empty, private
    # settings. No VPN is started and no user configuration is read.
    # A schema-5 Mac installation must remain launchable after an upgrade.
    for background in (False, True):
        with tempfile.TemporaryDirectory(prefix='eivro-macos-smoke-') as config:
            settings = Path(config) / 'eivro' / 'settings.json'
            settings.parent.mkdir(mode=0o700)
            previous = {'schema': 5, 'autoconnect': False}
            settings.write_text(json.dumps(previous))
            settings.chmod(0o600)
            environment = dict(os.environ, XDG_CONFIG_HOME=config)
            gui = subprocess.Popen([str(app / 'MacOS/eivro')] + (['--background'] if background else []), env=environment,
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                time.sleep(5)
                assert gui.poll() is None, 'Installed GUI exited during native startup'
                screenshots = Path('work/macos-smoke')
                screenshots.mkdir(parents=True, exist_ok=True)
                if not background:
                    capture = subprocess.run(['/usr/sbin/screencapture', '-x',
                                              str(screenshots / 'desktop.png')],
                                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                             timeout=10)
                    if capture.returncode:
                        print('Native startup passed; screenshot permission unavailable')
                def usage():
                    fields = subprocess.check_output(['/bin/ps', '-p', str(gui.pid),
                        '-o', 'time=', '-o', 'rss='], text=True).split()
                    seconds = sum(float(part) * 60 ** index
                                  for index, part in enumerate(reversed(fields[0].split(':'))))
                    return seconds, int(fields[1])
                first_cpu, _ = usage()
                started = time.monotonic()
                time.sleep(10)
                assert gui.poll() is None, 'Installed GUI exited while idle'
                last_cpu, rss_kib = usage()
                elapsed = time.monotonic() - started
                report = {'scope': 'empty disconnected GUI, CI runner', 'background': background,
                          'sample_seconds': round(elapsed, 2),
                          'cpu_percent_one_core': round(100 * (last_cpu - first_cpu) / elapsed, 3),
                          'rss_mib': round(rss_kib / 1024, 2)}
                (screenshots / ('idle-background.json' if background else 'idle-visible.json')).write_text(json.dumps(report, indent=2) + '\n')
                print('Native idle sample:', json.dumps(report))
            finally:
                gui.terminate()
                try:
                    gui.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    gui.kill()
                    gui.wait()
    print('PASS: installed metadata, launchd IPC, rejected authorization, Local start/stop/reconnect/owner exit')

if __name__ == '__main__':
    try:
        main()
    except Exception:
        # Only synthetic CI processes: sample stacks, never memory or config.
        report = Path('work/macos-smoke')
        report.mkdir(parents=True, exist_ok=True)
        rows = subprocess.check_output(['/bin/ps', '-axo', 'pid=,ppid=,etime=,state=,comm='], text=True).splitlines()
        relevant = [row for row in rows if any(name in row for name in ('eivro-tun', 'sing-box', '/xray'))]
        print('Processes at failure:', '\n'.join(relevant), flush=True)
        for row in relevant:
            pid = row.split()[0]
            try:
                subprocess.run(['sudo', '/usr/bin/sample', pid, '1', '-file', str(report / f'process-{pid}.txt')],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
            except (OSError, subprocess.TimeoutExpired):
                print(f'Could not sample process {pid}', flush=True)
        raise
