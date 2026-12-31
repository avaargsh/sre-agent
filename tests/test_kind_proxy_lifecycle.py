"""A background shell function must not hide the live kubectl PID."""
import os
from pathlib import Path
import subprocess

import pytest

REPO = Path(__file__).resolve().parents[1]
SCRIPTS = [
    "demo/go-observe/pod-kind.sh",
    "demo/go-observe/pod-events-kind.sh",
    "demo/go-observe/pod-crashloop-kind.sh",
    "demo/go-observe/pod-scheduling-kind.sh",
    "demo/go-endpoint/wrong-port-kind.sh",
]


@pytest.mark.parametrize("relative", SCRIPTS)
def test_proxy_pid_is_actual_child_and_cleanup_reaps_it(tmp_path, relative):
    source = (REPO / relative).read_text()
    # Exercise the actual launch statement, including its restricted kubeconfig.
    launch = next(line for line in source.splitlines()
                  if " proxy --address=127.0.0.1 --port=" in line)
    stub = tmp_path / "kubectl"
    stub.write_text("""#!/usr/bin/env python3
import os, pathlib, signal, sys
assert sys.argv[1] == '--kubeconfig'
assert sys.argv[2] in (os.environ['WORK'] + '/reader.json', os.environ['WORK'] + '/reader')
assert sys.argv[3] == 'proxy'
pathlib.Path(os.environ['WORK'], 'actual.pid').write_text(str(os.getpid()))
signal.pause()
""")
    stub.chmod(0o700)
    env = dict(os.environ, WORK=str(tmp_path), PATH=str(tmp_path) + ":" + os.environ["PATH"])
    harness = r'''
set -euo pipefail
work="$WORK"
r() { kubectl --kubeconfig "$work/reader.json" "$@"; }
reader() { kubectl --kubeconfig "$work/reader" "$@"; }
cleanup() {
    if [[ -f "$WORK/actual.pid" ]]; then
        kill "$(cat "$WORK/actual.pid")" 2>/dev/null || true
    fi
    if [[ -n "${proxy_pid:-}" ]]; then
        kill "$proxy_pid" 2>/dev/null || true
        wait "$proxy_pid" 2>/dev/null || true
    fi
}
trap cleanup EXIT
''' + launch + r'''
proxy_pid=$!
for _ in $(seq 1 50); do
    test ! -f "$WORK/actual.pid" || break
    sleep 0.02
done
actual=$(cat "$WORK/actual.pid")
test "$proxy_pid" = "$actual"
kill "$proxy_pid"
wait "$proxy_pid" || true
! kill -0 "$actual" 2>/dev/null
'''
    result = subprocess.run(["bash", "-c", harness], env=env, capture_output=True,
                            text=True, timeout=10)
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize("relative", SCRIPTS)
def test_proxy_port_guard_rejects_an_owned_listener_and_allows_release(relative):
    import re
    import socket

    source = (REPO / relative).read_text()
    preflight = next(line for line in source.splitlines()
                     if "socket.socket()" in line and "127.0.0.1" in line)
    with socket.socket() as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        port = listener.getsockname()[1]
        command = re.sub(r'("127\.0\.0\.1",)\d+', rf'\g<1>{port}', preflight)
        assert command != preflight
        blocked = subprocess.run(["bash", "-c", command], capture_output=True,
                                 text=True, timeout=5)
        assert blocked.returncode != 0
    allowed = subprocess.run(["bash", "-c", command], capture_output=True,
                             text=True, timeout=5)
    assert allowed.returncode == 0, allowed.stderr
