import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
ENTRY = 'demo/go-endpoint/wrong_port_lab.py'
SUPPORT = ['demo/go-endpoint/' + n for n in ('wrong_port_event.py', 'wrong_port_event_capture.py', 'wrong_port_witness.py', 'wrong-port-fixtures.yaml')]
SHELL = 'demo/go-endpoint/wrong-port-kind.sh'


def audit(read, support=SUPPORT):
    spec = importlib.util.spec_from_file_location('audit_python_lab', ROOT / 'scripts/audit_python_lab.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.python_lab_commands(ENTRY, support, [(ROOT / SHELL).read_text()], read)


def test_actual_source_closure():
    seen = set()
    def read(path):
        seen.add(path)
        return (ROOT / path).read_bytes()
    assert {'capture-service-endpoints', 'replay-service-endpoints', 'diagnose-endpoints', 'evaluate-endpoints', 'capture-events', 'replay-events'} <= audit(read)
    assert seen == {ENTRY, *SUPPORT}


def test_missing_import_rejected():
    with pytest.raises(ValueError):
        audit(lambda p: (ROOT / p).read_bytes(), SUPPORT[1:])


def test_comment_is_not_a_native_command():
    def read(path):
        raw = (ROOT / path).read_bytes()
        if path == ENTRY:
            raw = raw.replace(b"'evaluate-endpoints'", b"'fake-command'") + b'\n# evaluate-endpoints\n'
        return raw
    assert 'evaluate-endpoints' not in audit(read)
