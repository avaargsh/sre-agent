"""Static inventory contract for the actual config lab source files."""
import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
ENTRY = 'demo/go-observe/invalid_config_lab.py'
REPLAY = 'demo/go-observe/invalid_config_oracle.py'
APP = 'demo/go-observe/invalid_app_config.py'
RBAC = 'demo/go-observe/invalid-config-rbac.yaml'
SHELL = 'demo/go-observe/invalid-config-kind.sh'
SUPPORT = [REPLAY, APP, RBAC]
WORKFLOW = f'          python3 {REPLAY} --directory "$PROOF_DIR" --native "$NATIVE" > receipt.json\n'


def audit(read=None, support=SUPPORT, workflow=WORKFLOW):
    spec = importlib.util.spec_from_file_location('audit_python_lab', ROOT / 'scripts/audit_python_lab.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.python_lab_commands(ENTRY, support, [(ROOT / SHELL).read_text()],
                                      read or (lambda p: (ROOT / p).read_bytes()),
                                      replay_entry=REPLAY, workflow=workflow)


def test_config_source_closure():
    seen = set()
    def read(path):
        seen.add(path)
        return (ROOT / path).read_bytes()
    assert audit(read) == {'capture-pod', 'capture-events', 'replay-pod', 'replay-events'}
    assert seen == {ENTRY, *SUPPORT}


@pytest.mark.parametrize('missing', [APP, REPLAY, RBAC])
def test_missing_dependency(missing):
    def read(path):
        if path == missing:
            raise FileNotFoundError(path)
        return (ROOT / path).read_bytes()
    with pytest.raises((ValueError, OSError)):
        audit(read)


def test_replay_command_comment_not_counted():
    def read(path):
        raw = (ROOT / path).read_bytes()
        if path == REPLAY:
            raw = raw.replace(b"'replay-pod'", b"'fake-command'") + b'\n# replay-pod\n'
        return raw
    with pytest.raises(ValueError):
        audit(read)


def test_missing_independent_workflow_replay():
    with pytest.raises(ValueError):
        audit(workflow='# ' + WORKFLOW.strip())


def test_undeclared_application_source():
    with pytest.raises(ValueError):
        audit(support=[REPLAY, RBAC])
