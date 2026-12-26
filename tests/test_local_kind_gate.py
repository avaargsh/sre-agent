"""Local Kind gate safety/transfer contracts; fakes never count as live evidence."""
import hashlib
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
try:
    import local_kind_gate as gate
finally:
    sys.path.pop(0)

SHA = "a" * 40
TREE = "b" * 40
SOURCE = {"git_sha": SHA, "git_tree": TREE}


@pytest.mark.parametrize("case,variable", [("endpoint", "SRE_ENDPOINT_PROOF_DIR"),
                                          ("dns", "SRE_DNS_PROOF_DIR")])
@pytest.mark.parametrize("failure", ["wrong-context", "missing-kind", "existing-namespace", "existing-root", "symlink-root"])
def test_shell_guard_stops_before_any_apply(tmp_path, case, variable, failure):
    cluster = f"golden-{case}"
    context = "production" if failure == "wrong-context" else f"kind-{cluster}"
    listing = "other" if failure == "missing-kind" else cluster
    proof = tmp_path / "new proof"
    if failure == "existing-root":
        proof.mkdir()
        (proof / "sentinel").write_text("keep")
    elif failure == "symlink-root":
        target = tmp_path / "original"
        target.mkdir()
        (target / "sentinel").write_text("keep")
        proof.symlink_to(target, target_is_directory=True)
    log = tmp_path / "calls"
    harness = f"""
    kubectl() {{
      printf '%s:%s\\n' "${{KUBECONFIG:-ambient}}" "$*" >> {shlex.quote(str(log))}
      case "$*" in
        'config current-context') echo {shlex.quote(context)};;
        'create namespace golden-demo') test -f "$KUBECONFIG"; return 1;;
        *) echo 'unexpected kubectl mutation' >&2; return 99;;
      esac
    }}
    kind() {{
      printf 'kind:%s\\n' "$*" >> {shlex.quote(str(log))}
      case "$*" in
        'get clusters') echo {shlex.quote(listing)};;
        'get kubeconfig --name {cluster}') echo 'isolated kubeconfig';;
        *) return 99;;
      esac
    }}
    export -f kubectl kind
    bash {shlex.quote(str(ROOT / 'demo' / ('go-' + case) / 'run-kind.sh'))}
    """
    env = {**os.environ, variable: str(proof), "TMPDIR": str(tmp_path), "KUBECONFIG": "ambient"}
    result = subprocess.run(["bash", "-c", harness], cwd=ROOT, env=env, text=True,
                            capture_output=True, timeout=10)
    assert result.returncode != 0
    calls = log.read_text() if log.exists() else ""
    assert "apply" not in calls
    if failure == "existing-namespace":
        assert "create namespace golden-demo" in calls
        assert "ambient:create namespace" not in calls
        assert f"kind:get kubeconfig --name {cluster}" in calls
    else:
        assert "create namespace" not in calls
    if failure in ("existing-root", "symlink-root"):
        assert not calls
        assert (proof / "sentinel").read_text() == "keep"
    assert not list(tmp_path.glob(f"sre-{case}.*"))


@pytest.fixture
def clean_revision(monkeypatch):
    monkeypatch.setattr(gate, "revision", lambda sha, tree: SOURCE)


def test_clean_environment_disables_ambient_python_and_pip_overrides(monkeypatch):
    monkeypatch.setenv("PYTHONOPTIMIZE", "1")
    monkeypatch.setenv("PYTHONPATH", "/untrusted")
    monkeypatch.setenv("PIP_TARGET", "/other")
    monkeypatch.setenv("PIP_CONFIG_FILE", "/user-config")
    result = gate.clean_environment()
    assert "PYTHONOPTIMIZE" not in result and "PYTHONPATH" not in result
    assert "PIP_TARGET" not in result and result["PIP_CONFIG_FILE"] == os.devnull
    assert result["PYTHONNOUSERSITE"] == "1"
    assert result["PYTHONDONTWRITEBYTECODE"] == "1"


def test_exact_revision_rejects_dirty_or_mismatched_checkout(monkeypatch, tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    def git(*args):
        return subprocess.check_output(["git", "-C", str(repo), *args], text=True).strip()
    git("init", "-q")
    git("config", "user.email", "test@example.invalid")
    git("config", "user.name", "test")
    path = repo / "tracked"
    path.write_text("initial")
    git("add", "tracked")
    git("commit", "-qm", "initial")
    sha, tree = git("rev-parse", "HEAD"), git("rev-parse", "HEAD^{tree}")
    monkeypatch.setattr(gate, "REPO", repo)
    assert gate.revision(sha, tree) == {"git_sha": sha, "git_tree": tree}
    with pytest.raises(ValueError, match="does not match"):
        gate.revision(sha, TREE)
    path.write_text("changed")
    with pytest.raises(ValueError, match="clean"):
        gate.revision(sha, tree)
    git("update-index", "--assume-unchanged", "tracked")
    with pytest.raises(ValueError, match="clean"):
        gate.revision(sha, tree)


def test_exact_revision_rejects_ignored_input(monkeypatch, tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    def git(*args):
        return subprocess.check_output(["git", "-C", str(repo), *args], text=True).strip()
    git("init", "-q")
    git("config", "user.email", "test@example.invalid")
    git("config", "user.name", "test")
    (repo / "main.go").write_text("package main\nfunc main() {}\n")
    git("add", "main.go")
    git("commit", "-qm", "initial")
    sha, tree = git("rev-parse", "HEAD"), git("rev-parse", "HEAD^{tree}")
    monkeypatch.setattr(gate, "REPO", repo)
    (repo / ".git/info/exclude").write_text("hidden.go\n")
    (repo / "hidden.go").write_text("package main\nfunc init() {}\n")
    assert git("status", "--porcelain") == ""
    with pytest.raises(ValueError, match="ignored files"):
        gate.revision(sha, tree)
    (repo / "hidden.go").unlink()
    assert gate.revision(sha, tree) == {"git_sha": sha, "git_tree": tree}


@pytest.mark.parametrize("failure", ["tools", "remote", "daemon", "collision"])
def test_check_refuses_before_create(monkeypatch, failure):
    for key in ("DOCKER_HOST", "DOCKER_CONTEXT"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setattr(gate.shutil, "which", lambda x: None if failure == "tools" and x == "kind" else x)
    if failure == "remote":
        monkeypatch.setenv("DOCKER_HOST", "tcp://example.invalid:2375")
    calls = []
    def invoke(argv, **kwargs):
        calls.append(argv)
        if argv[:3] == ["docker", "context", "inspect"]:
            return "unix:///var/run/docker.sock"
        if argv[:2] == ["docker", "info"]:
            if failure == "daemon":
                raise subprocess.CalledProcessError(1, argv)
            return "28"
        if argv == ["kind", "get", "clusters"]:
            assert kwargs["env"]["KIND_EXPERIMENTAL_PROVIDER"] == "docker"
            return "golden-endpoint" if failure == "collision" else ""
        pytest.fail(f"unexpected call: {argv}")
    monkeypatch.setattr(gate, "invoke", invoke)
    with pytest.raises((ValueError, subprocess.CalledProcessError)):
        gate.preflight("endpoint")
    assert not any("create" in call or "delete" in call for call in calls)


@pytest.mark.parametrize("failure", [None, "create", "capture", "delete"])
def test_local_capture_only_deletes_own_successfully_created_cluster(
        tmp_path, monkeypatch, clean_revision, failure):
    monkeypatch.setattr(gate, "preflight", lambda case: {})
    calls = []
    def invoke(argv, *, env, timeout, log):
        calls.append(argv)
        assert Path(env["KUBECONFIG"]).parent == Path(env["TMPDIR"])
        assert Path(env["KUBECONFIG"]).parent.is_dir()
        assert Path(env["KUBECONFIG"]) != Path.home() / ".kube/config"
        kind = "capture" if argv[0] == "bash" else argv[1]
        if kind == failure:
            raise subprocess.CalledProcessError(1, argv)
        if kind == "capture":
            proof = Path(env["SRE_DNS_PROOF_DIR"])
            proof.mkdir()
            (proof / "fixture").write_bytes(b"synthetic")
        return ""
    monkeypatch.setattr(gate, "invoke", invoke)
    out = tmp_path / "capture"
    if failure:
        with pytest.raises(subprocess.CalledProcessError):
            gate.capture("dns", SHA, TREE, out)
        assert not (out / "capture.json").exists()
    else:
        report = gate.capture("dns", SHA, TREE, out)
        assert report["status"] == "CAPTURED"
        assert report["production_eligible"] is False
        assert not report["hosted_ci_verified"]
        assert len(report["artifacts"]) == 1
    deletions = [c for c in calls if c[:2] == ["kind", "delete"]]
    assert len(deletions) == (0 if failure == "create" else 1)


def frozen(tmp_path):
    source = tmp_path / "source"
    proof = source / "proof"
    proof.mkdir(parents=True)
    (proof / "sample.json").write_bytes(b"original")
    report = {"schema_version": gate.CAPTURE_SCHEMA, "case": "endpoint",
              "source": SOURCE, "status": "CAPTURED", "artifacts": gate.inventory(proof),
              "hosted_ci_verified": False, "source_authenticated": False,
              "production_eligible": False}
    gate.publish_report(source / "capture.json", report)
    pin = hashlib.sha256((source / "capture.json").read_bytes()).hexdigest()
    return source, pin


@pytest.mark.parametrize("failure", ["wrong-pin", "changed-proof", "extra-file", "symlink", "inside-source"])
def test_frozen_copy_rejects_before_any_native_execution(tmp_path, monkeypatch, clean_revision, failure):
    source, pin = frozen(tmp_path)
    out = tmp_path / "review"
    if failure == "wrong-pin":
        pin = "0" * 64
    elif failure == "changed-proof":
        (source / "proof/sample.json").write_bytes(b"changed")
    elif failure == "extra-file":
        (source / "proof/extra").write_bytes(b"added")
    elif failure == "symlink":
        (source / "proof/another").symlink_to(source / "proof/sample.json")
    elif failure == "inside-source":
        out = source / "proof/review"
    monkeypatch.setattr(gate, "invoke", lambda *a, **k: pytest.fail("must not run executable"))
    with pytest.raises((ValueError, OSError)):
        gate.review("endpoint", SHA, TREE, source, pin, out)
    assert not out.exists()


@pytest.mark.skipif(os.environ.get("SRE_LOCAL_KIND_REPLAY") != "1",
                    reason="optional real native local DNS replay (synthetic Kubernetes snapshots)")
def test_real_native_dns_review(tmp_path):
    sha, tree = gate.git(ROOT, "rev-parse", "HEAD"), gate.git(ROOT, "rev-parse", "HEAD^{tree}")
    exact = gate.revision(sha, tree)
    source = tmp_path / "source"
    proof = source / "proof"
    proof.mkdir(parents=True)
    ip = "10.96.0.88"
    host = "checkout-api.golden-demo.svc.cluster.local"
    def emit(name, value):
        (proof / name).write_text(json.dumps(value) + "\n")
    emit("admin-service.json", {"metadata": {"name": "checkout-api", "namespace": "golden-demo",
         "uid": "svc-1"}, "spec": {"clusterIP": ip, "ports": [{"port": 8080}]}})
    for label, good in (("good", True), ("bad", False)):
        pod = {"metadata": {"name": "dns-" + label, "namespace": "golden-demo", "uid": label},
               "status": {"phase": "Succeeded"}, "spec": {"dnsPolicy": "ClusterFirst" if good else "None",
               "dnsConfig": {"nameservers": [] if good else ["127.0.0.1"]},
               "containers": [{"name": "probe", "env": [{"name": "SERVICE_IP", "value": ip},
                                                         {"name": "SERVICE_HOST", "value": host}]}]}}
        emit(f"admin-dns-{label}-pod.json", pod)
        probe = {"schema_version": "sre.dns-probe/v1", "host": host, "service_ip": ip,
                 "resolver": "nameserver 10.96.0.10\n" if good else "nameserver 127.0.0.1\noptions timeout:1 attempts:1\n",
                 "dns_ok": good, "dns_addresses": [ip] if good else [],
                 "dns_error": "" if good else "resolver transport failed",
                 "name_http_status": 200 if good else 0, "direct_http_status": 200,
                 "direct_http_attempts": [200], "direct_http_errors": [""]}
        if not good:
            probe["dns_wire"] = {"schema_version": "sre.dns-wire/v1", "server": "127.0.0.1",
                                 "server_port": 53, "query_id": 7, "query_name": host, "query_type": "A",
                                 "rcode": -1, "answer_addresses": [], "error": "resolver transport failed",
                                 "transport_error_kind": "connection_refused"}
        emit(f"admin-dns-{label}.log", probe)
        emit(f"observer-dns-{label}.log", probe)
    native = tmp_path / "producer-native"
    gate.invoke(["go", "build", "-o", str(native), "./cmd/sre-agent"], timeout=600)
    gate.invoke([sys.executable, "demo/go-dns/build_episode.py", "--directory", str(proof)])
    for label, raw in (("healthy", "good"), ("broken", "bad")):
        gate.invoke([str(native), "diagnose-dns", "--probe", str(proof / f"observer-dns-{raw}.log"),
                     "--out", str(proof / f"{label}-observation.json")])
    gate.invoke([str(native), "evaluate-dns", "--episode", str(proof / "episode.json"),
                 "--healthy", str(proof / "healthy-observation.json"), "--broken", str(proof / "broken-observation.json"),
                 "--out", str(proof / "evaluation.json")])
    receipt = {"schema_version": gate.CAPTURE_SCHEMA, "case": "dns", "source": exact,
               "status": "CAPTURED", "artifacts": gate.inventory(proof), "hosted_ci_verified": False,
               "source_authenticated": False, "production_eligible": False}
    gate.publish_report(source / "capture.json", receipt)
    pin = hashlib.sha256((source / "capture.json").read_bytes()).hexdigest()
    review = gate.review("dns", sha, tree, source, pin, tmp_path / "review")
    assert review["status"] == "LOCALLY_REPLAYED" and review["production_eligible"] is False
    assert hashlib.sha256((source / "capture.json").read_bytes()).hexdigest() == pin
