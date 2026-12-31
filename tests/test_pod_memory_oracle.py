"""Bounded OOM lab: independent evidence, native replay and real local app control."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import resource
import socket
import subprocess
import tempfile
import sys
import time
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "demo/go-observe/pod-crashloop-oracle.py"
FIXTURE = ROOT / "demo/go-observe/pod-memory-fixtures.yaml"
SPEC = importlib.util.spec_from_file_location("pod_lifecycle_oracle", SCRIPT)
oracle = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(oracle)
NS, POD, UID, SHA = "sre-memory-lab", "recoverable-memory", "lab-pod-uid", "a" * 40
SCENARIO = "memory-limit"


def app_source():
    block = FIXTURE.read_text().split("        - |\n", 1)[1].split("      resources:\n", 1)[0]
    return "\n".join(line[10:] if line else "" for line in block.splitlines()) + "\n"


def write(path, obj):
    path.write_text(json.dumps(obj) + "\n")


def pod(phase):
    running = {"running": {"startedAt": "2026-01-01T00:00:00Z"}}
    fault = phase == "during"
    count = {"before": 0, "during": 2, "after": 3}[phase]
    app = {"name": "app", "ready": not fault, "restartCount": count,
           "containerID": "containerd://app-" + phase, "imageID": "sha256:" + "a" * 64,
           "state": {"waiting": {"reason": "CrashLoopBackOff"}} if fault else running,
           "lastState": {"terminated": {"exitCode": 137, "reason": "OOMKilled"}} if count else {}}
    witness = {"name": "witness", "ready": True, "restartCount": 0,
               "containerID": "containerd://stable", "imageID": "sha256:" + "b" * 64, "state": running, "lastState": {}}
    return {"apiVersion": "v1", "kind": "Pod", "metadata": {"namespace": NS, "name": POD, "uid": UID,
                "resourceVersion": str(100 + oracle.PHASES.index(phase))},
            "spec": {"restartPolicy": "Always", "automountServiceAccountToken": False,
                     "serviceAccountName": "memory-workload",
                     "containers": [{"name": "app", "image": "python:3.12-alpine", "command": ["python", "-u", "-c", app_source()],
                                    "resources": {"requests": {"cpu": "50m", "memory": "64Mi"}, "limits": {"cpu": "250m", "memory": "64Mi"}},
                                    "securityContext": {"allowPrivilegeEscalation": False, "capabilities": {"drop": ["ALL"]}},
                                    "volumeMounts": [{"name": "control", "mountPath": "/control", "readOnly": True}]},
                                   {"name": "witness", "image": "busybox:1.36.1", "command": ["sh", "-c", "sleep 3600"],
                                    "resources": {"requests": {"cpu": "10m", "memory": "32Mi"}, "limits": {"cpu": "100m", "memory": "32Mi"}},
                                    "securityContext": {"allowPrivilegeEscalation": False, "capabilities": {"drop": ["ALL"]}},
                                    "volumeMounts": [{"name": "control", "mountPath": "/control"}]}],
                     "volumes": [{"name": "control", "emptyDir": {"sizeLimit": "1Mi"}}]},
            "status": {"phase": "Running", "containerStatuses": [app, witness]}}


def events(phase):
    items = [] if phase == "before" else [{"metadata": {"namespace": NS, "uid": "backoff-uid"},
              "involvedObject": {"apiVersion": "v1", "kind": "Pod", "namespace": NS, "name": POD,
                                 "uid": UID, "fieldPath": "spec.containers{app}"},
              "source": {"component": "kubelet"}, "type": "Warning", "reason": "BackOff",
              "message": "Back-off restarting failed container app"}]
    return {"apiVersion": "v1", "kind": "EventList", "metadata": {"resourceVersion": "200"}, "items": items}


def report(path, value, phase):
    findings = []
    if phase == "during":
        app = value["status"]["containerStatuses"][0]
        code = "OOMKilled" if "terminated" in app["state"] else "CrashLoopBackOff"
        findings.append({"container": "app", "code": code, "temporal_scope": "current"})
    if phase != "before":
        findings.append({"container": "app", "code": "OOMKilled", "temporal_scope": "historical"})
    return {"schema_version": "sre.pod-diagnosis/v1", "target": {"Namespace": NS, "Name": POD, "UID": UID},
            "resource_version": value["metadata"]["resourceVersion"], "raw_sha256": hashlib.sha256((path / "observer.json").read_bytes()).hexdigest(),
            "source_authenticated": False, "assessment": {"status": "SIGNALS_PRESENT" if findings else "UNKNOWN",
                "reason": "container status signals require independent investigation" if findings else "no recognized failure signal; health and recovery remain unverified",
                "findings": findings, "root_cause_verified": False, "recovery_verified": False}}


def bind(path, value, phase):
    for name in ("admin-before.json", "observer.json", "admin-after.json"):
        write(path / name, value)
    write(path / "report.json", report(path, value, phase))


@pytest.fixture
def proof(tmp_path):
    for phase in oracle.PHASES:
        path = tmp_path / phase
        path.mkdir()
        bind(path, pod(phase), phase)
        write(path / "events.json", events(phase))
        (path / "probe.txt").write_text("sentinel=present\nprobe=unreachable\n" if phase == "during" else "sentinel=absent\nprobe=ok\n")
    return tmp_path


def test_bounded_same_pod_oom_recovery(proof):
    rows = oracle.collect_observations(proof, UID, scenario=SCENARIO)
    assert rows["before"]["app_restart_count"] == 0
    assert rows["during"]["app_restart_count"] == 2
    assert rows["after"]["app_restart_count"] == 3
    assert rows["during"]["memory_limit_bytes"] == 64 * 1024 * 1024
    assert rows["after"]["last_oom_exit_code"] == 137
    assert rows["after"]["backoff_event_uids"] == ["backoff-uid"]


@pytest.mark.parametrize("problem", ["wrong_limit", "changed_injector", "unbounded_witness", "privileged", "host_network", "host_volume", "app_args", "wrong_service_account", "baseline_oom", "wrong_reason", "exit_137_only", "incorrect_exit", "no_backoff", "wrong_event_uid", "false_current_oom", "lost_history", "after_unready", "witness_restart", "changed_image", "missing_image", "same_app", "different_admin", "fault_probe_ok", "alias"])
def test_rejects_unbound_or_unsafe_oom_evidence(proof, problem):
    name = "during"
    if problem == "baseline_oom": name = "before"
    if problem in {"false_current_oom", "lost_history", "after_unready", "same_app"}: name = "after"
    path = proof / name
    value = pod(name)
    app, witness = value["status"]["containerStatuses"]
    spec = value["spec"]
    if problem == "wrong_limit": spec["containers"][0]["resources"]["limits"]["memory"] = "1Gi"
    elif problem == "changed_injector": spec["containers"][0]["command"][-1] += "# changed\n"
    elif problem == "unbounded_witness": spec["containers"][1]["resources"] = {}
    elif problem == "privileged": spec["containers"][0]["securityContext"]["privileged"] = True
    elif problem == "host_network": spec["hostNetwork"] = True
    elif problem == "host_volume": spec["volumes"][0] = {"name": "control", "hostPath": {"path": "/"}}
    elif problem == "app_args": spec["containers"][0]["args"] = ["/tmp/wrong"]
    elif problem == "wrong_service_account": spec["serviceAccountName"] = "memory-reader"
    elif problem == "baseline_oom": app["lastState"] = {"terminated": {"reason": "OOMKilled", "exitCode": 137}}
    elif problem == "wrong_reason": app["lastState"]["terminated"]["reason"] = "Error"
    elif problem == "exit_137_only": del app["lastState"]["terminated"]["reason"]
    elif problem == "incorrect_exit": app["lastState"]["terminated"]["exitCode"] = 79
    elif problem == "lost_history": app["lastState"] = {}
    elif problem == "after_unready": app["ready"] = False
    elif problem == "witness_restart": witness["restartCount"] = 1
    elif problem == "changed_image": app["imageID"] = "sha256:" + "c" * 64
    elif problem == "missing_image": del witness["imageID"]
    elif problem == "same_app": app["containerID"] = "containerd://app-before"
    if value != pod(name): bind(path, value, name)
    if problem == "no_backoff": write(path / "events.json", events("before"))
    elif problem == "wrong_event_uid":
        e = events(name); e["items"][0]["involvedObject"]["uid"] = "other"; write(path / "events.json", e)
    elif problem == "false_current_oom":
        r = report(path, value, name); r["assessment"]["findings"][0]["temporal_scope"] = "current"; write(path / "report.json", r)
    elif problem == "different_admin": write(path / "admin-after.json", pod("before"))
    elif problem == "fault_probe_ok": (path / "probe.txt").write_text("sentinel=present\nprobe=ok\n")
    elif problem == "alias":
        (path / "observer.json").unlink(); (path / "observer.json").symlink_to(path / "admin-before.json")
    with pytest.raises((ValueError, KeyError, TypeError, OSError)):
        oracle.collect_observations(proof, UID, scenario=SCENARIO)


def test_exact_native_replay_and_receipt(proof):
    binary = os.environ.get("SRE_MEMORY_TEST_NATIVE")
    if not binary: pytest.skip("set SRE_MEMORY_TEST_NATIVE to a built native CLI")
    result = oracle.review(proof, UID, SHA, Path(binary).resolve(strict=True), scenario=SCENARIO)
    assert result["schema_version"] == "sre.memory-limit-lab/v1"
    assert result["verdict"] == "MATCHED_CONTROLLED_MEMORY_LIMIT_RECOVERY"
    assert result["native_reports_replayed"] is True
    for flag in ("source_authenticated", "live_execution_authenticated", "production_eligible", "execution_authorized"):
        assert result[flag] is False
    write(proof / "receipt.json", result)
    assert oracle.review(proof, UID, SHA, Path(binary).resolve(), scenario=SCENARIO) == result
    result["observations"]["after"]["last_oom_exit_code"] = 0
    write(proof / "receipt.json", result)
    with pytest.raises(ValueError, match="receipt mismatch"):
        oracle.review(proof, UID, SHA, Path(binary).resolve(), scenario=SCENARIO)


def test_local_app_serves_then_fails_distinctly_under_address_space_limit(tmp_path):
    # This is a real subprocess with RLIMIT_AS, NOT a Kubernetes cgroup OOM.
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]
    marker = tmp_path / "oom"
    def limit(): resource.setrlimit(resource.RLIMIT_AS, (64 << 20, 64 << 20))
    cmd = [sys.executable, "-u", "-c", app_source(), str(marker), str(port), "127.0.0.1"]
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, preexec_fn=limit)
    try:
        deadline = time.monotonic() + 5
        while True:
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=0.5) as response:
                    assert response.read() == b"sre-memory-ok\n"
                break
            except OSError:
                assert p.poll() is None and time.monotonic() < deadline
                time.sleep(0.05)
        marker.touch(); out, _ = p.communicate(timeout=5)
        assert p.returncode == 79 and b"without observed OOM kill" in out
        marker.unlink()
        recovered = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, preexec_fn=limit)
        try:
            deadline = time.monotonic() + 5
            while True:
                try:
                    with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=0.5) as response:
                        assert response.read() == b"sre-memory-ok\n"
                    break
                except OSError:
                    assert recovered.poll() is None and time.monotonic() < deadline
                    time.sleep(0.05)
        finally:
            recovered.terminate(); recovered.communicate(timeout=5)
    finally:
        if p.poll() is None: p.kill(); p.communicate(timeout=5)


def test_real_control_plane_memory_fixture_admission_and_rbac(tmp_path):
    """Actual API defaulting and RBAC, not a running Pod or an OOM event."""
    names = ("SRE_KUBE_APISERVER_BIN", "SRE_ETCD_BIN", "SRE_KUBECTL_BIN")
    bins = [os.environ.get(name) for name in names]
    if not all(bins):
        pytest.skip("set pinned native control-plane binaries for admission check")
    from kube_api_lab import native_kube_lab
    with tempfile.TemporaryDirectory(prefix="memory-kube-", dir=tmp_path) as private:
        with native_kube_lab(Path(private) / "lab", ROOT, *map(Path, bins)) as lab:
            lab.kube("create", "namespace", NS)
            lab.kube("-n", NS, "create", "-f", str(FIXTURE))
            path = f"/api/v1/namespaces/{NS}/pods/{POD}"
            raw = lab.admin_request("GET", path)
            admitted = json.loads(raw)
            assert admitted["status"]["phase"] == "Pending"
            oracle.memory_spec(admitted["spec"])
            token = lab.kube("-n", NS, "create", "token", "memory-reader", "--duration=10m").decode().strip()
            assert lab.request("GET", path, token=token)[0] == 200
            for denied in (f"/api/v1/namespaces/{NS}/pods", f"/api/v1/namespaces/{NS}/pods/other",
                           f"/api/v1/namespaces/{NS}/secrets", f"/api/v1/namespaces/{NS}/events",
                           f"/api/v1/namespaces/default/pods/{POD}"):
                assert lab.request("GET", denied, token=token)[0] == 403
            assert lab.request("PATCH", path, token=token, obj={"metadata": {"labels": {"denied": "yes"}}}, patch=True)[0] == 403
            assert lab.request("GET", path + "/log", token=token)[0] == 403
            assert lab.request("POST", path + "/exec", token=token)[0] == 403
            assert json.loads(lab.admin_request("GET", path))["metadata"].get("labels", {}) == admitted["metadata"].get("labels", {})


def terminated_oom(proof):
    value = pod("during")
    app = value["status"]["containerStatuses"][0]
    # Kubernetes 1.37 real capture showed a current terminated state
    # (OOMKilled, exit 137) while kubelet was backing off.
    app["state"] = {"terminated": {"exitCode": 137, "reason": "OOMKilled",
                                    "containerID": app["containerID"]}}
    app["lastState"]["terminated"]["containerID"] = "containerd://prior-oom"
    bind(proof / "during", value, "during")
    return value


def test_current_terminated_oom_is_distinct_from_waiting_backoff(proof):
    terminated_oom(proof)
    rows = oracle.collect_observations(proof, UID, scenario=SCENARIO)
    assert rows["during"]["memory_limit_bytes"] == 64 * 1024 * 1024
    assert rows["during"]["last_oom_exit_code"] == 137
    assert rows["after"]["last_oom_exit_code"] == 137


@pytest.mark.parametrize("problem", ["current_reason", "current_exit", "current_id", "missing_event", "false_waiting_finding", "missing_historical", "same_terminated_id"])
def test_terminated_oom_requires_current_and_historical_evidence(proof, problem):
    value = terminated_oom(proof)
    app = value["status"]["containerStatuses"][0]
    if problem == "current_reason": app["state"]["terminated"]["reason"] = "Error"
    elif problem == "current_exit": app["state"]["terminated"]["exitCode"] = 79
    elif problem == "current_id": app["state"]["terminated"]["containerID"] = "containerd://other"
    elif problem == "missing_historical": app["lastState"] = {}
    elif problem == "same_terminated_id": app["lastState"]["terminated"]["containerID"] = app["containerID"]
    bind(proof / "during", value, "during")
    if problem == "missing_event": write(proof / "during" / "events.json", events("before"))
    if problem == "false_waiting_finding":
        r = report(proof / "during", value, "during")
        r["assessment"]["findings"][0]["code"] = "CrashLoopBackOff"
        write(proof / "during" / "report.json", r)
    with pytest.raises((ValueError, KeyError, TypeError, OSError)):
        oracle.collect_observations(proof, UID, scenario=SCENARIO)
