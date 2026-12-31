"""Controlled liveness evidence: independent app probe, kubelet restart and recovery."""
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request

import pytest

import test_pod_memory_oracle as memory

oracle = memory.oracle
ROOT = memory.ROOT
FIXTURE = ROOT / "demo/go-observe/pod-liveness-fixtures.yaml"
NS, POD, UID, SHA = "sre-liveness-lab", "recoverable-liveness", memory.UID, memory.SHA
SCENARIO = "liveness"
PHASES = ("before", "injected", "during", "after", "stable")


def app_source():
    block = FIXTURE.read_text().split("        - |\n", 1)[1].split("      resources:\n", 1)[0]
    return "\n".join(line[10:] if line else "" for line in block.splitlines()) + "\n"


def pod(phase):
    base = memory.pod("during" if phase == "during" else "before" if phase in ("before", "injected") else "after")
    base["metadata"].update(namespace=NS, name=POD, resourceVersion=str(100 + min(PHASES.index(phase), 3)))
    spec=base["spec"]
    spec.update(serviceAccountName="liveness-workload", terminationGracePeriodSeconds=5)
    app=spec["containers"][0]
    app["command"][-1] = app_source()
    app["livenessProbe"] = {"httpGet": {"path": "/livez", "port": 8080, "scheme": "HTTP"},
                             "initialDelaySeconds": 2, "periodSeconds": 5, "timeoutSeconds": 1,
                             "failureThreshold": 3, "successThreshold": 1}
    app["readinessProbe"] = {"httpGet": {"path": "/", "port": 8080, "scheme": "HTTP"},
                              "periodSeconds": 1, "timeoutSeconds": 1, "failureThreshold": 1, "successThreshold": 1}
    status=base["status"]["containerStatuses"][0]
    if status["restartCount"]:
        status["lastState"]["terminated"].update(exitCode=0, reason="Completed", containerID="containerd://failed-" + ("second" if phase == "during" else "third"))
    return base


def events(phase):
    data = memory.events("before" if phase in ("before", "injected") else "during")
    for item in data["items"]:
        item["metadata"]["namespace"] = NS
        item["involvedObject"].update(namespace=NS,name=POD)
    if phase != "before":
        for uid, reason, kind, message, count in [
            ("unhealthy", "Unhealthy", "Warning", "Liveness probe failed: HTTP probe failed with statuscode: 503", 1 if phase == "injected" else 6),
            ("killing", "Killing", "Normal", "Container app failed liveness probe, will be restarted", 3 if phase in ("after", "stable") else 2),
        ]:
            if phase == "injected" and reason == "Killing":
                continue
            data["items"].append({"metadata": {"namespace": NS, "uid": uid},
                                  "involvedObject": {"apiVersion": "v1", "kind": "Pod", "namespace": NS,
                                                     "name": POD, "uid": UID, "fieldPath": "spec.containers{app}"},
                                  "source": {"component": "kubelet"}, "type": kind, "reason": reason,
                                  "message": message, "count": count})
    return data


def bind(directory, phase, value):
    for name in ("admin-before.json", "observer.json", "admin-after.json"):
        memory.write(directory / name, value)
    findings = [{"container": "app", "code": "CrashLoopBackOff", "temporal_scope": "current"}] if phase == "during" else []
    report=memory.report(directory, value, "before")
    report["target"] = {"Namespace": NS, "Name": POD, "UID": UID}
    report["assessment"].update(findings=findings, status="SIGNALS_PRESENT" if findings else "UNKNOWN",
        reason="container status signals require independent investigation" if findings else "no recognized failure signal; health and recovery remain unverified")
    memory.write(directory / "report.json", report)


@pytest.fixture
def proof(tmp_path):
    for name in PHASES:
        directory = tmp_path / name
        directory.mkdir()
        bind(directory, name, pod(name))
        memory.write(directory / "events.json", events(name))
        sentinel = "present" if name in ("injected", "during") else "absent"
        probe = "unreachable" if name == "during" else "ok"
        livez = "unreachable" if name == "during" else "503" if name == "injected" else "200"
        (directory / "probe.txt").write_text(f"sentinel={sentinel}\nprobe={probe}\nlivez={livez}\n")
    return tmp_path


def test_verified_liveness_storm(proof):
    result = oracle.collect_observations(proof, UID, scenario=SCENARIO)
    assert set(result) == set(PHASES)
    assert result["during"]["app_restart_count"] >= 2
    assert result["during"]["liveness_killing_count"] == 2
    assert result["stable"]["app_container_id"] == result["after"]["app_container_id"]
    assert result["injected"]["app_container_id"] == result["before"]["app_container_id"]


@pytest.mark.parametrize("problem", ["missing_killing", "single_killing", "generic_killing", "readiness", "wrong_container", "wrong_reporter",
    "oom", "one_restart", "app_down_early", "no_503", "changed_app_before_restart", "restart_after_recovery", "replaced_after", "new_killing",
    "wrong_probe_path", "no_liveness", "wrong_threshold", "app_changed", "missing_phase", "event_count_bool", "lost_events", "injected_killing", "missing_terminated_id", "baseline_terminated_id", "changed_history"])
def test_rejects_wrong_liveness_attribution(proof, problem):
    phase = "injected" if problem in ("app_down_early","no_503","changed_app_before_restart","injected_killing") else "stable" if problem in ("restart_after_recovery","replaced_after","new_killing","lost_events","changed_history") else "during"
    directory = proof / phase
    value = pod(phase)
    app = value["status"]["containerStatuses"][0]
    spec = value["spec"]["containers"][0]
    e = events(phase)
    killing = next((v for v in e["items"] if v["reason"] == "Killing"), None)
    unhealthy = next(v for v in e["items"] if v["reason"] == "Unhealthy")
    if problem == "missing_killing": e["items"].remove(killing)
    elif problem == "single_killing": killing["count"] = 1
    elif problem == "generic_killing": killing["message"] = "Stopping container app"
    elif problem == "readiness": unhealthy["message"] = unhealthy["message"].replace("Liveness","Readiness")
    elif problem == "wrong_container": killing["involvedObject"]["fieldPath"] = "spec.containers{witness}"
    elif problem == "wrong_reporter": killing["source"]["component"] = "controller"
    elif problem == "oom": app["lastState"]["terminated"].update(reason="OOMKilled",exitCode=137)
    elif problem == "one_restart": app["restartCount"] = 1
    elif problem == "app_down_early": (directory/"probe.txt").write_text("sentinel=present\nprobe=unreachable\nlivez=unreachable\n")
    elif problem == "no_503": (directory/"probe.txt").write_text("sentinel=present\nprobe=ok\nlivez=200\n")
    elif problem in ("changed_app_before_restart","replaced_after"): app["containerID"] = "containerd://unexpected"
    elif problem == "restart_after_recovery": app["restartCount"] += 1
    elif problem == "new_killing": killing["count"] += 1
    elif problem == "wrong_probe_path": spec["livenessProbe"]["httpGet"]["path"] = "/"
    elif problem == "no_liveness": del spec["livenessProbe"]
    elif problem == "wrong_threshold": spec["livenessProbe"]["failureThreshold"] = 1
    elif problem == "app_changed": spec["command"][-1] += "\nsys.exit(42)\n"
    elif problem == "missing_phase":
        import shutil
        shutil.rmtree(proof / "injected")
    elif problem == "event_count_bool": killing["count"] = True
    elif problem == "lost_events": e["items"].remove(killing)
    elif problem == "missing_terminated_id": del app["lastState"]["terminated"]["containerID"]
    elif problem == "baseline_terminated_id": app["lastState"]["terminated"]["containerID"] = "containerd://app-before"
    elif problem == "changed_history": app["lastState"]["terminated"]["containerID"] = "containerd://unrelated"
    elif problem == "injected_killing": e["items"].append(next(v for v in events("during")["items"] if v["reason"] == "Killing"))
    bind(directory, phase, value)
    memory.write(directory / "events.json", e)
    with pytest.raises((ValueError, KeyError, TypeError, OSError)):
        oracle.collect_observations(proof, UID, scenario=SCENARIO)


def test_native_liveness_replay(proof):
    native = os.environ.get("SRE_LIVENESS_TEST_NATIVE")
    if not native: pytest.skip("set native for replay")
    result = oracle.review(proof, UID, SHA, Path(native), scenario=SCENARIO)
    assert result["schema_version"] == "sre.liveness-lab/v1"
    assert result["verdict"] == "MATCHED_CONTROLLED_LIVENESS_RESTART_RECOVERY"
    assert result["source_authenticated"] is result["live_execution_authenticated"] is result["production_eligible"] is result["execution_authorized"] is False
    memory.write(proof / "receipt.json", result)
    assert oracle.review(proof, UID, SHA, Path(native), scenario=SCENARIO) == result


def test_real_local_application_and_witness_probe(tmp_path):
    """Exercise actual app and witness shell (not kubelet scheduling or restart)."""
    import shutil
    if not shutil.which("wget"):
        pytest.skip("requires wget to exercise witness")
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    marker = tmp_path / "liveness"
    cmd = [sys.executable, "-u", "-c", app_source(), str(marker), str(port), "127.0.0.1"]
    script = (ROOT/"demo/go-observe/pod-crashloop-kind.sh").read_text().split("probe() {", 1)[1].split("capture_phase() {", 1)[0].split("witness sh -ec '", 1)[1].split("' sh ", 1)[0].replace("127.0.0.1:8080", f"127.0.0.1:{port}")
    def witness():
        return subprocess.run(["sh", "-ec", script, "sh", str(marker), "sre-liveness-ok", "liveness"],
                              capture_output=True, timeout=8, check=True).stdout
    def start():
        process = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        deadline = time.monotonic() + 5
        try:
            while True:
                try:
                    with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=0.5) as r:
                        assert r.read() == b"sre-liveness-ok\n"
                    return process
                except OSError:
                    assert process.poll() is None and time.monotonic() < deadline
                    time.sleep(0.05)
        except BaseException:
            process.kill(); process.wait(timeout=5)
            raise
    p = start()
    try:
        assert witness() == b"sentinel=absent\nprobe=ok\nlivez=200\n"
        marker.touch()
        assert witness() == b"sentinel=present\nprobe=ok\nlivez=503\n"
        # Sentinel does not self-terminate the app; an external SIGTERM is
        # required. This local signal is NOT a kubelet Killing Event.
        assert p.poll() is None
        p.terminate()
        assert p.wait(timeout=5) == 0
        assert witness() == b"sentinel=present\nprobe=unreachable\nlivez=unreachable\n"
        marker.unlink()
        recovered = start()
        try:
            assert witness() == b"sentinel=absent\nprobe=ok\nlivez=200\n"
        finally:
            recovered.terminate()
            assert recovered.wait(timeout=5) == 0
    finally:
        if p.poll() is None:
            p.kill(); p.wait(timeout=5)


def test_real_control_plane_liveness_fixture_admission_and_rbac(tmp_path):
    names = ("SRE_KUBE_APISERVER_BIN", "SRE_ETCD_BIN", "SRE_KUBECTL_BIN")
    bins = [os.environ.get(name) for name in names]
    if not all(bins):
        pytest.skip("set pinned native control-plane binaries")
    from kube_api_lab import native_kube_lab
    with tempfile.TemporaryDirectory(prefix="liveness-kube-", dir=tmp_path) as private:
        with native_kube_lab(Path(private)/"lab", ROOT, *map(Path,bins)) as lab:
            lab.kube("create","namespace",NS)
            lab.kube("-n",NS,"create","-f",str(FIXTURE))
            path = f"/api/v1/namespaces/{NS}/pods/{POD}"
            admitted = json.loads(lab.admin_request("GET",path))
            assert admitted["status"]["phase"] == "Pending"
            oracle.bounded_spec(admitted["spec"],SCENARIO)
            token = lab.kube("-n",NS,"create","token","liveness-reader","--duration=10m").decode().strip()
            assert lab.request("GET",path,token=token)[0] == 200
            for denied in (f"/api/v1/namespaces/{NS}/pods", f"/api/v1/namespaces/{NS}/pods/other",
                           f"/api/v1/namespaces/{NS}/secrets", f"/api/v1/namespaces/{NS}/events",
                           f"/api/v1/namespaces/default/pods/{POD}"):
                assert lab.request("GET",denied,token=token)[0] == 403
            assert lab.request("PATCH",path,token=token,obj={"metadata":{"labels":{"denied":"yes"}}},patch=True)[0] == 403
            assert lab.request("GET",path+"/log",token=token)[0] == 403
            assert lab.request("POST",path+"/exec",token=token)[0] == 403
            assert json.loads(lab.admin_request("GET",path))["metadata"].get("labels",{}) == admitted["metadata"].get("labels",{})
