"""Lab-admin witness checks are offline tests, not evidence of a live fault."""
import copy
import json
from pathlib import Path
import subprocess
import sys

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "demo/go-endpoint/readiness_witness.py"
PHASES = ("before", "during", "after")


def invoke(*args):
    return subprocess.run([sys.executable, "-O", str(SCRIPT), *map(str, args)],
                          capture_output=True, text=True, timeout=5)


@pytest.fixture
def proof(tmp_path):
    patch = invoke("patch")
    assert patch.returncode == 0
    probe = json.loads(patch.stdout)[0]["value"]
    for phase in PHASES:
        ready = phase != "during"
        deploy = {"kind": "Deployment", "apiVersion": "apps/v1",
                  "metadata": {"name": "checkout-api", "uid": "deploy-uid", "namespace": "golden-demo",
                               "generation": 3, "resourceVersion": "12"},
                  "spec": {"replicas": 2, "selector": {"matchLabels": {"app": "checkout-api"}},
                           "template": {"spec": {"containers": [{"name": "checkout", "readinessProbe": probe}]}}},
                  "status": {"replicas": 2, "updatedReplicas": 2, "observedGeneration": 3}}
        if ready:
            deploy["status"].update(readyReplicas=2, availableReplicas=2)
        pods = {"kind": "PodList", "apiVersion": "v1", "metadata": {"resourceVersion": "31"}, "items": []}
        for n in (1, 2):
            pods["items"].append({
                "metadata": {"name": f"checkout-{n}", "uid": f"pod-{n}", "namespace": "golden-demo",
                             "labels": {"app": "checkout-api"},
                             "ownerReferences": [{"kind": "ReplicaSet", "uid": "rs-uid", "controller": True}]},
                "spec": {"containers": [{"name": "checkout", "readinessProbe": probe}]},
                "status": {"phase": "Running", "conditions": [{"type": "Ready", "status": "True" if ready else "False"}],
                           "containerStatuses": [{"name": "checkout", "containerID": f"container-{n}",
                                                  "ready": ready, "restartCount": 0, "state": {"running": {}}}]},
            })
        for suffix, obj in (("deployment", deploy), ("pods", pods)):
            (tmp_path / f"{phase}-{suffix}.json").write_text(json.dumps(obj), encoding="utf-8")
        (tmp_path / f"{phase}-health.txt").write_text(f"checkout-1 200 {int(not ready)}\ncheckout-2 200 {int(not ready)}\n", encoding="utf-8")
    return tmp_path


def mutate(proof, phase, suffix, change):
    path = proof / f"{phase}-{suffix}.json"
    obj = json.loads(path.read_text())
    change(obj)
    path.write_text(json.dumps(obj), encoding="utf-8")


def test_readiness_only_witness_and_sorted_names(proof):
    result = invoke("verify", proof)
    assert result.returncode == 0, result.stderr
    result = invoke("names", proof, "during")
    assert result.returncode == 0 and result.stdout == "checkout-1\ncheckout-2\n"


@pytest.mark.parametrize("change", ["scale_zero", "generation", "unobserved", "pod_replacement",
                                   "restart", "container_replacement", "ready_during", "unknown_ready",
                                   "crash", "pagination", "duplicate", "probe", "health",
                                   "no_recovery", "missing_health", "boolean_replica", "unrelated", "sentinel_missing"])
def test_readiness_witness_rejects_other_faults_or_incomplete_evidence(proof, change):
    if change == "health":
        (proof / "during-health.txt").write_text("checkout-1 200 1\ncheckout-2 503 1\n")
    elif change == "sentinel_missing":
        (proof / "during-health.txt").write_text("checkout-1 200 0\ncheckout-2 200 1\n")
    elif change == "missing_health":
        (proof / "during-health.txt").unlink()
    elif change == "scale_zero":
        mutate(proof, "during", "deployment", lambda d: d["spec"].update(replicas=0))
    elif change == "boolean_replica":
        mutate(proof, "during", "deployment", lambda d: d["status"].update(readyReplicas=False))
    elif change == "generation":
        def update(d):
            d["metadata"]["generation"] = d["status"]["observedGeneration"] = 4
        mutate(proof, "during", "deployment", update)
    elif change == "unobserved":
        mutate(proof, "during", "deployment", lambda d: d["status"].update(observedGeneration=2))
    elif change == "pagination":
        mutate(proof, "during", "pods", lambda p: p["metadata"].update(continue_="bad", remainingItemCount=1))
    elif change == "duplicate":
        mutate(proof, "during", "pods", lambda p: p["items"].__setitem__(1, copy.deepcopy(p["items"][0])))
    elif change == "no_recovery":
        mutate(proof, "after", "pods", lambda p: p["items"][0]["status"]["conditions"][0].update(status="False"))
    else:
        def corrupt(p):
            pod = p["items"][0]
            c = pod["status"]["containerStatuses"][0]
            if change == "pod_replacement":
                pod["metadata"]["uid"] = "new-uid"
            elif change == "restart":
                c["restartCount"] = 1
            elif change == "container_replacement":
                c["containerID"] = "replacement"
            elif change == "ready_during":
                pod["status"]["conditions"][0]["status"] = "True"
            elif change == "unknown_ready":
                pod["status"]["conditions"][0]["status"] = "Unknown"
            elif change == "crash":
                c["state"] = {"waiting": {"reason": "CrashLoopBackOff"}}
            elif change == "probe":
                pod["spec"]["containers"][0]["readinessProbe"] = {"exec": {"command": ["true"]}}
            elif change == "unrelated":
                pod["metadata"]["labels"]["app"] = "unrelated"
        mutate(proof, "during", "pods", corrupt)
    result = invoke("verify", proof)
    assert result.returncode == 3 and not result.stdout
    assert result.stderr.startswith("UNKNOWN:")


@pytest.mark.parametrize("remote_health,expected", [("200 1", 0), ("200 0", 1), ("503 1", 1), ("transport_error", 1)])
def test_shell_snapshot_requires_expected_direct_health_and_sentinel(proof, remote_health, expected, tmp_path):
    import os
    lab = SCRIPT.with_name("run-kind.sh").read_text()
    function = lab[lab.index("readiness_snapshot() {"):lab.index('READINESS="$ROOT/readiness"')]
    output = tmp_path / "captured"
    output.mkdir()
    harness = """set -euo pipefail
kubectl() {
  if [[ "$*" == *"/deployments/checkout-api"* ]]; then cat "$FIXTURE/during-deployment.json";
  elif [[ "$*" == *"/pods?labelSelector"* ]]; then cat "$FIXTURE/during-pods.json";
  elif [[ "$*" == *" exec "* ]]; then
    if [[ "$REMOTE_HEALTH" == transport_error ]]; then return 1; fi
    printf '%s\\n' "$REMOTE_HEALTH"
  else return 1; fi
}
seq() { printf '1\\n'; }
sleep() { :; }
""" + function + '\nreadiness_snapshot "$OUT" during\n'
    result = subprocess.run(["bash", "-c", harness], capture_output=True, text=True, timeout=10,
                            cwd=SCRIPT.parents[2], env=dict(os.environ, FIXTURE=str(proof),
                            OUT=str(output), REMOTE_HEALTH=remote_health))
    assert result.returncode == expected, result.stderr
    if expected == 0:
        assert (output / "during-health.txt").read_text() == "checkout-1 200 1\ncheckout-2 200 1\n"
    else:
        assert not (output / "during-health.txt").read_text()
