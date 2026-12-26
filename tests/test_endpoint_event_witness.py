"""Offline Event witness contract; synthetic samples, not live kubelet evidence."""
import copy
import importlib.util
import json
import os
from pathlib import Path
import sys

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "demo/go-endpoint/event_witness.py"
sys.path.insert(0, str(SCRIPT.parent))
from test_endpoint_readiness_witness import proof  # noqa: F401

@pytest.fixture
def witness():
    spec = importlib.util.spec_from_file_location("event_witness", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def event(uid="event-1", pod="checkout-1", count=1, message="Readiness probe failed: synthetic private body"):
    return {"metadata": {"uid": uid, "namespace": "golden-demo"},
            "involvedObject": {"apiVersion": "v1", "kind": "Pod", "namespace": "golden-demo",
                               "name": pod, "uid": "pod-" + pod[-1],
                               "fieldPath": "spec.containers{checkout}"},
            "type": "Warning", "reason": "Unhealthy", "source": {"component": "kubelet"},
            "message": message, "count": count}


def test_new_or_advanced_readiness_event_only(witness):
    before = [event(count=2)]
    during = [event(count=3), event(uid="event-2")]
    assert witness.advance(before, during) == [
        {"event_uid": "event-1", "before_count": 2, "during_count": 3},
        {"event_uid": "event-2", "before_count": 0, "during_count": 1},
    ]
    assert "private" not in json.dumps(witness.advance(before, during))


@pytest.mark.parametrize("change", ["unchanged", "decreased", "wrong_source", "wrong_reason", "liveness",
                                    "wrong_container", "bool_count", "same_uid_changed_kind"])
def test_reject_stale_or_other_event(witness, change):
    before = [event(count=2)]
    row = event(count=3)
    if change == "unchanged":
        row["count"] = 2
    elif change == "decreased":
        row["count"] = 1
    elif change == "wrong_source":
        row["source"]["component"] = "operator"
    elif change == "wrong_reason":
        row["reason"] = "BackOff"
    elif change == "liveness":
        row["message"] = "Liveness probe failed: secret"
    elif change == "wrong_container":
        row["involvedObject"]["fieldPath"] = "spec.containers{other}"
    elif change == "bool_count":
        row["count"] = True
    elif change == "same_uid_changed_kind":
        before[0]["reason"] = "Started"
    if change == "bool_count":
        with pytest.raises(ValueError):
            witness.advance(before, [row])
    else:
        assert witness.advance(before, [row]) == []


def test_series_counter(witness):
    before = event(count=1)
    after = copy.deepcopy(before)
    before["series"] = {"count": 4}
    after["series"] = {"count": 5}
    assert witness.advance([before], [after])[0]["before_count"] == 4


def raw_list(rows, rv="100"):
    return json.dumps({"apiVersion": "v1", "kind": "EventList",
                       "metadata": {"resourceVersion": rv}, "items": rows}).encode()


@pytest.mark.parametrize("problem", ["wrong_uid", "partial", "duplicate", "admin_diff", "wrong_rv",
                                     "zero_rv", "wrong_kind", "extra_field"])
def test_source_gate(witness, problem):
    obs = json.loads(raw_list([event()]))
    admin = copy.deepcopy(obs)
    if problem == "wrong_uid":
        obs["items"][0]["involvedObject"]["uid"] = "other"
        admin = copy.deepcopy(obs)
    elif problem == "partial":
        obs["metadata"]["continue"] = "next"
        admin = copy.deepcopy(obs)
    elif problem == "duplicate":
        obs["items"].append(copy.deepcopy(obs["items"][0]))
        admin = copy.deepcopy(obs)
    elif problem == "admin_diff":
        admin["items"][0]["count"] = 2
    elif problem == "wrong_rv":
        admin["metadata"]["resourceVersion"] = "99"
    elif problem == "zero_rv":
        obs["metadata"]["resourceVersion"] = "0"
        admin = copy.deepcopy(obs)
    elif problem == "wrong_kind":
        obs["kind"] = "List"
        admin = copy.deepcopy(obs)
    elif problem == "extra_field":
        admin["items"][0]["message"] = "changed"
    with pytest.raises(ValueError):
        witness.sources(json.dumps(obs).encode(), json.dumps(admin).encode(), "checkout-1", "pod-1")


def test_real_native_replay_and_parent_binding(witness, proof, tmp_path):
    native = os.environ.get("SRE_ENDPOINT_EVENT_NATIVE")
    if not native:
        pytest.skip("requires built Go native executable")
    root = tmp_path / "events"
    root.mkdir()
    # Every phase's fixture has stable Pod identity; the native event
    # validator independently checks the raw identity and projection.
    for phase in ("before", "during"):
        directory = root / phase
        directory.mkdir()
        for i, n in enumerate((1, 2)):
            row = event(uid=f"event-{n}", pod=f"checkout-{n}", count=1 if phase == "before" else 2)
            raw = raw_list([row], "100" if phase == "before" else "200")
            for suffix in ("raw.json", "admin.json"):
                (directory / f"pod-{i}.{suffix}").write_bytes(raw)
            report = witness.native_report(native, raw, f"checkout-{n}", f"pod-{n}")
            (directory / f"pod-{i}.report.json").write_bytes(report)
    receipt = witness.review(proof, root, native)
    assert receipt["status"] == "STRUCTURALLY_LINKED"
    assert len(receipt["pods"]) == 2
    assert receipt["event_freshness_verified"] is False
    assert receipt["source_authenticated"] is False
    assert receipt["root_cause_verified"] is False
    assert "private" not in json.dumps(receipt)
    bad = root / "during/pod-0.report.json"
    original = bad.read_bytes()
    bad.write_text("{}")
    with pytest.raises(ValueError):
        witness.review(proof, root, native)
    bad.write_bytes(original)
    # Changes to parent snapshots that remain semantically admissible still
    # change the receipt and fail the workflow's byte comparison.
    parent = proof / "after-pods.json"
    saved = parent.read_text()
    obj = json.loads(saved)
    obj["metadata"]["resourceVersion"] = "32"
    parent.write_text(json.dumps(obj))
    assert witness.review(proof, root, native) != receipt
    parent.write_text(saved)
    # Same resourceVersion cannot have a contradictory advanced counter.
    raw = raw_list([event(count=2)], "100")
    for suffix in ("raw.json", "admin.json"):
        (root / f"during/pod-0.{suffix}").write_bytes(raw)
    bad.write_bytes(witness.native_report(native, raw, "checkout-1", "pod-1"))
    with pytest.raises(ValueError):
        witness.review(proof, root, native)


def test_control_plane_authored_events_capture(witness, proof, tmp_path, monkeypatch):
    """Actual HTTPS, etcd, RBAC and kubectl exact read; no running kubelet."""
    native = os.environ.get("SRE_ENDPOINT_EVENT_NATIVE")
    bins = [os.environ.get(name) for name in ("SRE_KUBE_APISERVER_BIN", "SRE_ETCD_BIN", "SRE_KUBECTL_BIN")]
    if not native or not all(bins):
        pytest.skip("requires native CLI and disposable real control-plane binaries")
    from kube_api_lab import native_kube_lab, private_write
    import shutil
    with native_kube_lab(tmp_path / "private-lab", SCRIPT.parents[2], *bins) as lab:
        # The independent readiness parent here is deliberately synthetic,
        # bound to actual API-created Pod identities for testing collection.
        actual = json.loads(lab.kube("-n", "golden-demo", "get", "pods", "-o", "json"))["items"]
        pods = sorted((p["metadata"]["name"], p["metadata"]["uid"]) for p in actual)
        assert len(pods) == 2
        for phase in ("before", "during", "after"):
            path = proof / f"{phase}-pods.json"
            data = json.loads(path.read_text())
            for row, (name, uid) in zip(data["items"], pods):
                row["metadata"].update(name=name, uid=uid)
            path.write_text(json.dumps(data))
            (proof / f"{phase}-health.txt").write_text("".join(f"{name} 200 {int(phase == 'during')}\n" for name, _ in pods))
        lab.kube("apply", "-f", str(SCRIPT.parents[2] / "demo/go-observe/sre-agent-event-rbac.yaml"))
        token = lab.kube("-n", "golden-demo", "create", "token", "sre-agent-event-reader", "--duration=10m").decode().strip()
        token_file = lab.config.parent / "events.token"
        private_write(token_file, token + "\n")
        monkeypatch.setenv("KUBECONFIG", str(lab.config))
        monkeypatch.setenv("PATH", str(Path(bins[2]).parent) + os.pathsep + os.environ["PATH"])
        assert shutil.which("kubectl") == bins[2]
        base = "/api/v1/namespaces/golden-demo/events"

        def create(i):
            name, uid = pods[i]
            row = event(pod=name)
            row["involvedObject"]["uid"] = uid
            row["metadata"] = {"name": f"operator-fixture-{i}", "namespace": "golden-demo"}
            row.update(apiVersion="v1", kind="Event")
            # Operator-authored imitation of the kubelet Event fields. Real
            # event provenance is explicitly NOT asserted by witness.review.
            lab.admin_request("POST", base, row)

        create(0)
        root = tmp_path / "event-capture"
        root.mkdir(mode=0o700)
        with pytest.raises(ValueError):
            witness.collect(proof, root, "before", native, lab.url, lab.ca, lab.reader_file)
        assert not list(root.iterdir())
        witness.collect(proof, root, "before", native, lab.url, lab.ca, token_file)
        lab.admin_request("PATCH", base + "/operator-fixture-0", {"count": 2}, patch=True)
        create(1)
        witness.collect(proof, root, "during", native, lab.url, lab.ca, token_file)
        receipt = witness.review(proof, root, native)
        assert [p["readiness_warnings"][0]["before_count"] for p in receipt["pods"]] == [1, 0]
        assert [p["readiness_warnings"][0]["during_count"] for p in receipt["pods"]] == [2, 1]
        assert receipt["source_authenticated"] is False
        assert "private body" not in json.dumps(receipt)
        # A second publication of a phase would erase the original evidence.
        with pytest.raises(ValueError):
            witness.collect(proof, root, "during", native, lab.url, lab.ca, token_file)
        if destination := os.environ.get("SRE_ENDPOINT_EVENT_CONTROL_PROOF"):
            out = Path(destination)
            out.mkdir(mode=0o700)
            shutil.copytree(root, out / "event-proof")
            parent = out / "synthetic-parent"
            parent.mkdir(mode=0o700)
            for phase in ("before", "during", "after"):
                for suffix in ("deployment.json", "pods.json", "health.txt"):
                    name = f"{phase}-{suffix}"
                    shutil.copyfile(proof / name, parent / name)
            (out / "event-proof/receipt.json").write_text(json.dumps(receipt, sort_keys=True, indent=2) + "\n")
