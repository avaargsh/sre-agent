#!/usr/bin/env python3
"""Create an isolated lab ONLY in the named disposable Kind cluster."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

from kind_upstream_delivery import add_revision_arguments, destination, publish_report, revision
from kind_upstream_spec import CLUSTER, NAMESPACE, PHASES, SCRIPTS, configmap, corefile, lab_pod, service

HERE = Path(__file__).resolve().parent


def capture(kubeconfig):
    def kubectl(*args, data=None):
        return subprocess.run(
            ["kubectl", "--kubeconfig", str(kubeconfig), "--namespace", NAMESPACE, *args],
            input=data, text=True, stdout=subprocess.PIPE, check=True, timeout=240,
        ).stdout

    def create(resource):
        kubectl("create", "-f", "-", data=json.dumps(resource))

    def get(kind, *names):
        return json.loads(kubectl("get", kind, *names, "-o", "json"))

    def ready(name):
        kubectl("wait", f"pod/{name}", "--for=condition=Ready", "--timeout=180s")
        return get("pod", name)["status"]["podIP"]

    def execute(name, *args):
        return kubectl("exec", name, "-c", "lab", "--", *args)

    # Create, never apply: an existing namespace is a hard stop, not reused.
    kubectl("create", "namespace", NAMESPACE)
    create(configmap("scripts", {name: (HERE / name).read_text() for name in SCRIPTS}))
    create(lab_pod("http"))
    create(service())
    ready("http")
    service_ip = get("service", "http")["spec"]["clusterIP"]
    create(lab_pod("upstream", service_ip))
    upstream_ip = ready("upstream")
    create(configmap("forwarder-config", {"Corefile": corefile(upstream_ip)}))
    create(lab_pod("forwarder"))
    forwarder_ip = ready("forwarder")
    create(lab_pod("client"))
    ready("client")
    phases = []
    for phase in PHASES:
        before = get("pods")
        execute("upstream", "python", "/lab/kind_upstream_node.py", "set-phase", phase)
        row = json.loads(execute("client", "python", "/lab/kind_upstream_node.py", "client",
                                 phase, forwarder_ip, service_ip))
        phases.append({"phase": phase, "pods_before": before, "client": row,
                       "pods_after": get("pods"), "service": get("service", "http"),
                       "forwarder_config": get("configmap", "forwarder-config")})
    return {"schema_version": "sre.kind-upstream-dns/v1", "phases": phases,
            "scripts_config": get("configmap", "scripts"),
            "upstream_log": kubectl("logs", "upstream", "-c", "lab"),
            "http_log": kubectl("logs", "http", "-c", "lab")}


def capture_named_kind():
    # Never read the default Kubernetes context. The named Kind cluster
    # supplies its own temporary kubeconfig, which is not part of the proof.
    clusters = subprocess.check_output(["kind", "get", "clusters"], text=True, timeout=30)
    if CLUSTER not in clusters.splitlines():
        raise ValueError(f"required disposable Kind cluster {CLUSTER} does not exist")
    with tempfile.TemporaryDirectory(prefix="sre-kind-upstream-") as directory:
        config = Path(directory) / "kubeconfig"
        fd = os.open(config, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as stream:
            subprocess.run(["kind", "get", "kubeconfig", "--name", CLUSTER],
                           stdout=stream, check=True, timeout=30)
        return capture(config)


def produce(path, expected_sha, run_id=None, run_attempt=None):
    target = destination(path)
    source = revision(expected_sha, run_id, run_attempt)
    proof = capture_named_kind()
    if revision(expected_sha, run_id, run_attempt) != source:
        raise ValueError("source revision changed during capture")
    # Stage and publish only complete evidence; never replace a prior proof.
    publish_report(target, {**proof, "source_revision": source})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True, type=Path)
    add_revision_arguments(parser)
    args = parser.parse_args()
    try:
        produce(args.out, args.expected_sha, args.run_id, args.run_attempt)
    except (ValueError, OSError, subprocess.SubprocessError, KeyError, TypeError) as exc:
        parser.exit(3, f"UNKNOWN: {exc}\n")


if __name__ == "__main__":
    main()
