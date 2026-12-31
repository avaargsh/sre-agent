"""Pinned contract for the isolated Kind upstream DNS experiment."""
from upstream_witness import BODY, HOST, PHASES

CLUSTER = "golden-dns-upstream"
NAMESPACE = "sre-upstream-dns"
PYTHON_IMAGE = "python:3.12-slim"
COREDNS_IMAGE = "registry.k8s.io/coredns/coredns:v1.11.3"
DNS_PORT = 1053
UPSTREAM_PORT = 1054
HTTP_PORT = 8080
PODS = ("client", "forwarder", "upstream", "http")
SCRIPTS = ("probe.py", "upstream_witness.py", "kind_upstream_spec.py", "kind_upstream_node.py")
MODE_FILE = "/tmp/upstream-phase"


def corefile(upstream_ip):
    # No cache, fallthrough, default resolvers or Kubernetes DNS changes.
    return f".:{DNS_PORT} {{\n    errors\n    forward . {upstream_ip}:{UPSTREAM_PORT}\n}}\n"


def pod(name, image, command, source=None, readiness=None):
    container = {
        "name": "lab", "image": image, "command": command,
        "securityContext": {"allowPrivilegeEscalation": False, "runAsNonRoot": True,
                            "runAsUser": 65532, "capabilities": {"drop": ["ALL"]}},
        "resources": {"requests": {"cpu": "20m", "memory": "32Mi"},
                      "limits": {"cpu": "1", "memory": "128Mi"}},
    }
    spec = {"automountServiceAccountToken": False, "restartPolicy": "Never",
            "enableServiceLinks": False, "securityContext": {"seccompProfile": {"type": "RuntimeDefault"}},
            "containers": [container]}
    if source:
        volume_name, mount = source
        container["volumeMounts"] = [{"name": volume_name, "mountPath": mount, "readOnly": True}]
        spec["volumes"] = [{"name": volume_name, "configMap": {"name": volume_name}}]
    if readiness:
        container["readinessProbe"] = {**readiness, "periodSeconds": 1}
    return {"apiVersion": "v1", "kind": "Pod",
            "metadata": {"name": name, "namespace": NAMESPACE, "labels": {"lab": name}},
            "spec": spec}


def service():
    return {"apiVersion": "v1", "kind": "Service",
            "metadata": {"name": "http", "namespace": NAMESPACE},
            "spec": {"selector": {"lab": "http"},
                     "ports": [{"port": HTTP_PORT, "targetPort": HTTP_PORT, "protocol": "TCP"}]}}


def configmap(name, data):
    return {"apiVersion": "v1", "kind": "ConfigMap",
            "metadata": {"name": name, "namespace": NAMESPACE}, "immutable": True, "data": data}


def lab_pod(name, http_ip=None):
    source = ("scripts", "/lab")
    if name == "client":
        return pod(name, PYTHON_IMAGE, ["python", "-c", "import time; time.sleep(3600)"], source)
    if name == "http":
        return pod(name, PYTHON_IMAGE, ["python", "/lab/kind_upstream_node.py", "http"], source,
                   {"tcpSocket": {"port": HTTP_PORT}})
    if name == "upstream":
        return pod(name, PYTHON_IMAGE, ["python", "/lab/kind_upstream_node.py", "upstream", http_ip],
                   source, {"exec": {"command": ["test", "-f", MODE_FILE]}})
    if name == "forwarder":
        result = pod(name, COREDNS_IMAGE, ["/coredns", "-conf", "/etc/lab/Corefile"],
                     ("forwarder-config", "/etc/lab"), {"tcpSocket": {"port": DNS_PORT}})
        # The pinned upstream binary carries cap_net_bind_service=ep.
        # Linux refuses exec with EPERM if that file capability lies outside
        # the bounding set, even though the lab uses only unprivileged 1053.
        # Preserve drop ALL and no privilege escalation; add only the binary's
        # existing single capability to this dedicated non-root test Pod.
        result["spec"]["containers"][0]["securityContext"]["capabilities"]["add"] = ["NET_BIND_SERVICE"]
        return result
    raise ValueError("unknown lab Pod")
