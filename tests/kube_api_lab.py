"""Disposable native Kubernetes control-plane lab; no kubelet or controllers.

The test operator creates/updates workload objects and their status. They are
NOT running Pods. Never accept a caller's kubeconfig, cluster or credentials.
"""
import contextlib
import http.client
import json
import os
from pathlib import Path
import secrets
import socket
import ssl
import subprocess
import time
from urllib.parse import urlencode

NS = "golden-demo"
DEPLOY = f"/apis/apps/v1/namespaces/{NS}/deployments/checkout-api"
PODS = f"/api/v1/namespaces/{NS}/pods"
SELECTED = PODS + "?" + urlencode({"labelSelector": "app=checkout-api"})
SA = "sre-agent-reader"


def private_write(path, data):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as stream:
        stream.write(data)


def ports(count):
    with contextlib.ExitStack() as stack:
        sockets = [stack.enter_context(socket.socket()) for _ in range(count)]
        for sock in sockets:
            sock.bind(("127.0.0.1", 0))
        return [sock.getsockname()[1] for sock in sockets]


@contextlib.contextmanager
def process(argv, log):
    with log.open("wb") as stream:
        child = subprocess.Popen(argv, stdout=stream, stderr=subprocess.STDOUT)
        try:
            yield child
            assert child.poll() is None
        finally:
            if child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(timeout=5)
            print(log.name, log.read_bytes()[-6000:].decode(errors="replace"))


def wait_ready(child, probe, name):
    deadline = time.monotonic() + 90
    while time.monotonic() < deadline:
        assert child.poll() is None, f"{name} exited"
        try:
            if probe():
                return
        except (OSError, http.client.HTTPException):
            pass
        time.sleep(0.25)
    raise AssertionError(f"{name} not ready")


class KubeLab:
    def __init__(self, port, ca, admin, kubectl, config, reader_file):
        self.port, self.ca, self.admin = port, ca, admin
        self.kubectl, self.config, self.reader_file = kubectl, config, reader_file
        self.url = f"https://127.0.0.1:{port}"
        self.ctx = ssl.create_default_context(cafile=ca)
        self.reader = None
        self.proof = {}

    def request(self, method, path, *, token=None, obj=None, patch=False):
        conn = http.client.HTTPSConnection("127.0.0.1", self.port, timeout=10, context=self.ctx)
        headers = {"Accept": "application/json"}
        if token:
            headers["Authorization"] = "Bearer " + token
        body = None
        if obj is not None:
            body = json.dumps(obj).encode()
            headers["Content-Type"] = "application/merge-patch+json" if patch else "application/json"
        try:
            conn.request(method, path, body, headers)
            res = conn.getresponse()
            raw = res.read((2 << 20) + 1)
            assert len(raw) <= 2 << 20
            return res.status, raw
        finally:
            conn.close()

    def admin_request(self, method, path, obj=None, patch=False):
        code, raw = self.request(method, path, token=self.admin, obj=obj, patch=patch)
        assert code in (200, 201, 202), (method, path, code)
        return raw

    def kube(self, *args):
        return subprocess.check_output([self.kubectl, "--kubeconfig", str(self.config),
                                        "--request-timeout=15s", *args], timeout=25)

    def setup(self, repo):
        self.admin_request("POST", "/api/v1/namespaces", {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": NS}})
        self.kube("apply", "-f", str(repo / "demo/go-observe/sre-agent-readonly-rbac.yaml"))
        self.reader = self.kube("-n", NS, "create", "token", SA, "--duration=10m").decode().strip()
        assert self.reader
        private_write(self.reader_file, self.reader + "\n")
        self.admin_request("POST", f"/apis/apps/v1/namespaces/{NS}/deployments", {
            "apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": "checkout-api"},
            "spec": {"replicas": 2, "selector": {"matchLabels": {"app": "checkout-api"}},
                     "template": {"metadata": {"labels": {"app": "checkout-api"}}, "spec": {
                         "containers": [{"name": "checkout", "image": "invalid.local/never-run"}]}}}
        })
        self.make_pods()
        self.status(2)
        self.prove_rbac()

    def attach_ownership(self, repo):
        """Only for readiness fixture: build operator-authored owner chain."""
        base = f"/apis/apps/v1/namespaces/{NS}/replicasets"
        dep = json.loads(self.admin_request("GET", DEPLOY))
        owner = {"apiVersion": "apps/v1", "kind": "Deployment", "name": dep["metadata"]["name"],
                 "uid": dep["metadata"]["uid"], "controller": True}
        rs = json.loads(self.admin_request("POST", base, {
            "apiVersion": "apps/v1", "kind": "ReplicaSet",
            "metadata": {"name": "checkout-fixture-rs", "ownerReferences": [owner]},
            "spec": {"replicas": 2, "selector": {"matchLabels": {"app": "checkout-api"}},
                     "template": {"metadata": {"labels": {"app": "checkout-api"}},
                                  "spec": {"containers": [{"name": "checkout", "image": "invalid.local/never-run"}]}}}
        }))
        rs_path = base + "/" + rs["metadata"]["name"]
        ref = {"apiVersion": "apps/v1", "kind": "ReplicaSet", "name": rs["metadata"]["name"],
               "uid": rs["metadata"]["uid"], "controller": True}
        for i in range(2):
            self.admin_request("PATCH", PODS + f"/checkout-fixture-{i}",
                               {"metadata": {"ownerReferences": [ref]}}, patch=True)
        pod_path = PODS + "/checkout-fixture-0"
        checks = [("base_pod_get", "GET", pod_path, None, 403),
                  ("base_replicaset_get", "GET", rs_path, None, 403)]
        codes = {}
        def check(rows):
            for name, method, path, obj, expected in rows:
                code, _ = self.request(method, path, token=self.reader, obj=obj, patch=method == "PATCH")
                assert code == expected, (name, code)
                codes[name] = code
        check(checks)
        self.kube("apply", "-f", str(repo / "demo/go-observe/sre-agent-ownership-rbac.yaml"))
        check([("pod_get", "GET", pod_path, None, 200),
               ("replicaset_get", "GET", rs_path, None, 200),
               ("pod_patch", "PATCH", pod_path, {"metadata": {"labels": {"tamper": "yes"}}}, 403),
               ("replicaset_patch", "PATCH", rs_path, {"spec": {"replicas": 0}}, 403),
               ("replicaset_list", "GET", base, None, 403),
               ("cross_namespace", "GET", "/api/v1/namespaces/default/pods/checkout-fixture-0", None, 403),
               ("secrets", "GET", f"/api/v1/namespaces/{NS}/secrets", None, 403)])
        self.ownership_rbac = json.dumps(codes, sort_keys=True).encode()

    def ownership_snapshots(self, report):
        files = {"deployment.json": self.admin_request("GET", DEPLOY), "rbac.json": self.ownership_rbac}
        for i, chain in enumerate(report["chains"]):
            name = chain["pod"]["name"]
            rs = chain["replica_set"]["name"]
            files[f"pod-{i}.json"] = self.admin_request("GET", PODS + "/" + name)
            files[f"replicaset-{i}.json"] = self.admin_request("GET", f"/apis/apps/v1/namespaces/{NS}/replicasets/" + rs)
        return files

    def attach_service_topology(self, repo):
        """Operator-authored Service/EndpointSlice fixture; no controller or network."""
        service_base = f"/api/v1/namespaces/{NS}/services"
        slice_base = f"/apis/discovery.k8s.io/v1/namespaces/{NS}/endpointslices"
        svc = json.loads(self.admin_request("POST", service_base, {
            "apiVersion": "v1", "kind": "Service", "metadata": {"name": "checkout-api"},
            "spec": {"type": "ClusterIP", "selector": {"app": "checkout-api"},
                     "ports": [{"name": "http", "port": 80, "targetPort": 8080, "protocol": "TCP"}]}
        }))
        self.service_uid = svc["metadata"]["uid"]
        self.service_path = service_base + "/checkout-api"
        self.slice_path = slice_base + "/checkout-fixture"
        self.slice_list_path = slice_base + "?" + urlencode({"labelSelector": "kubernetes.io/service-name=checkout-api", "limit": 129})
        endpoints = []
        for i in range(2):
            name = f"checkout-fixture-{i}"
            ip = f"10.244.0.{i+2}"
            self.admin_request("PATCH", PODS + "/" + name + "/status",
                               {"status": {"podIP": ip, "podIPs": [{"ip": ip}]}}, patch=True)
            pod = json.loads(self.admin_request("GET", PODS + "/" + name))
            endpoints.append({"addresses": [ip], "conditions": {"ready": True, "serving": True, "terminating": False},
                              "targetRef": {"apiVersion": "v1", "kind": "Pod", "namespace": NS,
                                            "name": name, "uid": pod["metadata"]["uid"]}})
        self.admin_request("POST", slice_base, {
            "apiVersion": "discovery.k8s.io/v1", "kind": "EndpointSlice",
            "metadata": {"name": "checkout-fixture", "labels": {"kubernetes.io/service-name": "checkout-api",
                           "endpointslice.kubernetes.io/managed-by": "sre-lab-fixture"},
                         "ownerReferences": [{"apiVersion": "v1", "kind": "Service", "name": "checkout-api",
                                              "uid": self.service_uid, "controller": True}]},
            "addressType": "IPv4", "ports": [{"name": "http", "port": 8080, "protocol": "TCP"}],
            "endpoints": endpoints
        })
        codes = {}
        def check(rows):
            for name, method, path, obj, expected in rows:
                code, _ = self.request(method, path, token=self.reader, obj=obj, patch=method == "PATCH")
                assert code == expected, (name, code)
                codes[name] = code
        check([("base_service_get", "GET", self.service_path, None, 403),
               ("base_slice_list", "GET", self.slice_list_path, None, 403)])
        self.kube("apply", "-f", str(repo / "demo/go-observe/sre-agent-service-topology-rbac.yaml"))
        check([("service_get", "GET", self.service_path, None, 200),
               ("slice_list", "GET", self.slice_list_path, None, 200),
               ("service_patch", "PATCH", self.service_path, {"spec": {"selector": {"app": "wrong"}}}, 403),
               ("slice_patch", "PATCH", self.slice_path, {"metadata": {"labels": {"tamper": "yes"}}}, 403),
               ("slice_get", "GET", self.slice_path, None, 403),
               ("cross_namespace", "GET", "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices", None, 403),
               ("secrets", "GET", f"/api/v1/namespaces/{NS}/secrets", None, 403)])
        self.service_rbac = json.dumps(codes, sort_keys=True).encode()

    def attach_event_reader(self, repo):
        """Separate read-only Event identity; no added privileges to the worker."""
        base = f"/api/v1/namespaces/{NS}/events"
        pod = json.loads(self.admin_request("GET", PODS + "/checkout-fixture-0"))
        event = json.loads(self.admin_request("POST", base, {
            "apiVersion": "v1", "kind": "Event", "metadata": {"name": "checkout-fixture-warning"},
            "involvedObject": {"apiVersion": "v1", "kind": "Pod", "namespace": NS,
                               "name": pod["metadata"]["name"], "uid": pod["metadata"]["uid"]},
            "type": "Warning", "reason": "Unhealthy",
            "message": "operator-authored private lab event; not a kubelet observation",
            "source": {"component": "sre-test-fixture"},
        }))
        self.event_uid = event["metadata"]["uid"]
        self.event_pod_uid = pod["metadata"]["uid"]
        # The other observed Pod has an empty list. An unrelated Deployment
        # event proves that the API selector excludes cross-object facts.
        dep = json.loads(self.admin_request("GET", DEPLOY))
        self.admin_request("POST", base, {
            "apiVersion": "v1", "kind": "Event", "metadata": {"name": "unrelated-fixture-event"},
            "involvedObject": {"apiVersion": "apps/v1", "kind": "Deployment", "namespace": NS,
                               "name": dep["metadata"]["name"], "uid": dep["metadata"]["uid"]},
            "type": "Normal", "reason": "ScalingReplicaSet", "message": "unrelated lab event",
            "source": {"component": "sre-test-fixture"},
        })
        self.kube("apply", "-f", str(repo / "demo/go-observe/sre-agent-event-rbac.yaml"))
        reader = self.kube("-n", NS, "create", "token", "sre-agent-event-reader", "--duration=10m").decode().strip()
        assert reader and reader != self.reader
        self.event_reader_file = self.reader_file.with_name("event-reader.token")
        private_write(self.event_reader_file, reader + "\n")
        path = base + "/checkout-fixture-warning"
        checks = [
            ("worker_event_list_denied", self.reader, "GET", base, None, 403),
            ("event_list", reader, "GET", base, None, 200),
            ("event_get", reader, "GET", path, None, 403),
            ("event_create", reader, "POST", base, {}, 403),
            ("event_patch", reader, "PATCH", path, {"message": "tamper"}, 403),
            ("event_delete", reader, "DELETE", path, {}, 403),
            ("pod_get", reader, "GET", PODS + "/checkout-fixture-0", None, 403),
            ("pod_list", reader, "GET", PODS, None, 403),
            ("deployment_get", reader, "GET", DEPLOY, None, 403),
            ("secrets", reader, "GET", f"/api/v1/namespaces/{NS}/secrets", None, 403),
            ("cross_namespace", reader, "GET", "/api/v1/namespaces/default/events", None, 403),
            ("anonymous", None, "GET", base, None, 401),
        ]
        codes = {}
        for name, token, method, uri, obj, expected in checks:
            code, _ = self.request(method, uri, token=token, obj=obj, patch=method == "PATCH")
            assert code == expected, (name, code)
            codes[name] = code
        self.event_rbac = json.dumps(codes, sort_keys=True).encode()

    def event_snapshot(self, uid, rv):
        # Independent admin exact-version read, not a pin computed from the
        # observer bytes. The input event objects are still lab-authored.
        query = urlencode({"fieldSelector": "involvedObject.uid=" + uid, "limit": 128,
                           "resourceVersion": rv, "resourceVersionMatch": "Exact"})
        return self.admin_request("GET", f"/api/v1/namespaces/{NS}/events?" + query)

    def service_ready(self, ready):
        if not hasattr(self, "slice_path"):
            return
        obj = json.loads(self.admin_request("GET", self.slice_path))
        for endpoint in obj["endpoints"]:
            endpoint["conditions"] = {"ready": ready, "serving": ready, "terminating": False}
        self.admin_request("PATCH", self.slice_path, {"endpoints": obj["endpoints"]}, patch=True)

    def service_snapshots(self, report):
        # Exact list read at the independently observed collection resourceVersion.
        # This lets the admin corroborate the source bytes even if unrelated
        # API resources have moved since the collector's Most Recent list.
        query = urlencode({"resourceVersion": report["endpoint_slice_list_resource_version"],
                           "resourceVersionMatch": "Exact"})
        return {"service.json": self.admin_request("GET", self.service_path),
                "endpoint-slices.json": self.admin_request("GET", self.slice_list_path + "&" + query),
                "rbac.json": self.service_rbac}

    def prove_rbac(self):
        checks = {
            "read_deployment": (self.reader, "GET", DEPLOY, None, 200),
            "list_pods": (self.reader, "GET", SELECTED, None, 200),
            "read_secrets": (self.reader, "GET", f"/api/v1/namespaces/{NS}/secrets", None, 403),
            "scale_write": (self.reader, "PATCH", DEPLOY + "/scale", {"spec": {"replicas": 2}}, 403),
            "cross_namespace": (self.reader, "GET", "/api/v1/namespaces/default/pods", None, 403),
            "anonymous": (None, "GET", DEPLOY, None, 401),
        }
        codes = {}
        for name, (token, method, path, obj, expected) in checks.items():
            code, _ = self.request(method, path, token=token, obj=obj, patch=method == "PATCH")
            assert code == expected, (name, code)
            codes[name] = code
        self.proof["rbac.json"] = json.dumps(codes, sort_keys=True).encode()

    def pod_status(self, name, ready):
        self.admin_request("PATCH", PODS + "/" + name + "/status", {
            "status": {"phase": "Running", "conditions": [{"type": "Ready", "status": "True" if ready else "False"}]}
        }, patch=True)

    def make_pods(self):
        for i in range(2):
            name = f"checkout-fixture-{i}"
            self.admin_request("POST", PODS, {"apiVersion": "v1", "kind": "Pod",
                "metadata": {"name": name, "labels": {"app": "checkout-api"}},
                "spec": {"serviceAccountName": SA, "automountServiceAccountToken": False,
                         "containers": [{"name": "checkout", "image": "invalid.local/never-run"}]}})
            self.pod_status(name, True)

    def status(self, ready):
        dep = json.loads(self.admin_request("GET", DEPLOY))
        desired = dep["spec"]["replicas"]
        self.admin_request("PATCH", DEPLOY + "/status", {"status": {
            "observedGeneration": dep["metadata"]["generation"], "replicas": desired,
            "readyReplicas": ready, "availableReplicas": ready,
        }}, patch=True)

    def snapshot(self, phase):
        self.proof[f"{phase}-deployment.json"] = self.admin_request("GET", DEPLOY)
        self.proof[f"{phase}-pods.json"] = self.admin_request("GET", SELECTED)

    def fault(self, mode):
        self.snapshot("before")
        if mode == "scale-zero":
            self.admin_request("PATCH", DEPLOY, {"spec": {"replicas": 0}}, patch=True)
            for i in range(2):
                self.admin_request("DELETE", PODS + f"/checkout-fixture-{i}", {"gracePeriodSeconds": 0})
        else:
            for i in range(2):
                self.pod_status(f"checkout-fixture-{i}", False)
        self.status(0)
        self.service_ready(False)
        self.snapshot("fault")

    def recover(self, mode):
        if mode == "scale-zero":
            self.admin_request("PATCH", DEPLOY, {"spec": {"replicas": 2}}, patch=True)
            self.make_pods()
        else:
            for i in range(2):
                self.pod_status(f"checkout-fixture-{i}", True)
        self.status(2)
        self.service_ready(True)
        self.snapshot("after")


@contextlib.contextmanager
def native_kube_lab(root, repo, apiserver, etcd, kubectl, *, audit_user=None):
    root.mkdir(mode=0o700)
    api_port, client_port, peer_port = ports(3)
    ca, key, sa = root / "server.pem", root / "server.key", root / "service-account.key"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-subj", "/CN=lab-api", "-addext", "subjectAltName=IP:127.0.0.1",
                    "-addext", "basicConstraints=critical,CA:TRUE", "-keyout", key, "-out", ca],
                   check=True, capture_output=True, timeout=20)
    subprocess.run(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", sa],
                   check=True, capture_output=True, timeout=20)
    key.chmod(0o600)
    sa.chmod(0o600)
    admin = secrets.token_hex(32)
    auth, config, reader_file = root / "auth.csv", root / "admin.json", root / "reader.token"
    private_write(auth, f'{admin},lab-admin,lab-admin,system:masters\n')
    url = f"https://127.0.0.1:{api_port}"
    private_write(config, json.dumps({"apiVersion": "v1", "kind": "Config",
        "clusters": [{"name": "lab", "cluster": {"server": url, "certificate-authority": str(ca)}}],
        "users": [{"name": "admin", "user": {"token": admin}}],
        "contexts": [{"name": "lab", "context": {"cluster": "lab", "user": "admin"}}],
        "current-context": "lab"}))
    client, peer = f"http://127.0.0.1:{client_port}", f"http://127.0.0.1:{peer_port}"
    etcd_args = [str(etcd), f"--data-dir={root / 'etcd'}", f"--listen-client-urls={client}",
                 f"--advertise-client-urls={client}", f"--listen-peer-urls={peer}",
                 f"--initial-advertise-peer-urls={peer}", f"--initial-cluster=default={peer}"]
    api_args = [str(apiserver), f"--etcd-servers={client}", "--bind-address=127.0.0.1",
                "--advertise-address=127.0.0.1", f"--secure-port={api_port}", "--authorization-mode=RBAC",
                "--anonymous-auth=false", f"--token-auth-file={auth}", f"--tls-cert-file={ca}",
                f"--tls-private-key-file={key}", "--service-cluster-ip-range=10.96.0.0/24",
                f"--service-account-issuer={url}", f"--service-account-key-file={sa}",
                f"--service-account-signing-key-file={sa}", f"--cert-dir={root / 'certs'}"]
    if audit_user is not None:
        # Metadata-only, restricted to one disposable ServiceAccount. Never
        # persist request/response bodies or credentials in transferable proof.
        policy = root / "audit-policy.json"
        private_write(policy, json.dumps({"apiVersion": "audit.k8s.io/v1", "kind": "Policy",
            "omitStages": ["RequestReceived"], "rules": [
                {"level": "Metadata", "users": [audit_user]}, {"level": "None"}]}))
        api_args += [f"--audit-policy-file={policy}", f"--audit-log-path={root / 'audit.jsonl'}",
                     "--audit-log-mode=blocking"]
    lab = KubeLab(api_port, ca, admin, str(kubectl), config, reader_file)
    def etcd_health():
        conn = http.client.HTTPConnection("127.0.0.1", client_port, timeout=3)
        try:
            conn.request("GET", "/health")
            res = conn.getresponse()
            return res.status == 200 and json.loads(res.read())["health"] == "true"
        finally:
            conn.close()
    with process(etcd_args, root / "etcd.log") as db:
        wait_ready(db, etcd_health, "etcd")
        with process(api_args, root / "apiserver.log") as api:
            wait_ready(api, lambda: lab.request("GET", "/readyz", token=admin)[0] == 200, "apiserver")
            lab.setup(repo)
            yield lab
