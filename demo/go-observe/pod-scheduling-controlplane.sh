#!/usr/bin/env bash
# Dedicated local control plane: real etcd/API server/scheduler, synthetic Node.
# No kubelet, runtime, or container health claim. PVC mode adds the real PV binder.
set -euo pipefail
umask 077
: "${EXPECTED_SHA:?exact SHA required}"
: "${PROOF_DIR:?new evidence directory required}"
: "${SCHEDULING_KUBE_BIN_DIR:?directory with verified kube-apiserver, kube-scheduler, kubectl}"
: "${SCHEDULING_ETCD_BIN:?verified etcd executable}"
export PATH="$SCHEDULING_KUBE_BIN_DIR:$PATH"
test "$(git rev-parse HEAD)" = "$EXPECTED_SHA"
test -z "$(git status --porcelain --untracked-files=normal)"
for bin in kube-apiserver kube-scheduler kubectl openssl go; do command -v "$bin" >/dev/null; done
test -x "$SCHEDULING_ETCD_BIN"
scenario=${SCHEDULING_LAB_SCENARIO:-cpu}
case "$scenario" in
  cpu) ;;
  missing-pvc) command -v kube-controller-manager >/dev/null ;;
  *) exit 2 ;;
esac
# Fail if any fixed, loopback-only lab port was already occupied.
python3 - <<'PY'
import socket
ports = [12379, 12380, 16443, 10269, 18084, 10270]
sockets = []
try:
    for port in ports:
        sock = socket.socket()
        sockets.append(sock)
        sock.bind(("127.0.0.1", port))
finally:
    for sock in sockets:
        sock.close()
PY
work=$(mktemp -d)
pids=()
cleanup() {
  if [[ "$scenario" = missing-pvc && -f "$work/pv-controller.log" ]]; then
    tail -n 15 "$work/pv-controller.log" >&2
  fi
  for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
  for pid in "${pids[@]}"; do wait "$pid" 2>/dev/null || true; done
  rm -rf -- "$work"
}
trap cleanup EXIT
# All issuer and admin credentials are ephemeral and never retained.
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=sre-scheduling-lab' -keyout "$work/ca.key" -out "$work/ca.crt" 2>/dev/null
openssl req -newkey rsa:2048 -nodes -subj '/CN=localhost' -keyout "$work/tls.key" -out "$work/tls.csr" 2>/dev/null
printf 'subjectAltName=IP:127.0.0.1,DNS:localhost\nextendedKeyUsage=serverAuth\n' > "$work/tls.ext"
openssl x509 -req -in "$work/tls.csr" -CA "$work/ca.crt" -CAkey "$work/ca.key" -CAcreateserial -days 1 -out "$work/tls.crt" -extfile "$work/tls.ext" 2>/dev/null
openssl req -newkey rsa:2048 -nodes -subj '/CN=sre-lab-admin/O=system:masters' -keyout "$work/admin.key" -out "$work/admin.csr" 2>/dev/null
printf 'extendedKeyUsage=clientAuth\n' > "$work/admin.ext"
openssl x509 -req -in "$work/admin.csr" -CA "$work/ca.crt" -CAkey "$work/ca.key" -CAcreateserial -days 1 -out "$work/admin.crt" -extfile "$work/admin.ext" 2>/dev/null
openssl genrsa -out "$work/sa.key" 2048 2>/dev/null
openssl rsa -in "$work/sa.key" -pubout -out "$work/sa.pub" 2>/dev/null
k() { kubectl --kubeconfig "$work/admin.yaml" --request-timeout=8s "$@"; }
k config set-cluster lab --server=https://127.0.0.1:16443 --certificate-authority="$work/ca.crt" --embed-certs=true >/dev/null
k config set-credentials admin --client-certificate="$work/admin.crt" --client-key="$work/admin.key" --embed-certs=true >/dev/null
k config set-context sre-scheduling-local --cluster=lab --user=admin >/dev/null
k config use-context sre-scheduling-local >/dev/null
"$SCHEDULING_ETCD_BIN" --name sre-local --data-dir "$work/etcd-data" --listen-client-urls=http://127.0.0.1:12379 --advertise-client-urls=http://127.0.0.1:12379 --listen-peer-urls=http://127.0.0.1:12380 --initial-advertise-peer-urls=http://127.0.0.1:12380 --initial-cluster=sre-local=http://127.0.0.1:12380 > "$work/etcd.log" 2>&1 &
pids+=("$!")
kube-apiserver --bind-address=127.0.0.1 --advertise-address=127.0.0.1 --secure-port=16443 --etcd-servers=http://127.0.0.1:12379 --service-cluster-ip-range=10.96.0.0/24 --authorization-mode=RBAC --client-ca-file="$work/ca.crt" --tls-cert-file="$work/tls.crt" --tls-private-key-file="$work/tls.key" --service-account-issuer=https://127.0.0.1:16443 --service-account-signing-key-file="$work/sa.key" --service-account-key-file="$work/sa.pub" --endpoint-reconciler-type=none --disable-admission-plugins=ServiceAccount > "$work/api.log" 2>&1 &
pids+=("$!")
ready=0
for _ in $(seq 1 60); do
  if k get --raw /readyz 2>/dev/null | grep -q ok; then ready=1; break; fi
  kill -0 "${pids[1]}"
  sleep 1
done
test "$ready" = 1
kube-scheduler --kubeconfig="$work/admin.yaml" --authentication-kubeconfig="$work/admin.yaml" --authorization-kubeconfig="$work/admin.yaml" --leader-elect=false --bind-address=127.0.0.1 --secure-port=10269 > "$work/scheduler.log" 2>&1 &
pids+=("$!")
if [[ "$scenario" = missing-pvc ]]; then
  # Actual persistent-volume reconciliation; no fixture writes PV/PVC status.
  kube-controller-manager --controllers=persistentvolume-binder --kubeconfig="$work/admin.yaml" --authentication-kubeconfig="$work/admin.yaml" --authorization-kubeconfig="$work/admin.yaml" --leader-elect=false --bind-address=127.0.0.1 --secure-port=10270 > "$work/pv-controller.log" 2>&1 &
  pids+=("$!")
  kube-controller-manager --version
fi
# Only the Node capacity/status is authored by the lab. Never author Pod
# scheduling conditions, bindings or Events: the real scheduler must emit them.
k create -f - <<'JSON'
{"apiVersion":"v1","kind":"Node","metadata":{"name":"fixture-worker"},"spec":{}}
JSON
k patch node fixture-worker --subresource=status --type=merge -p '{"status":{"capacity":{"cpu":"2","memory":"2Gi","pods":"110"},"allocatable":{"cpu":"2","memory":"2Gi","pods":"110"},"conditions":[{"type":"Ready","status":"True"}]}}' >/dev/null
# Admission automatically taints a new Node before status has been set.
# This is the synthetic fixture only; remove that initial taint after Ready.
k patch node fixture-worker --type=merge -p '{"spec":{"taints":[]}}' >/dev/null
echo 'LIVE: Kubernetes API and scheduler; operator-created Node fixture; no kubelet'
k version
kube-scheduler --version
"$SCHEDULING_ETCD_BIN" --version
SCHEDULING_LAB_MODE=control-plane-fixture SCHEDULING_FIXTURE_ADMIN="$work/admin.yaml" bash demo/go-observe/pod-scheduling-kind.sh
kill -0 "${pids[@]}"
