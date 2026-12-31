#!/usr/bin/env bash
# Disposable, dedicated Kind cluster only; no production kubeconfig is used.
set -euo pipefail
umask 077
: "${EXPECTED_SHA:?exact Git SHA required}"
: "${PROOF_DIR:?new private proof directory required}"
test "$(git rev-parse HEAD)" = "$EXPECTED_SHA"
test -z "$(git status --porcelain --untracked-files=normal)"
test "$(kubectl config current-context)" = kind-sre-wrong-port
kind get clusters | grep -Fxq sre-wrong-port
test ! -e "$PROOF_DIR" && test ! -L "$PROOF_DIR"
work=$(mktemp -d)
proxy_pid=
created=0
k() { kubectl --kubeconfig "$work/admin" --request-timeout=15s "$@"; }
cleanup() {
  if [[ -n "$proxy_pid" ]]; then kill "$proxy_pid" 2>/dev/null || true; wait "$proxy_pid" 2>/dev/null || true; fi
  if [[ "$created" = 1 ]]; then k delete namespace golden-demo --wait=false >/dev/null 2>&1 || true; fi
  rm -rf -- "$work"
}
trap cleanup EXIT
kind get kubeconfig --name sre-wrong-port > "$work/admin"
test "$(k config current-context)" = kind-sre-wrong-port
# Fail closed if the namespace or proxy port is already in use.
test -z "$(k get ns golden-demo --ignore-not-found -o name)"
python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",18085)); s.close()'
mkdir -- "$PROOF_DIR"
go build -o "$work/native" ./cmd/sre-agent
k create namespace golden-demo
created=1
# Namespace is already ours; apply the dedicated fixture and existing RBAC.
k apply -f demo/go-endpoint/wrong-port-fixtures.yaml
k apply -f demo/go-endpoint/reader-role.yaml
k apply -f demo/go-observe/sre-agent-event-rbac.yaml
k -n golden-demo wait --for=condition=Ready pod/wrong-port-client --timeout=180s
k -n golden-demo rollout status deploy/checkout-api --timeout=180s
server=$(k config view --raw --minify -o jsonpath='{.clusters[0].cluster.server}')
k config view --raw --minify -o jsonpath='{.clusters[0].cluster.certificate-authority-data}' | base64 -d > "$work/ca"
k -n golden-demo create token sre-agent-event-reader --duration=20m > "$work/event-token"
k -n golden-demo create token sre-endpoint-reader --duration=20m > "$work/endpoint-token"
k config view --raw --minify --flatten -o json | python3 -c '
import json, pathlib, sys
p=pathlib.Path(sys.argv[1]); c=json.load(sys.stdin)["clusters"][0]["cluster"]
assert c.get("certificate-authority-data") and not c.get("insecure-skip-tls-verify")
(p/"reader").write_text(json.dumps({"apiVersion":"v1","kind":"Config","clusters":[{"name":"lab","cluster":c}],"users":[{"name":"reader","user":{"token":(p/"endpoint-token").read_text().strip()}}],"contexts":[{"name":"reader","context":{"cluster":"lab","user":"reader"}}],"current-context":"reader"}))
' "$work"
rm "$work/endpoint-token"
reader() { kubectl --kubeconfig "$work/reader" "$@"; }
test "$(reader auth can-i get services/checkout-api -n golden-demo)" = yes
test "$(reader auth can-i list endpointslices.discovery.k8s.io -n golden-demo)" = yes
for check in 'list pods' 'list events' 'list secrets' 'patch deployments' 'patch services'; do
  read -r verb resource <<< "$check"
  test "$(reader auth can-i "$verb" "$resource" -n golden-demo || true)" = no
done
sa=system:serviceaccount:golden-demo:sre-agent-event-reader
test "$(k auth can-i list events --as="$sa" -n golden-demo)" = yes
for check in 'list pods' 'get services' 'list secrets' 'patch deployments' 'create events'; do
  read -r verb resource <<< "$check"
  test "$(k auth can-i "$verb" "$resource" --as="$sa" -n golden-demo || true)" = no
done
# Own the actual kubectl PID, not a background shell function.
kubectl --kubeconfig "$work/reader" proxy --address=127.0.0.1 --port=18085 > "$work/proxy.log" 2>&1 &
proxy_pid=$!
for _ in $(seq 1 30); do
  kill -0 "$proxy_pid"
  if curl --noproxy '*' --max-time 2 -fsS http://127.0.0.1:18085/api/v1/namespaces/golden-demo/services/checkout-api >/dev/null; then break; fi
  sleep 1
done
curl --noproxy '*' --max-time 2 -fsS http://127.0.0.1:18085/api/v1/namespaces/golden-demo/services/checkout-api >/dev/null
collect() {
  python3 demo/go-endpoint/wrong_port_lab.py collect --directory "$PROOF_DIR" --phase "$1" --native "$work/native" \
    --admin "$work/admin" --proxy http://127.0.0.1:18085 --api "$server" --ca "$work/ca" --token "$work/event-token"
}
change_port() {
  k -n golden-demo patch deployment checkout-api --type=json -p "[{\"op\":\"replace\",\"path\":\"/spec/template/spec/containers/0/readinessProbe/httpGet/port\",\"value\":$1}]"
}
collect before
change_port 18081
collect during
change_port 8080
collect after
test "$(git rev-parse HEAD)" = "$EXPECTED_SHA"
test -z "$(git status --porcelain --untracked-files=normal)"
python3 demo/go-endpoint/wrong_port_lab.py review --directory "$PROOF_DIR" --native "$work/native" > "$work/receipt.json"
mv -- "$work/receipt.json" "$PROOF_DIR/receipt.json"
python3 demo/go-endpoint/wrong_port_lab.py review --directory "$PROOF_DIR" --native "$work/native" > /dev/null
