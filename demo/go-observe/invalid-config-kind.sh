#!/usr/bin/env bash
# Only a dedicated disposable, single-node Kind cluster. No production context.
set -euo pipefail
umask 077
: "${EXPECTED_SHA:?exact Git SHA required}"
: "${PROOF_DIR:?new private proof directory required}"
ns=sre-invalid-config-lab
test "$(git rev-parse HEAD)" = "$EXPECTED_SHA"
test -z "$(git status --porcelain --untracked-files=normal)"
test "$(kubectl config current-context)" = kind-sre-invalid-config
kind get clusters | grep -Fxq sre-invalid-config
test ! -e "$PROOF_DIR" && test ! -L "$PROOF_DIR"
work=$(mktemp -d)
created=0
pids=()
k() { kubectl --kubeconfig "$work/admin" --context kind-sre-invalid-config --request-timeout=20s "$@"; }
cleanup() {
  for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; done
  if [[ "$created" = 1 ]]; then k delete namespace "$ns" --wait=false >/dev/null 2>&1 || true; fi
  rm -rf -- "$work"
}
trap cleanup EXIT
kind get kubeconfig --name sre-invalid-config > "$work/admin"
test "$(k get nodes -o name | wc -l)" = 1
test -z "$(k get namespace "$ns" --ignore-not-found -o name)"
python3 -c 'import socket; a=socket.socket(); b=socket.socket(); a.bind(("127.0.0.1",18086)); b.bind(("127.0.0.1",18087))'
mkdir -- "$PROOF_DIR"
go build -o "$work/native" ./cmd/sre-agent
k create namespace "$ns"
created=1
k create -f demo/go-observe/invalid-config-rbac.yaml
k config view --raw --minify --flatten -o json > "$work/cluster.json"
for reader in pod event; do
  k -n "$ns" create token "config-$reader-reader" --duration=25m > "$work/$reader-token"
  python3 - "$work" "$reader" <<'PY'
import json,pathlib,sys
p=pathlib.Path(sys.argv[1]); name=sys.argv[2]
c=json.loads((p/'cluster.json').read_text())['clusters'][0]['cluster']
assert c.get('certificate-authority-data') and not c.get('insecure-skip-tls-verify')
(p/(name+'-reader')).write_text(json.dumps({'apiVersion':'v1','kind':'Config','clusters':[{'name':'lab','cluster':c}], 'users':[{'name':'reader','user':{'token':(p/(name+'-token')).read_text().strip()}}], 'contexts':[{'name':'lab','context':{'cluster':'lab','user':'reader'}}], 'current-context':'lab'}))
PY
  rm "$work/$reader-token"
done
rm "$work/cluster.json"
r() { local reader=$1; shift; kubectl --kubeconfig "$work/$reader-reader" --request-timeout=15s "$@"; }
for stage in before during after; do test "$(r pod auth can-i get "pod/config-$stage" -n "$ns")" = yes; done
test "$(r event auth can-i list events -n "$ns")" = yes
for reader in pod event; do
  for check in 'list pods' 'get pod/other' 'list secrets' 'get configmap/config-before' 'patch pod/config-before' 'delete pod/config-before' 'create events'; do
    read -r verb resource <<< "$check"
    test "$(r "$reader" auth can-i "$verb" "$resource" -n "$ns" || true)" = no
  done
  test "$(r "$reader" auth can-i create pod/config-before --subresource=exec -n "$ns" || true)" = no
  test "$(r "$reader" auth can-i get pod/config-before --subresource=log -n "$ns" || true)" = no
  test "$(r "$reader" auth can-i get pod/config-before -n default || true)" = no
done
test "$(r pod auth can-i list events -n "$ns" || true)" = no
test "$(r event auth can-i get pod/config-before -n "$ns" || true)" = no
test "$(r event auth can-i list events -n default || true)" = no
kubectl --kubeconfig "$work/pod-reader" proxy --address=127.0.0.1 --port=18086 > "$work/pod-proxy.log" 2>&1 &
pids+=("$!")
kubectl --kubeconfig "$work/event-reader" proxy --address=127.0.0.1 --port=18087 > "$work/event-proxy.log" 2>&1 &
pids+=("$!")
for stage in before during after; do
  # Independent Pods; no writes by either observer. Only the config differs.
  python3 demo/go-observe/invalid_config_lab.py fixture --phase "$stage" | k create -f -
  for pid in "${pids[@]}"; do kill -0 "$pid"; done
  python3 demo/go-observe/invalid_config_lab.py collect --phase "$stage" --directory "$PROOF_DIR" --native "$work/native" --admin "$work/admin" \
    --pod-proxy http://127.0.0.1:18086 --event-proxy http://127.0.0.1:18087
  # Delete each observed Pod only after capturing its completed phase.
  kubectl --kubeconfig "$work/admin" --context kind-sre-invalid-config -n "$ns" delete pod "config-$stage" --wait=true --timeout=90s
 done
test "$(git rev-parse HEAD)" = "$EXPECTED_SHA"
test -z "$(git status --porcelain --untracked-files=normal)"
python3 demo/go-observe/invalid_config_oracle.py --directory "$PROOF_DIR" --native "$work/native" > "$work/receipt.json"
mv -- "$work/receipt.json" "$PROOF_DIR/receipt.json"
python3 demo/go-observe/invalid_config_oracle.py --directory "$PROOF_DIR" --native "$work/native" >/dev/null
