#!/usr/bin/env bash
# New namespace only. The optional control-plane fixture proves scheduling,
# never kubelet or workload health. Do not use any production kubeconfig.
set -euo pipefail
umask 077
: "${EXPECTED_SHA:?exact Git SHA required}"
: "${PROOF_DIR:?new private artifact directory}"
test "$(git rev-parse HEAD)" = "$EXPECTED_SHA"
test -z "$(git status --porcelain --untracked-files=normal)"
test ! -e "$PROOF_DIR" && test ! -L "$PROOF_DIR"
python3 -c 'import socket; s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind(("127.0.0.1",18084)); s.close()'
work=$(mktemp -d)
scenario=${SCHEDULING_LAB_SCENARIO:-cpu}
ns=sre-scheduling-lab
target=cpu-during
control=cpu-before
pv_created=0
mode=${SCHEDULING_LAB_MODE:-kind-node}
oracle=demo/go-observe/pod-scheduling-oracle.py
fixture=demo/go-observe/pod-scheduling-fixtures.yaml
case "$scenario" in
  cpu) ;;
  missing-pvc)
    ns=sre-pvc-lab
    target=pvc-target
    control=pvc-before
    oracle=demo/go-observe/pod-pvc-oracle.py
    fixture=demo/go-observe/pod-pvc-fixtures.yaml
    ;;
  *) exit 2 ;;
esac
proxy_pid=
created=0
k() { kubectl --kubeconfig "$work/admin.yaml" --request-timeout=8s "$@"; }
cleanup() {
  if [[ -n "$proxy_pid" ]]; then kill "$proxy_pid" 2>/dev/null || true; wait "$proxy_pid" 2>/dev/null || true; fi
  if [[ "$created" = 1 ]]; then k delete namespace "$ns" --wait=false >/dev/null 2>&1 || true; fi
  if [[ "$pv_created" = 1 ]]; then k delete pv sre-pvc-lab-static --wait=false >/dev/null 2>&1 || true; fi
  rm -rf -- "$work"
}
trap cleanup EXIT
case "$mode" in
  kind-node)
    test "$(kubectl config current-context)" = kind-sre-pod-diagnosis
    kind get clusters | grep -Fxq sre-pod-diagnosis
    kind get kubeconfig --name sre-pod-diagnosis > "$work/admin.yaml"
    ;;
  control-plane-fixture)
    # Explicit opt-in to locally provisioned, loopback-only fixture API.
    : "${SCHEDULING_FIXTURE_ADMIN:?isolated control-plane kubeconfig required}"
    cp -- "$SCHEDULING_FIXTURE_ADMIN" "$work/admin.yaml"
    test "$(k config current-context)" = sre-scheduling-local
    test "$(k config view --minify -o jsonpath='{.clusters[0].cluster.server}')" = https://127.0.0.1:16443
    ;;
  *) exit 2 ;;
esac
mkdir -- "$PROOF_DIR"
go build -o "$work/sre-agent" ./cmd/sre-agent
k create namespace "$ns"
created=1
k -n "$ns" create -f "$fixture"
k get --raw '/api/v1/nodes?limit=2' > "$PROOF_DIR/nodes-before.json"
k -n "$ns" create token scheduling-reader --duration=10m > "$work/token"
k config view --raw --minify --flatten -o json | python3 -c '
import json, pathlib, sys
p = pathlib.Path(sys.argv[1])
cluster = json.load(sys.stdin)["clusters"][0]["cluster"]
assert cluster.get("certificate-authority-data") and not cluster.get("insecure-skip-tls-verify")
config = {"apiVersion":"v1","kind":"Config","clusters":[{"name":"lab","cluster":cluster}],
          "users":[{"name":"reader","user":{"token":(p/"token").read_text().strip()}}],
          "contexts":[{"name":"lab","context":{"cluster":"lab","user":"reader"}}],
          "current-context":"lab"}
(p/"reader.json").write_text(json.dumps(config))
' "$work"
rm "$work/token"
r() { kubectl --kubeconfig "$work/reader.json" "$@"; }
test "$(r auth can-i get "pod/$target" -n "$ns")" = yes
for check in 'list pods' "get pod/$control" 'list events' 'get secrets' 'list nodes' 'list persistentvolumeclaims' 'list persistentvolumes' "patch pod/$target" "delete pod/$target"; do
  read -r verb resource <<< "$check"
  test "$(r auth can-i "$verb" "$resource" -n "$ns" || true)" = no
done
test "$(r auth can-i create "pod/$target" --subresource=exec -n "$ns" || true)" = no
# Own the actual kubectl PID, not a background shell function.
kubectl --kubeconfig "$work/reader.json" proxy --address=127.0.0.1 --port=18084 > "$work/proxy.log" 2>&1 &
proxy_pid=$!
api=http://127.0.0.1:18084
for _ in $(seq 1 30); do
  kill -0 "$proxy_pid"
  if curl --max-time 2 -fsS "$api/version" >/dev/null; then break; fi
  sleep 1
done
kill -0 "$proxy_pid"
for denied in "/api/v1/namespaces/$ns/pods" "/api/v1/namespaces/$ns/pods/$control" "/api/v1/namespaces/$ns/events" "/api/v1/namespaces/$ns/secrets" "/api/v1/nodes"; do
  test "$(curl --max-time 5 -sS -o /dev/null -w '%{http_code}' "$api$denied")" = 403
done

create_phase() {
  local phase=$1 cpu=$2
  python3 - "$phase" "$cpu" "$scenario" <<'PY' | k -n "$ns" create -f -
import json, sys
phase, cpu, scenario = sys.argv[1:]
obj = {"apiVersion":"v1","kind":"Pod","metadata":{"name":"cpu-"+phase if scenario == "cpu" else ("pvc-before" if phase == "before" else "pvc-target")},
 "spec":{"automountServiceAccountToken":False,"restartPolicy":"Never",
 "schedulerName":"default-scheduler","containers":[{"name":"app","image":"busybox:1.36.1",
 "command":["sh","-c","sleep 600"],"resources":{"requests":{"cpu":cpu,"memory":"16Mi"}}}]}}
if scenario == "missing-pvc" and phase == "during":
    obj["spec"]["volumes"] = [{"name":"data","persistentVolumeClaim":{"claimName":"work-data"}}]
    obj["spec"]["containers"][0]["volumeMounts"] = [{"name":"data","mountPath":"/data"}]
print(json.dumps(obj))
PY
}
capture_phase() {
  local phase=$1 name="cpu-$1" uid path dir="$PROOF_DIR/$1" deadline=$((SECONDS+120)) pin
  if [[ "$scenario" = missing-pvc ]]; then
    name="$target"
    if [[ "$phase" = before ]]; then name="$control"; fi
  fi
  uid=$(k -n "$ns" get pod "$name" -o jsonpath='{.metadata.uid}')
  [[ "$uid" =~ ^[A-Za-z0-9._-]{1,128}$ ]]
  path="/api/v1/namespaces/$ns/pods/$name"
  mkdir -- "$dir"
  while (( SECONDS < deadline )); do
    if k get --raw "$path" > "$dir/pod.json" &&
       k get --raw "/api/v1/namespaces/$ns/events?fieldSelector=involvedObject.uid%3D$uid&limit=128" > "$dir/events.json"; then
      if [[ "$scenario" = missing-pvc ]]; then
        k get --raw "/api/v1/namespaces/$ns/persistentvolumeclaims?fieldSelector=metadata.name%3Dwork-data&limit=2" > "$dir/claims.json" || { sleep 2; continue; }
        if [[ "$phase" = after ]]; then
          k get --raw "/api/v1/persistentvolumes/sre-pvc-lab-static" > "$dir/volume.json" || { sleep 2; continue; }
        fi
      fi
      if [[ "$phase" = during ]]; then
        if ! "$work/sre-agent" capture-pod --kube-api "$api" --namespace "$ns" --pod "$name" --uid "$uid" > "$dir/observer.json"; then sleep 2; continue; fi
        pin=$(sha256sum "$dir/observer.json" | cut -d' ' -f1)
        if ! "$work/sre-agent" replay-pod --namespace "$ns" --pod "$name" --uid "$uid" --sha256 "$pin" < "$dir/observer.json" > "$dir/report.json"; then sleep 2; continue; fi
      fi
      if python3 "$oracle" phase --directory "$PROOF_DIR" --phase "$phase" >/dev/null; then
        echo "PASS scheduler phase=$phase uid=$uid"
        return 0
      fi
    fi
    sleep 2
  done
  echo "UNKNOWN: scheduler phase $phase did not converge" >&2
  return 1
}
create_phase before 10m
capture_phase before
if [[ "$scenario" = cpu ]]; then
  create_phase during 100001
  capture_phase during
  create_phase after 10m
else
  create_phase during 10m
  capture_phase during
  # Create static storage only after independent absence + FailedScheduling.
  # The actual PV controller, not the injector, must populate binding/status.
  k create -f - <<'JSON'
{"apiVersion":"v1","kind":"PersistentVolume","metadata":{"name":"sre-pvc-lab-static"},"spec":{"capacity":{"storage":"1Mi"},"accessModes":["ReadWriteOnce"],"persistentVolumeReclaimPolicy":"Retain","storageClassName":"","hostPath":{"path":"/tmp/sre-pvc-lab-static","type":"DirectoryOrCreate"}}}
JSON
  pv_created=1
  k -n "$ns" create -f - <<'JSON'
{"apiVersion":"v1","kind":"PersistentVolumeClaim","metadata":{"name":"work-data"},"spec":{"storageClassName":"","accessModes":["ReadWriteOnce"],"resources":{"requests":{"storage":"1Mi"}},"volumeName":"sre-pvc-lab-static"}}
JSON
fi
capture_phase after
k get --raw '/api/v1/nodes?limit=2' > "$PROOF_DIR/nodes-after.json"
test "$(git rev-parse HEAD)" = "$EXPECTED_SHA"
test -z "$(git status --porcelain --untracked-files=normal)"
python3 "$oracle" verify --directory "$PROOF_DIR" --expected-sha "$EXPECTED_SHA" --mode "$mode" --native "$work/sre-agent" > "$work/receipt.json"
mv -- "$work/receipt.json" "$PROOF_DIR/receipt.json"
python3 "$oracle" verify --directory "$PROOF_DIR" --expected-sha "$EXPECTED_SHA" --mode "$mode" --native "$work/sre-agent" >/dev/null
# The independent reviewer calls verify-pod-report; this is a separate replay step.
if [[ "$scenario" = cpu ]]; then
  echo 'PASS MATCHED_CONTROLLED_CPU_SCHEDULING_RECOVERY (scheduler binding only)'
else
  echo 'PASS MATCHED_CONTROLLED_MISSING_PVC_SCHEDULING_RECOVERY (scheduler binding only)'
fi
