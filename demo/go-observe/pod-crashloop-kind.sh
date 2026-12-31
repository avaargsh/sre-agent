#!/usr/bin/env bash
# Test-admin injection is deliberately confined to this disposable Kind lab.
set -euo pipefail
umask 077
scenario=${POD_LIFECYCLE_SCENARIO:-crashloop}
case "$scenario" in
  crashloop)
    cluster=sre-pod-diagnosis; ns=sre-crashloop-lab; pod=recoverable-crash
    reader=crashloop-reader; fixture=demo/go-observe/pod-crashloop-fixtures.yaml
    sentinel=/control/crash; body=sre-crashloop-ok
    verdict=MATCHED_CONTROLLED_CRASHLOOP_RECOVERY ;;
  memory-limit)
    cluster=sre-pod-memory; ns=sre-memory-lab; pod=recoverable-memory
    reader=memory-reader; fixture=demo/go-observe/pod-memory-fixtures.yaml
    sentinel=/control/oom; body=sre-memory-ok
    verdict=MATCHED_CONTROLLED_MEMORY_LIMIT_RECOVERY ;;
  liveness)
    cluster=sre-pod-liveness; ns=sre-liveness-lab; pod=recoverable-liveness
    reader=liveness-reader; fixture=demo/go-observe/pod-liveness-fixtures.yaml
    sentinel=/control/liveness; body=sre-liveness-ok
    verdict=MATCHED_CONTROLLED_LIVENESS_RESTART_RECOVERY ;;
  *) echo 'UNKNOWN: unsupported disposable lifecycle scenario' >&2; exit 2 ;;
esac
context=kind-$cluster
oracle=demo/go-observe/pod-crashloop-oracle.py
: "${EXPECTED_SHA:?expected checkout SHA required}"
: "${PROOF_DIR:?new private artifact directory required}"
test "$(git rev-parse HEAD)" = "$EXPECTED_SHA"
test -z "$(git status --porcelain --untracked-files=normal)"
test "$(kubectl config current-context)" = "$context"
kind get clusters | grep -Fxq "$cluster"
test ! -e "$PROOF_DIR" && test ! -L "$PROOF_DIR"
python3 -c 'import socket; s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind(("127.0.0.1",18083)); s.close()'
work=$(mktemp -d)
proxy_pid=
created=0
k() { kubectl --kubeconfig "$work/admin.kubeconfig" --context "$context" --request-timeout=20s "$@"; }
cleanup() {
  if [[ -n "$proxy_pid" ]]; then kill "$proxy_pid" 2>/dev/null || true; wait "$proxy_pid" 2>/dev/null || true; fi
  if [[ "$created" = 1 ]]; then k delete namespace "$ns" --wait=false >/dev/null 2>&1 || true; fi
  rm -rf -- "$work"
}
trap cleanup EXIT
# Obtain the admin config from the named Kind cluster itself, not an arbitrary
# server in the operator's current kubeconfig. Never retain this credential.
kind get kubeconfig --name "$cluster" > "$work/admin.kubeconfig"
mkdir -- "$PROOF_DIR"
go build -o "$work/sre-agent" ./cmd/sre-agent
k create namespace "$ns"
created=1
k -n "$ns" create -f "$fixture"
kubectl --kubeconfig "$work/admin.kubeconfig" --context "$context" -n "$ns" wait --for=condition=Ready "pod/$pod" --timeout=180s
uid=$(k -n "$ns" get pod "$pod" -o jsonpath='{.metadata.uid}')
[[ "$uid" =~ ^[A-Za-z0-9._-]{1,128}$ ]]
printf 'Independent admin-selected lab target: sha=%s namespace=%s pod=%s uid=%s\n' "$EXPECTED_SHA" "$ns" "$pod" "$uid"
# The observer can only GET the named Pod. The admin-only witness performs
# injection, probes and independent Pod/Event reads. Keep credentials outside artifacts.
k -n "$ns" create token "$reader" --duration=15m > "$work/token"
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
test "$(r auth can-i get "pod/$pod" -n "$ns")" = yes
for check in 'list pods' 'get pod/other' 'get secrets' 'list events' "patch pod/$pod" "delete pod/$pod"; do
  read -r verb resource <<< "$check"
  test "$(r auth can-i "$verb" "$resource" -n "$ns" || true)" = no
done
test "$(r auth can-i create "pod/$pod" --subresource=exec -n "$ns" || true)" = no
test "$(r auth can-i get "pod/$pod" --subresource=log -n "$ns" || true)" = no
test "$(r auth can-i get "pod/$pod" -n default || true)" = no
# Own the actual kubectl PID, not a background shell function.
kubectl --kubeconfig "$work/reader.json" proxy --address=127.0.0.1 --port=18083 > "$work/proxy.log" 2>&1 &
proxy_pid=$!
api=http://127.0.0.1:18083
path="/api/v1/namespaces/$ns/pods/$pod"
for _ in $(seq 1 30); do
  kill -0 "$proxy_pid"
  if curl --max-time 2 -fsS "$api$path" >/dev/null; then break; fi
  sleep 1
done
kill -0 "$proxy_pid"
curl --max-time 2 -fsS "$api$path" >/dev/null
for denied in "/api/v1/namespaces/$ns/pods" "/api/v1/namespaces/$ns/pods/other" "/api/v1/namespaces/$ns/secrets" "/api/v1/namespaces/$ns/events" "/api/v1/namespaces/default/pods/$pod"; do
  test "$(curl --max-time 5 -sS -o /dev/null -w '%{http_code}' "$api$denied")" = 403
done

witness() { timeout 25s kubectl --kubeconfig "$work/admin.kubeconfig" --context "$context" -n "$ns" exec "$pod" -c witness -- "$@"; }
probe() {
  # A failed kubectl exec is NOT a failed app probe. The command must actually
  # run in the stable witness, and an unexpected response body is a hard error.
  witness sh -ec '
    if [ -e "$1" ]; then echo sentinel=present; else echo sentinel=absent; fi
    command -v wget >/dev/null
    if body=$(wget -q -T 2 -O - http://127.0.0.1:8080/); then
      test "$body" = "$2"
      echo probe=ok
      if [ "$3" = liveness ]; then
        if status=$(wget -S -T 2 -O - http://127.0.0.1:8080/livez 2>&1); then
          printf "%s\n" "$status" | grep -Eq "HTTP/1\.[01] 200([[:space:]]|$)"
          echo livez=200
        else
          printf "%s\n" "$status" | grep -Eq "HTTP/1\.[01] 503([[:space:]]|$)"
          echo livez=503
        fi
      fi
    else
      echo probe=unreachable
      if [ "$3" = liveness ]; then echo livez=unreachable; fi
    fi
  ' sh "$sentinel" "$body" "$scenario"
}
capture_phase() {
  local phase=$1 candidate="$work/candidate" pin deadline=$((SECONDS + 360))
  if [[ "$phase" = injected ]]; then deadline=$((SECONDS + 15)); fi
  # Backoff transitions are short at first; bound polling, never accept a
  # partially collected or changed Pod, and preserve only completed phases.
  while (( SECONDS < deadline )); do
    mkdir -p "$candidate"
    if k get --raw "$path" > "$candidate/admin-before.json" &&
       "$work/sre-agent" capture-pod --kube-api "$api" --namespace "$ns" --pod "$pod" --uid "$uid" > "$candidate/observer.json" &&
       probe > "$candidate/probe.txt" &&
       k get --raw "$path" > "$candidate/admin-after.json" &&
       k get --raw "/api/v1/namespaces/$ns/events?fieldSelector=involvedObject.uid%3D$uid&limit=128" > "$candidate/events.json"; then
      pin=$(sha256sum "$candidate/observer.json" | cut -d' ' -f1)
      if "$work/sre-agent" replay-pod --namespace "$ns" --pod "$pod" --uid "$uid" --sha256 "$pin" < "$candidate/observer.json" > "$candidate/report.json" &&
         python3 "$oracle" phase --scenario "$scenario" --directory "$candidate" --phase "$phase" --uid "$uid" >/dev/null; then
        # Move complete phase directory; no credentials or binaries included.
        mv -- "$candidate" "$PROOF_DIR/$phase"
        return 0
      fi
    fi
    rm -rf -- "$candidate"
    sleep 2
  done
  echo "UNKNOWN: phase $phase did not converge" >&2
  return 1
}

capture_phase before
witness touch "$sentinel"
if [[ "$scenario" = liveness ]]; then
  # Capture the first failed liveness response while the original app remains
  # Ready and still serves normal traffic. Never substitute later restarts.
  capture_phase injected
fi
capture_phase during
witness rm "$sentinel"
capture_phase after
if [[ "$scenario" = liveness ]]; then
  # Longer than the 3 x 5s failure threshold. Replay verifies identical
  # container identity, restart count and liveness Event counters.
  sleep 20
  capture_phase stable
fi
test "$(git rev-parse HEAD)" = "$EXPECTED_SHA"
test -z "$(git status --porcelain --untracked-files=normal)"
# Independently replay original source snapshots and the native diagnostic
# reports. Write the receipt only after all gates succeed.
python3 "$oracle" verify --scenario "$scenario" --directory "$PROOF_DIR" --uid "$uid" --expected-sha "$EXPECTED_SHA" \
    --native "$work/sre-agent" > "$work/receipt.json"
mv -- "$work/receipt.json" "$PROOF_DIR/receipt.json"
python3 "$oracle" verify --scenario "$scenario" --directory "$PROOF_DIR" --uid "$uid" --expected-sha "$EXPECTED_SHA" \
    --native "$work/sre-agent" >/dev/null
echo "PASS $verdict (disposable lab only)"
