# One-shot local alert consumption preview

After the loopback receiver publishes a delivery directory, an operator can
explicitly select it for a read-only investigation. Use trusted absolute
native and installed Python CLI paths, and a separate private results
directory. Do not configure cluster endpoints, credentials or query from
the notification.

```bash
install -d -m 0700 /tmp/sre-alert-results
python demo/go-observe/alert_worker.py \
  --delivery /tmp/sre-alert-spool/delivery-REPLACE_WITH_ADMISSION_SHA \
  --results /tmp/sre-alert-results \
  --native-cli /tmp/sre-agent --rca-cli /secure/venv/bin/agentic-aiops \
  --cluster golden-aiops --namespace golden-demo --deployment checkout-api \
  --kube-api "$KUBE_API" --prometheus "$PROMETHEUS_URL" \
  --query 'max(checkout_request_latency_seconds)' \
  --ca-file "$KUBE_CA_PEM" --kube-token-file "$READER_TOKEN_FILE"
```

The worker recomputes the admission key from exact alert and plan bytes,
claims the delivery with an exclusive local directory, and freezes both
files. It calls existing investigate-alert and verify-alert-evidence commands.
The v2 worker then derives a bounded, deterministic hypothesis projection
from the reviewed Kubernetes observation and renders it using the installed
render-rca CLI. A transient rendering input is removed before publication;
the original native Evidence v1 bundle remains unchanged and its hypotheses
array stays empty.
The operator supplies the scope/read profile separately. Only a complete
structurally reviewed result is published, in a new private result directory
with alert.json, plan.json, evidence.json, review.json, rca.json and
receipt.json (five file SHA-256 digests). The input spool is not modified.

The result status REVIEWED means structural review only, not independently
verified cause, recovery, source identity or action authority. A preexisting
result or claim is rejected; failure leaves the claim for operator inspection.
Do not blindly remove a claim or retry a failed investigation. This is a
single-local-filesystem, one-shot consumer, not a distributed scheduler,
persistent lifecycle service, crash reconciliation system or production
exactly-once guarantee. Keep parent directories trusted and private.
The unit tests use synthetic subprocess doubles. The opt-in native webhook
acceptance gate also exercises this worker using the built Go CLI and an
installed noneditable wheel against synthetic loopback HTTP source fixtures.
Actual Alertmanager-to-Kind fault and recovery acceptance remains required.


## RCA hypothesis policy (worker receipt v2)

| Native observed state | Candidate ID | Interpretation |
| --- | --- | --- |
| Current observed generation; desired=0, ready=0, selected Pod list empty | `alert-scale-zero` | Zero configured replicas may explain workload unavailability; inspect change history and alert dependency. |
| Current observed generation; desired>0, ready=0, matching number of selected Pods, all Running | `alert-zero-ready-running` | Zero ready replicas may explain unavailability; check actual readiness conditions, probe configuration, rollout and dependencies. |
| Healthy, stale generation, contradictory or insufficient Pod projection | none | Do not invent a cause. |

Candidates reference the exact Kubernetes evidence ID, always carry
`supplied_status: unverified`, and cannot establish a readiness probe
failure or causally link a Prometheus alert to a Deployment. The operator's
PromQL is not interpreted as a health verdict. No new API read, mutation, model
call or action authority is introduced. The offline verifier recomputes the
expected candidate projection and rejects omissions, altered statements,
unrelated evidence references or claims of promotion, even when file hashes
are recalculated. The existing source authentication, root cause, recovery
and execution flags remain false.

Use the worker receipt schema explicitly when reviewing a new report:

```bash
python demo/go-observe/verify_alert_rca.py --worker-schema sre.alert-worker/v2 \
  /path/to/evidence.json /path/to/review.json /path/to/rca.json
```

Historical v1 receipts remain readable and are checked against their empty
hypothesis projection; use v1 only for historical artifacts. Local status and
the real producer proof verifier obtain the version from the worker receipt.
As before, these are self-hashed local consistency checks, not signed
provenance: an actor who can replace all artifacts can forge a historical
receipt. Do not use status or RCA as root-cause confirmation or retry
authority. The native control-plane lab uses operator-authored Pod objects,
not actual running workloads; separate live Kind fault acceptance is required.


## Optional second read-only round (worker v3)

Append `--readiness-followup` to the worker invocation to permit exactly
one additional investigation **only** for the `alert-zero-ready-running`
candidate. The native `followup-alert-readiness` command re-verifies the
original alert, plan and native evidence against the operator's scope and
query before making any source requests. It will only use the same
operator-configured Kubernetes endpoint and CA/token profile.

The second round GETs the Deployment, lists its selector-matched Pods, then
GETs the Deployment again. It requires the first-round Deployment UID,
resource version, generation and counters, stable Deployment before/after,
and matching Pod identities and phases, including namespace and selector
labels. It rejects incomplete pagination, a stale first round (over two
minutes), or source denial/drift. It does **not** grant new permissions or
query Pod logs, secrets, events, other namespaces, or Prometheus.

The new private `readiness-followup.json` records only Pod UID/name/phase,
resource version and the Ready condition (`True`, `False`, `Unknown` or
`Missing`), timestamps, and exact parent incident/bundle/evidence binding.
Full Pod bodies, messages, environment variables and credentials are not
written into this artifact. Ready is a later observation, not historical
proof that the condition was identical in the first round. Running Pods
may be unready for reasons other than probe failure. No ownership,
Service/EndpointSlice relationship or causal root cause is established.

A successful eligible second round publishes worker receipt v3, includes
the sixth file digest, and preserves the original RCA and Evidence v1.
With the flag absent or with no eligible candidate the v2 workflow and
file set stay unchanged. Failure leaves a durable HOLD claim; never
automatically retry or clear it. Local status checks the v3 projection;
use the native offline verifier for exact parent binding and canonical bytes:

```bash
sre-agent verify-alert-readiness-followup \
  --alert-file /path/to/alert.json --plan /path/to/plan.json \
  --bundle /path/to/evidence.json --followup /path/to/readiness-followup.json \
  --cluster golden-aiops --namespace golden-demo --deployment checkout-api \
  --expected-query 'max(checkout_request_latency_seconds)'
```

This verifier makes no network requests. The control-plane producer
acceptance compares the second-round projection against separate admin
fixture snapshots. It is not production source attestation or actual
workload fault/recovery verification.
