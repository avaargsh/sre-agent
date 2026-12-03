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
