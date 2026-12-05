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

### Optional third-round ownership observation (CLI preview)

A selector match does not establish workload ownership. After an opt-in
`--readiness-followup` worker v3 result, an operator can request the exact
Deployment → ReplicaSet → Pod controller chains for every recorded Pod
(up to eight). The default reader is unchanged; the operator must deliberately
apply the additional namespace-scoped `demo/go-observe/sre-agent-ownership-rbac.yaml`
Role/RoleBinding alongside the base reader. It grants only `get` Pods and
ReplicaSets, not list ReplicaSets, write operations, secrets, or cross-namespace
access. Kubernetes RBAC does not restrict Pod GETs by labels in this example;
use a dedicated namespace or narrower operator-managed rules.

With the frozen worker result directory in `RESULT` and approved source
profile `KUBE_API`, `CA_FILE`, `TOKEN_FILE`, `QUERY` (use the same reviewed
cluster/namespace/deployment as the original plan):

```bash
sre-agent followup-alert-ownership \
  --alert-file "$RESULT/alert.json" --plan "$RESULT/plan.json" \
  --bundle "$RESULT/evidence.json" --followup "$RESULT/readiness-followup.json" \
  --cluster lab-a --namespace golden-demo --deployment checkout-api \
  --expected-query "$QUERY" --kube-api "$KUBE_API" \
  --ca-file "$CA_FILE" --kube-token-file "$TOKEN_FILE" > ownership.json

sre-agent verify-alert-ownership-followup \
  --alert-file "$RESULT/alert.json" --plan "$RESULT/plan.json" \
  --bundle "$RESULT/evidence.json" --followup "$RESULT/readiness-followup.json" \
  --cluster lab-a --namespace golden-demo --deployment checkout-api \
  --expected-query "$QUERY" --ownership ownership.json
```

Do not put this extra file inside the worker's immutable result directory.
This is an explicit operator CLI step; it does not change v3 worker receipts,
local status, the original RCA hypotheses, or trigger any repair. Start before
the original two-minute observation window expires; the entire request has a
15-second default deadline (maximum 30 seconds). Each chain uses a pinned Pod
GET to discover exactly one ReplicaSet controller, then stable Deployment,
ReplicaSet and Pod reads and reverse confirmations. At most 56 GETs; all
chains must verify with unchanged Deployment/Pod resource versions and
consistent shared ReplicaSet source identities/digests. Any missing owner,
replacement, change, unsafe name, denied read, expiry, or incomplete chain
returns UNKNOWN and no JSON result. The offline command verifies canonical
JSON, parent evidence and readiness hash, exact identities and controller
edges; source digest authenticity still requires independent source evidence.
No raw Pod config or condition message is exported. The observations are not
an atomic API snapshot, a kubelet probe verdict, or evidence of causality.

The native control-plane lab attaches explicit fixture ownerReferences before
firing the Prometheus alert; it verifies read/write RBAC and corroborates
the redacted chain/digests using separate lab-admin GET snapshots.
`verify_alert_ownership_proof.py --parent <readiness-producer-proof> --proof
<ownership-proof> --native-cli <exact-built-cli> --expected-sha <sha>`
independently replays both artifacts. Neither this lab nor the receipt can
establish workload data-plane behavior (no kubelet/controller manager),
source authenticity, verified cause/recovery, or permission to execute.

### Optional Service routing-object topology observation (fourth-round CLI)

The verified ownership chains do not prove which Service routes to those Pods.
For the same fresh alert evidence and prior ownership JSON, an operator may
supply an independently selected Service UID, numeric targetPort and selector.
Apply the additional namespace-scoped
`demo/go-observe/sre-agent-service-topology-rbac.yaml` only where appropriate,
alongside the base and ownership readers. It grants Service GET and EndpointSlice
LIST, not Service/EndpointSlice writes, EndpointSlice GET, Secrets or cross-namespace
access. Namespace RBAC does not restrict list contents by label.

```bash
sre-agent followup-alert-service \
  --alert-file "$RESULT/alert.json" --plan "$RESULT/plan.json" \
  --bundle "$RESULT/evidence.json" --followup "$RESULT/readiness-followup.json" \
  --ownership ownership.json \
  --cluster lab-a --namespace golden-demo --deployment checkout-api \
  --service checkout-api --service-uid "$SERVICE_UID" \
  --expected-selector app=checkout-api --expected-target-port 8080 \
  --expected-query "$QUERY" --kube-api "$KUBE_API" \
  --ca-file "$CA_FILE" --kube-token-file "$TOKEN_FILE" > service-topology.json

sre-agent verify-alert-service-topology \
  --alert-file "$RESULT/alert.json" --plan "$RESULT/plan.json" \
  --bundle "$RESULT/evidence.json" --followup "$RESULT/readiness-followup.json" \
  --ownership ownership.json --service-topology service-topology.json \
  --cluster lab-a --namespace golden-demo --deployment checkout-api \
  --service checkout-api --service-uid "$SERVICE_UID" \
  --expected-selector app=checkout-api --expected-target-port 8080 --expected-query "$QUERY"
```

Keep the two additional JSON files outside the immutable worker v3 result.
The initial version accepts only ordinary single-stack IPv4 ClusterIP, one
TCP port, a selector equal to the pinned Deployment selector, one matching
endpoint/Pod and one controller Service owner per slice. The already reviewed
Service capture verifies stable Service GET/LIST/GET, current configuration,
complete list, and endpoint readiness. The collector then re-GETs the exact
pinned Deployment, unique ReplicaSets, and Pods and compares the source
digests and owner chain. It matches EndpointSlice targetRef UID/name/namespace,
address to the single pinned PodIP, port name/protocol/targetPort, selector,
and readiness to the previous Pod state. Up to 20 GET/LIST requests total
(3 Service/EndpointSlice reads plus 1 Deployment, 8 ReplicaSets, and 8 Pods);
the original two-minute window and 15s default/30s maximum deadline apply.
Unmatched, duplicated, missing, multi-stack, terminating or ambiguous
targets, changed resource versions/digests, or lack of permission return UNKNOWN.
Only link identities, resource versions, address digests and source hashes
are exported, not raw Pod or Service bytes. Address hashes are not a secrecy
guarantee. Offline native verification can check the binding, not authenticate
the original source bytes. Neither observed zero-ready endpoints nor the
checked graph independently demonstrates network reachability or root cause.

The isolated control-plane producer test uses **operator-authored** Service,
EndpointSlice, PodIP and Ready conditions (no controller, kubelet or dataplane).
The independent lab verifier checks the actual Service GET and exact-RV
EndpointSlice LIST snapshots against the ownership snapshots and the new
report: `verify_alert_service_proof.py --parent <readiness-proof> --ownership
<ownership-proof> --proof <service-proof> --native-cli <exact-cli>
--expected-sha <sha>`. All source/causal/recovery/action authority claims
remain false; no Worker v3 or RCA contract is changed.

## Offline multi-round RCA supplement

After collecting the separate native ownership and Service topology
follow-ups, render a compact supplemental JSON report from the unchanged
worker v3 delivery result:

```bash
python demo/go-observe/render_alert_topology_report.py \
  --worker-result /secure/results/delivery-DELIVERY_SHA \
  --ownership /secure/ownership.json --service-topology /secure/service-topology.json \
  --native-cli /secure/sre-agent \
  --cluster golden-aiops --namespace golden-demo --deployment checkout-api \
  --expected-query 'max(checkout_request_latency_seconds)' \
  --service checkout-api --service-uid OPERATOR_PINNED_SERVICE_UID \
  --expected-target-port 8080 --expected-selector app=checkout-api
```

The command checks the exact worker inventory and receipt, recomputes
the original RCA projection and readiness binding, freezes inputs, and
replays the native evidence and Service topology verifiers. It emits
a digest-bound, per-Pod ownership/EndpointSlice/Ready summary, preserving
the original unverified RCA candidate. It makes no source collection,
changes no input, and grants no source, cause, recovery or execution
authority. It is a supplement, not a replacement worker receipt, a
current task-status or retry decision, or proof of actual traffic path.
Exit 3 emits UNKNOWN without success JSON. Retain all original artifacts;
the report is not signed provenance. The readiness producer test now
requires the supplement and optionally exports it outside the immutable
worker and lab manifest inventories. Local tests substitute the native
verifier; the native producer gate remains required.

## Optional fifth-round rollout timeline supplement (v2)

Reuse the existing native collect-changes command after the Service
topology observation. A separate, operator-approved change-reader role
allows namespaced ReplicaSet LIST; it is not part of the default reader.
Supply a UTC RFC3339 start/end window (maximum 24h) that includes the
first-round observation and ends no later than the change collection.
See [go-change-timeline.md](go-change-timeline.md) for collection and RBAC.
Append all three options to the existing topology report invocation:

```bash
--change-timeline /secure/change-timeline.json \
--change-window-start "$START" --change-window-end "$END"
```

The v2 report first performs the existing native parent replays, then
decodes and hashes all three captured raw responses, verifies the two
Deployment reads are byte-identical to the pinned ownership source, and
checks the complete ReplicaSet list and all current ownership chain
ReplicaSet identities/versions. The timeline must have been collected
after the Service topology observation and inside the original two-minute
evidence window. Recompute retained revision order and overlap using
nanosecond UTC timestamps and explicit operator window pins; refuse drift,
pagination, changed owner references, invalid types or conflicting
projection. The supplement retains the timeline digest and compact
revision facts without copying raw source responses. Without these
options the v1 report is unchanged.

TIME_OVERLAP_ONLY is correlation, not a cause. NO_REVISION_CREATED_IN_WINDOW
does not rule out deleted revisions or other changes. The caller's time
window is not independently authenticated. The collector includes raw
Kubernetes responses which may contain sensitive configuration; protect
the original private files and do not publish them indiscriminately.
This offline join is stricter than general collect-changes; if source
bytes, resource versions or window change, return UNKNOWN. No added
collector permissions, source attestation or automatic action. Local
regressions use synthetic timeline responses and native parent verifier
doubles; actual fifth-round collector/Kind acceptance is not established.
## Integrated four-round read-only investigation (worker v4)

Instead of manually issuing the last three follow-up commands, append the
following to the original worker command (the independent Service selection
must come from the operator, not an alert annotation or an LLM):

```bash
--topology-followup --service checkout-api --service-uid "$SERVICE_UID" \
  --expected-target-port 8080 --expected-selector app=checkout-api
```

This explicitly opts into readiness, ownership and Service topology in order
**only** for the zero-ready-running candidate. Without the flag, v2/v3
behavior and inventories stay unchanged; non-eligible deliveries still
publish v2, even when the complete topology profile is supplied. Missing
profile fields or a profile without opt-in are rejected before claiming a
delivery. Both optional namespaced read-only roles are required for the
eligible path. It adds no credentials, writes, new source types, inference,
retries, or model-controlled Service selection.

Every follow-up uses the original reviewed namespace, Deployment, query and
Kubernetes CA/token; native deadlines and the original two-minute freshness
window still apply. Ownership must verify before Service collection; final
offline replays validate the complete native chain against the operator's
profile, and the report join must match exact frozen bytes. Source errors,
changed identities, invalid joins or failed replay leave only the existing
durable HOLD claim, never a partial published result.

A successful eligible invocation atomically publishes receipt
`sre.alert-worker/v4` with nine hashed files:
`alert.json`, `plan.json`, `evidence.json`, `review.json`, `rca.json`,
`readiness-followup.json`, `ownership.json`, `service-topology.json` and
`topology-report.json`. The original RCA and evidence are unchanged.
`sre.alert-topology-report/v3` binds the other eight files, preserves the
unverified candidate and joins observed Pod Ready, controller and EndpointSlice
relationships. It includes the three observation times and selected port and
selector; the receipt binds the report (no circular receipt digest). It does
not prove a probe failure, traffic path, cause, recovery or source authenticity.
The local status command recomputes the exact report projection and inventory,
but remains a local consistency check, not a native replay or authorization.

Verify the frozen integrated result using only the independent operator
selection (do not pass the old external ownership/service file options):

```bash
python demo/go-observe/render_alert_topology_report.py \
  --worker-result "$RESULT" --native-cli /secure/sre-agent \
  --cluster lab-a --namespace golden-demo --deployment checkout-api \
  --expected-query "$QUERY" --service checkout-api --service-uid "$SERVICE_UID" \
  --expected-target-port 8080 --expected-selector app=checkout-api
```

The v4 verifier requires a private result directory and a byte-for-byte match
with its stored topology report. It runs offline native verification only.
The optional fifth-round timeline remains a separate v3-worker supplement;
replaying v4 with extra timeline options is rejected rather than changing its
frozen report. Historical v1–v3 worker receipts, supplemental reports and producer proof
inventories retain their original contracts. The native control-plane lab
also tests the integrated v4 result, compares separate admin snapshots, and
rejects an incorrect explicitly pinned Service UID with HOLD. Its isolated
second investigation uses a separate test result store; this is not an
automatic retry or permission to process the same production delivery twice.

## Pod Event evidence association primitive (offline)

`alert_event_evidence.review_events` is a library-level review step for
an already validated Pod inventory. It requires an operator-owned,
independently pinned SHA-256 manifest with exact fields:

```json
{
  "schema_version": "sre.alert-event-pins/v1",
  "namespace": "golden-demo",
  "incident_id": "ALERT_INCIDENT_ID",
  "delivery_sha256": "DELIVERY_SHA256",
  "parent_bundle_sha256": "BUNDLE_SHA256",
  "pods": [
    {"uid": "POD_UID", "name": "POD_NAME", "raw_sha256": "EVENT_LIST_SHA256"}
  ]
}
```

The ordered Pod list must match the already native-reviewed parent inventory.
A separate event directory contains pod-0.raw.json and pod-0.report.json
(and the equivalent pair for each of at most eight Pods). Use the existing
capture-events and replay-events commands to produce original bytes and
redacted receipts; independently retain and approve the input digests.
The helper validates the exact inventory and pin, replays
verify-events-report with each pinned Pod identity against frozen inputs,
rejects duplicate Event UIDs across Pods and returns per-Pod warning facts
and file digests. No event messages are copied into the projection.
Keep raw EventList evidence private; it may include sensitive messages.

An empty EventList is not a health verdict. Reason labels such as Unhealthy,
BackOff and FailedScheduling are not automatically causal classifications.
The existing native report has no event timestamp projection; freshness,
incident-window ordering, occurrence counts, source authentication, root
cause and recovery remain unverified. The helper deliberately remains separate from
the integrated worker v4 report contract. It must not modify an existing topology-report.json or worker receipt.
Local tests use synthetic input and a native verifier double.

## Separate Worker v4 Event supplement

The source-tree command `render_alert_event_report.py` now composes the
existing integrated Worker v4 offline verifier and the Event evidence
primitive. It never rewrites the stored topology report, RCA or receipt.
Use the same independently selected scope and Service profile as the
v4 replay, plus the separately retained Event directory, pin manifest
and its independently approved SHA-256:

```bash
python demo/go-observe/render_alert_event_report.py \
  --worker-result "$RESULT" --native-cli /secure/sre-agent \
  --cluster lab-a --namespace golden-demo --deployment checkout-api \
  --expected-query "$QUERY" --service checkout-api --service-uid "$SERVICE_UID" \
  --expected-target-port 8080 --expected-selector app=checkout-api \
  --event-dir /secure/events --event-pins /secure/event-pins.json \
  --event-pins-sha256 "$APPROVED_EVENT_PINS_SHA256"
```

A private frozen copy of the full v4 result must pass the existing native
offline replay and reproduce the stored topology-report/v3 bytes exactly.
Event inputs are then reviewed against the Pod inventory derived from that
report. Before emitting `sre.alert-event-supplement/v1`, recheck the original
worker inventory, every worker file, the event inventory, pin manifest and
raw/projected event digests. The separate supplement binds the worker
receipt/report digests and embeds their existing topology projection plus
redacted event facts. It returns UNKNOWN (exit 3, no success JSON) on
incompatible parent, mismatch or drift. No original bytes are changed by
the command. This is a local snapshot, not a transaction, claim/status
check or live source attestation.

The supplement does not establish Event freshness or occurrence times;
all authority flags remain false and the original RCA candidate remains
unverified. The separate Event entrypoint is included in readonly preview package schema
v3 and v4; the v4 package adds the separate Event-only RBAC. Older packages remain verifiable. Focused supplement tests support the native Event verifier via SRE_ALERT_WEBHOOK_CLI, while their parent replay remains a double.

### Independent HTTPS Event capture

The optional `demo/go-observe/sre-agent-event-rbac.yaml` creates a separate
ServiceAccount that can only list core/v1 Events in golden-demo. It does not
grant the worker account additional access. Kubernetes Event LIST permission
is namespace-wide; the UID selector is not an authorization boundary.
Apply only in an authorized test namespace, and retain credentials privately.
Use the Pod names and UIDs in the verified v4 topology report (in report
order), not names from alert text:

```bash
umask 077
# For each approved Pod, use the verified v4 inventory:
sre-agent capture-events --namespace golden-demo --pod "$POD_NAME" --uid "$POD_UID" \
  --kube-api "$HTTPS_KUBE_API" --ca-file /secure/ca.pem \
  --kube-token-file /secure/event-reader.token > /secure/events/pod-0.raw.json
# The operator must independently approve the raw digest. For the native
# lab, a separate admin reads the same exact EventList resourceVersion.
sre-agent replay-events --namespace golden-demo --pod "$POD_NAME" --uid "$POD_UID" \
  --sha256 "$APPROVED_RAW_SHA256" < /secure/events/pod-0.raw.json \
  > /secure/events/pod-0.report.json
```

Repeat for every bound Pod, prepare and independently retain the pin manifest
described above, and use the offline supplement command. Direct HTTPS reads
reuse the same bounded CA/token transport as alert investigation. The prior
loopback-proxy command remains compatible.

The opt-in native control-plane readiness test uses actual HTTPS API server,
etcd, separate Event RBAC and real Alertmanager/Prometheus. It creates one
operator-authored warning for an observed Pod and an unrelated Deployment
Event, verifies one warning and one empty selected EventList, independently
reads the exact list versions under admin authorization, and compares raw
bytes. Worker Event access and Event-reader writes, other namespace reads,
Pod/Deployment/Secret access are denied. The independent supplement is
replayed offline from exported artifacts and must match byte-for-byte. This
is a Kubernetes API/authorization/association experiment, not a real kubelet
event, real workload fault, freshness witness or recovery proof. Kind
data-plane acceptance remains outstanding.
