# G2g — Evidence-backed EndpointSlice readiness Oracle (disposable kind)

This is a **read-only endpoint-availability observation and independent
admin-injected lab evaluation**, not a generalized causal RCA agent or an
automated production remediation. Keep the stacked PR Draft.

## Why another fault family

G2e–G2f proved only two Service specification regressions (targetPort and
selector). G2g introduces a **different operational mechanism**: test admin
scales the healthy checkout Deployment from two replicas to zero while
leaving Service ports and selector unchanged. Kubernetes EndpointSlice
readiness transitions from >0 to 0, and real service HTTP probes fail.
Admin scales back to two replicas; both EndpointSlice readiness and HTTP
requests must recover. The observer sees only Service GET and EndpointSlice
LIST, not the injected scenario, admin truth or client-probe results.

A zero-ready EndpointSlice is an *observation*: it is insufficient to distinguish
a backend crash, downscale, readiness failure, failed rollout, lack of eligible
Pods, or EndpointSlice-controller fault. Accordingly, the model-independent
baseline uses **NO_READY_ENDPOINTS_OBSERVED**, not BACKEND_DOWN_CONFIRMED.

## Readiness-only lab incident (candidate)

The same disposable-Kind harness now includes a third phase sequence. It
installs a lab-only readiness probe that checks the normal in-Pod health
endpoint and a sentinel file. The test admin creates the sentinel in the
two existing checkout containers, waits for zero ready endpoints and failed
Service HTTP probes, then clears it and verifies recovery. An independent
admin-side witness requires two desired/running replicas throughout, stable
Deployment generation and Pod/ReplicaSet/container identities, unchanged
restart counts, explicit Ready conditions, and successful direct in-Pod
health checks and the expected sentinel state before/during/after. The observer still only reads Service and
EndpointSlice resources and returns `NO_READY_ENDPOINTS_OBSERVED`, not a
root-cause claim. No live execution is established by this source change.

## Read-only commands

\`sre-agent diagnose-endpoints\` consumes frozen Kubernetes Service and
EndpointSliceList JSON obtained from a separate read-only identity. Its
operator-supplied healthy targetPort and Service selector are explicit,
and should eventually be bound to a separately authorized ACP policy.

\`\`\`bash
go build -o /tmp/sre-agent ./cmd/sre-agent

/tmp/sre-agent diagnose-endpoints \
 --observed-service /tmp/observed-service.json \
 --observed-endpointslices /tmp/observed-endpointslices.json \
 --expected-target-port 8080 --expected-selector app=checkout-api \
 --out /tmp/endpoint-prediction.json

# test-admin supplies this file only *after* the prediction is frozen
/tmp/sre-agent evaluate-endpoints \
 --episode /tmp/admin-endpoint-episode.json \
 --prediction /tmp/endpoint-prediction.json \
 --out /tmp/endpoint-evaluation.json
\`\`\`

\`Diagnose\` validates Service metadata, port/selector, bounded complete
EndpointSliceList, namespace, target Service ownership label, unique slice UID,
explicit boolean EndpointReady conditions and raw JSON. If multiple Service
configuration errors also occur, it abstains UNKNOWN rather than guessing
why endpoint readiness changed. Output preserves exact source bytes and SHA256.

\`Evaluate\` independently replays before/during/after captured Service and
EndpointSlice sources, checks same Service UID/resourceVersion and unchanged
port/selector, checks healthy ready endpoints before+after, checks at least three
real HTTP successes before+after, and the expected during-phase readiness and
HTTP failures in the injected case. It replays the observer's actual response
and forbids unsupported classifications, forged counts/digests and invented
recovery. The Episode and Prediction envelopes are themselves validated as
single strict JSON values before typed decoding: duplicate/case-fold-conflicting
keys, malformed Unicode/UTF-8 and trailing JSON values fail closed instead of
being silently overwritten or ignored. Exit 3 / UNKNOWN / no output file means fail closed.


## Live read-only Service / EndpointSlice capture

The Go collector now exposes `observe.CollectServiceEndpoints` and the
`sre-agent capture-service-endpoints` command. It requires an independently
selected Service namespace/name/UID plus the operator-owned numeric targetPort
and selector. It performs exactly three source reads in one deadline:
Service GET, EndpointSlice LIST filtered by
`kubernetes.io/service-name=<service>`, then Service GET again. The two
Service responses must retain the same UID, resourceVersion and exact bytes;
any mismatch returns UNKNOWN and emits no partial capture.

Example through an operator-controlled local API proxy (no bearer token is
accepted by the CLI):

```bash
SERVICE_UID="$(kubectl -n golden-demo get service checkout-api -o jsonpath='{.metadata.uid}')"
sre-agent capture-service-endpoints \
  --namespace golden-demo --service checkout-api --uid "$SERVICE_UID" \
  --kube-api http://127.0.0.1:18001 \
  --expected-target-port 8080 --expected-selector app=checkout-api \
  --timeout 15s > /secure/path/service-endpoints-capture.json
```

The capture envelope remains `sre.service-endpoints-capture/v1`; its nested
report is `sre.service-endpoints/v3`. It includes the exact pre/post Service
and EndpointSlice response bytes as base64 JSON byte fields, SHA-256 digests,
Service and EndpointSlice-list resourceVersions, ready endpoint count and an
observation classification. The EndpointSlice LIST is bounded to
`limit=129` and a Service-name label selector, but deliberately sends no
`resourceVersion` or `resourceVersionMatch` query parameter. With a limit set
and ResourceVersion unset, Kubernetes uses the Most Recent list semantics.
The Service GET resourceVersion is not used as an EndpointSlice LIST lower
bound: Kubernetes ResourceVersions are only comparable within the same
resource type, and Service and EndpointSlice are different types. The pre/post
Service GET fence instead requires the same UID, resourceVersion and exact
bytes, proving that the selected Service configuration remained unchanged
across the bounded observation interval. This is not an atomic cross-resource
transaction and does not prove that the EndpointSlice controller had already
reconciled every upstream Pod change.

The native Service and EndpointSlice decoders also reject non-canonical case
aliases for schema fields they consume (including nested owner references and
endpoint conditions), rather than relying on `encoding/json`'s case-insensitive
field matching. Dynamic label-selector and label-map keys remain data and are
not treated as schema field names.

The collector rejects empty/zero Service and collection resourceVersions and
applies a conservative 256-byte UTF-8 bound to the opaque metadata values; it
never parses or orders them numerically. Freshness metadata is taken from the
EndpointSlice collection `metadata.resourceVersion`, not individual item
resourceVersions (which track when each item was last updated). The report
records the effective `MOST_RECENT` list consistency mode, label selector and
limit, returned collection resourceVersion, per-read response digest, and UTC
start/completion timestamps for the ordered Service GET → EndpointSlice LIST
→ Service GET sequence. `collection_started_at` and the existing
`observed_at` field bound the overall capture window.
`ReplayServiceEndpointsObservation` recomputes the prediction and checks that
the timeline, list semantics, response versions and hashes agree with the
archived raw bytes. It also rejects replay windows longer than the same
30-second collector budget; ordered timestamps alone are not sufficient to
establish a bounded capture. The report keeps
`source_authenticated=false`; it is evidence, not a public diagnostic
artifact. `observe.ReplayServiceEndpointsObservation` validates the complete
capture report, ordered read timeline, read semantics, response versions and
hashes. The lower-level `observe.ReplayServiceEndpoints` function revalidates
both Service snapshots, exact-byte/resourceVersion equality, selected UID and
the EndpointSlice list before recomputing the source-only prediction. The
`diagnose-endpoints` command can also replay the decoded raw Service and
EndpointSlice files.

The EndpointSlice LIST request is bounded to 129 items and accepts at most
128; a continuation token, absent/null `items`, duplicate slice UID/name,
wrong namespace/service ownership label, unsupported address type, unknown
readiness, empty address or malformed JSON returns UNKNOWN. Each request is
HTTP GET only, redirects are rejected, each response is capped at 2 MiB, and
all three reads share the caller's earlier deadline or the 30-second collector
budget.

**RBAC limitation:** Kubernetes RBAC cannot restrict EndpointSlice LIST by
labelSelector. The reader identity can list every EndpointSlice in the
namespace. The selector constrains the returned observation, not the
authorization boundary. Keep the reader in a disposable/isolated namespace or
put a narrower authenticated mediator in front of Kubernetes. The CLI does not
accept or store credentials; the example uses a local `kubectl proxy`.

The Service UID/resourceVersion fence detects Service replacement or drift
during collection, but Service and EndpointSlice reads are not an atomic
Kubernetes transaction. The collector reports only
`READY_ENDPOINTS_OBSERVED`, `NO_READY_ENDPOINTS_OBSERVED`, or `UNKNOWN`.
The `ready_endpoints` count denotes distinct ready canonical address groups,
not unique Pods, transport-port tuples or routable backends. IPv4 and IPv6
remain separate families; IPv6 textual forms and FQDN case/trailing dots
are normalized. Identical groups with agreeing readiness count once;
partial overlap, conflicting readiness or duplicate addresses within a
single endpoint return UNKNOWN. Historical predictions containing repeated
address groups may need to be regenerated, not silently promoted.
A zero-ready list does not establish backend root cause, dataplane failure,
health, or recovery. `source_authenticated=false` remains explicit.

## Run disposable kind

\`\`\`bash
kind create cluster --name golden-endpoint
bash demo/go-endpoint/run-kind.sh
kind delete cluster --name golden-endpoint
\`\`\`

CI: [go-endpoint-kind](../.github/workflows/go-endpoint-kind.yml) uploads
\`go-endpoint-kind-proof\`: Service and EndpointSlice raw responses,
separately gathered in-cluster HTTP codes for all 3 phases, observer
prediction, independent test-admin episode, final assessment, and negative
case logs.

The two bounded cases are (1) unchanged healthy control and (2) **real**
Deployment 2 → 0 → 2 fault, with independent HTTP probes 200 → 000 → 200.
The zero-endpoint verdict is \`MATCHED_INJECTED_OUTAGE\` only against the
test-admin labelled incident; \`production_causality_verified=false\` always.

### Security and source limitations

- **Kubernetes RBAC cannot scope EndpointSlice LIST by labelSelector**;
  the ServiceAccount is namespace-scoped and can list *all* EndpointSlices
  inside the disposable \`golden-demo\` namespace. This is broader visibility
  than the named-Service GET. Do not directly copy this role into a shared
  production namespace without a narrower collector/mediator.
- The test administrator alone creates and reverts faults; the observer
  cannot write Deployments, Services, Pods, or Secrets.
- Checksums confirm local data integrity, **not** the provenance of the
  API server, token, administrator, approved baseline, or test-run identity.
  The three Kubernetes snapshots are not one atomic transaction.
- A no-ready-endpoints observation does not explain the **cause**. No
  NetworkPolicy/DNS/CNI fault was injected, no counterfactual model eval,
  no independent source signatures, ACP approval or production recovery
  were proven. There is one normal control plus one endpoint outage.
- Historic 4-repository Python acceptance, separate security review and
  G0→G1→G2a→G2b stacked merges remain blocked/uncompleted. **Do not merge
  or change Draft/release status based on this narrow result.**


### Exact-resourceVersion replay for transient observation drift

A prior CI attempt of the no-fault control failed closed when the observer
and test-admin independently queried EndpointSlice LIST at differing
resource versions. This is expected under non-atomic sequential Kubernetes
reads and must **not** be fixed by ignoring the version mismatch.

The kind harness now runs `demo/go-endpoint/pin_during.py` on the
**observer's independently collected list** to validate its metadata and
construct a constrained Kubernetes LIST request with
`resourceVersion=<observer RV>&resourceVersionMatch=Exact`.
The test-admin performs its own read using that version and compares the
decoded complete LIST with the observer's list before running the unchanged
Go Oracle. The helper treats the resourceVersion as an opaque UTF-8 string
bounded to 256 bytes and URL-encodes it; it does not require decimal digits or
perform numeric ordering. It opens evidence with no-follow, nonblocking
flags, accepts only regular files, and reads at most the 2 MiB response bound
plus one detection byte; final-component symlinks and FIFOs fail closed. It rejects unpaired
UTF-16 surrogates anywhere in the decoded EndpointSlice JSON, not only in the
resourceVersion field, and bounds decoded JSON nesting to 64 levels (including
a fail-closed parser recursion guard). Malformed Unicode or adversarial
nesting cannot pass through an unrelated annotation or label. Both original
source files and their SHA-256 digests are retained.
Unparseable, duplicated-key, paginated or drifting snapshots return UNKNOWN
without a success verdict. There is no retry that silently selects a
favorable sample; a 410/expired resourceVersion fails closed.

This produces a matched **EndpointSlice** version for the two readers; it
does not make all Service, Pod and HTTP-probe observations one atomic
transaction, authenticate who queried Kubernetes, or establish arbitrary
incident causality. Regression tests:
`tests/test_endpoint_snapshot_pin.py`. The change is scoped to G2g and
does not resolve the historical four-repository acceptance/approval gates.


### Evaluation result input binding

The `evaluate-endpoints` command validates the raw Episode and Prediction
envelopes, replays their typed contents, and writes SHA-256 digests of the
**exact original input bytes** into the successful result:

- `episode_sha256`
- `prediction_sha256`

Whitespace or key-order changes therefore produce different input digests,
even when the decoded JSON values are semantically equivalent. Recompute the
digests against the archived input files to confirm which bytes were evaluated.
The result is not a signature: SHA-256 does not authenticate the API server,
observer, test administrator, file custody, or evaluation binary.

The raw evaluator enforces the CLI's 12 MiB Episode and 6 MiB Prediction
budgets and rejects duplicate/case-fold-conflicting keys, invalid UTF-8,
unpaired surrogates, and trailing JSON before typed decoding. The disposable
kind harness independently recomputes both digests from the archived inputs.


The envelope decoder also requires exact schema field spelling at every
struct level. Go's standard JSON decoder accepts case-insensitive aliases
(e.g. `SCHEMA_VERSION` for `schema_version`) even with
`DisallowUnknownFields`; the evaluator rejects those aliases before typed
decoding. Keys inside declared string maps, such as Kubernetes selectors,
remain data and are not constrained by the envelope schema.


## Offline pinned native archive replay

Read a bounded regular capture file with `replay-service-endpoints` and supply
its expected lowercase SHA-256 from a separately trusted record, plus the
independently selected Service identity and healthy configuration.

```bash
sre-agent replay-service-endpoints \
  --capture /secure/path/service-endpoints-capture.json \
  --namespace golden-demo --service checkout-api --uid "$SERVICE_UID" \
  --expected-target-port 8080 --expected-selector app=checkout-api \
  --sha256 "$EXPECTED_ARCHIVE_SHA256"
```

The digest check precedes strict archive decoding and native semantic replay.
A digest computed from the same untrusted archive alone does not establish
provenance. A successful receipt is compact and source-only; source
authentication, causality verification and execution authorization remain false.
Invalid arguments exit 2. Digest mismatch or invalid source evidence exits 3
with no success receipt. No live cluster calls or raw evidence output occur.


### Golden Incident replay gate (disposable lab)

Both the healthy control and the injected zero-ready fault now freeze the
native capture, record its local SHA-256, and invoke the offline replay CLI
before unpacking observer sources. The lab creates the capture, digest and
compact receipt privately and without overwriting an existing regular file.
Before the independent Episode evaluator runs, `check_replay.py verify`
rechecks the archived bytes against the frozen digest and compares the native
replay receipt to the separate endpoint prediction. All three authority
flags must remain false. Invalid, missing, oversized or mismatched evidence
fails closed, including under Python optimization.

Artifacts: `observer-capture.json`, `observer-capture.sha256`,
`observer-replay.json` and the existing `prediction.json` / `evaluation.json`
under each scenario directory. The lab-generated pin establishes local byte
continuity only; it is not a separately authenticated custody record. This
gate complements, and does not replace, exact-RV admin reconciliation and
independent fault/recovery evaluation. A development merge is not a live
Kind proof or a production release approval.


### Incident evidence inventory

After the control, fault, negative-input and recovery gates complete, the
kind harness freezes the proof inventory. The disposable Kind harness requires `/tmp/go-endpoint-proof` to be
**absent at startup**. It creates private (0700) proof and scenario directories
once, before any Kubernetes mutation, and rejects a pre-existing directory,
file or symlink rather than merging runs or overwriting prior evidence.
Preserve or relocate the previous proof before retrying in a fresh disposable
lab; the script never deletes previous incident evidence.

Kind harness writes a create-only `incident-manifest.json` in the proof
root. The versioned `sre.endpoint-lab-manifest/v2` inventory requires all three
scenarios, including actual preflight Service/EndpointSlice pairs, the
readiness-only Deployment/Pod/direct-health witness and the existing
observer, replay, Oracle and negative-input evidence. Historical v1 proofs
must use their producing revision for verification. Each entry records a relative path, exact byte length and
SHA-256. No raw source bytes are copied into the manifest.

From the repository checkout, after extracting a proof artifact into a trusted,
quiescent directory, run:

```bash
python3 demo/go-endpoint/incident_manifest.py verify /path/to/go-endpoint-proof
python3 demo/go-endpoint/readiness_witness.py verify /path/to/go-endpoint-proof/readiness
```

Verification recomputes the canonical inventory and requires exact manifest
bytes. Missing, changed, empty, nonregular or oversized required files (16 MiB
per file), symlinked scenario directories, and mismatched manifests return
exit 3 with UNKNOWN. It checks local byte continuity, not signatures, provenance,
semantic correctness, atomic collection, causality or execution authority. The
operator must retain a trusted manifest separately to detect coordinated
replacement of both evidence and manifest. A manifest is not an acceptance
verdict; the existing independent Oracle and CI gates remain mandatory.

## Downloaded evidence → printable RCA (integration candidate)

The artifact-roundtrip job verifies the downloaded v2 inventory and the
readiness witness before it builds the exact producer revision and installs
a non-editable Python wheel. It then runs:

```bash
python demo/go-endpoint/render_lab_rca.py \
  --proof /absolute/downloaded-proof \
  --out /absolute/new-report-directory \
  --cli /absolute/venv/bin/agentic-aiops \
  --native-cli /absolute/sre-agent \
  --recheck-oracle
```

The new output directory must be outside the proof. Each of the control,
scale-zero (`no-ready`) and readiness captures is copied into a private
snapshot, checked against the lab manifest and archived replay/prediction,
and replayed with the installed CLI. The lab uses its fixed target/selector/
port plus the stable Service UID from the three test-admin Service snapshots;
the local archive pin gives byte continuity, not independent provenance.
With the mandatory CI `--recheck-oracle` gate, the same frozen manifest
also binds all raw admin Service/EndpointSlice snapshots and exact three-probe
records to the archived Episode. The verifier replays the observer capture,
requires the Prediction's original raw sources to match it, then independently
runs the native `evaluate-endpoints` and matches the archived evaluation bytes,
expected verdict, and input digests. The convergence probe record, zero-Pod
witness, and readiness-only witness are rechecked from private snapshots.
A changed or re-packed Episode, inconsistent raw evidence, failed recovery
probe, or forged evaluation rejects before any report is published.
`oracle-recheck.json` is included in the output and its digest is bound
by the RCA receipt. For source-only historical replay without this optional
operator flag, no Oracle recheck receipt is emitted; that is not the CI gate.

Both report formats must bind the capture and replay receipt. The final
`rca-receipt.json` records the manifest, capture, replay and report digests.
A mismatch in any case produces no successful report receipt; the original
proof directory is never modified.

The separate `go-endpoint-rca-<event-sha>` artifact contains three Markdown
reports, three JSON reports, the independent Oracle recheck receipt and the binding receipt, only after all checks pass.
The reports remain **UNKNOWN root cause**, with execution, recovery and
production eligibility unverified. Replaying administratively supplied probes
does not independently authenticate how the files were collected. This integration step does not replace the
independent lab Oracle or prove that a live Kind run has taken place.

### Readiness Event witness (separate supplemental gate)

The live harness also creates a dedicated, namespace-scoped core/v1
Event LIST-only ServiceAccount. The Endpoint observer retains its existing
Service/EndpointSlice permissions and cannot list Events. Before injection,
and after the stable running Pods are observed NotReady but before clearing
the sentinel, the native CLI collects EventLists over HTTPS with the private
Event token. The test admin independently requests the exact list
resourceVersion with the same UID selector and limit. Both raw sources and
the native redacted report are retained; JSON equality permits only
serialization formatting differences. No credentials are archived.

For both of the same checkout Pod UIDs, the during sample must contain a new
retained kubelet-reported Warning/Unhealthy readiness-probe Event for the
checkout container, or an increased occurrence counter for its existing Event
UID. An unchanged, decreased, unrelated, liveness or wrong-container Event
is not sufficient. Bounded polling allows delivery/aggregation lag; the
first matching complete phase is retained, not the intermediate polls.
The parent readiness witness still checks stable Deployment, Pod and
container identities and direct health before/during/after. The independent
Endpoint Oracle separately evaluates fault and recovery probes.

The proof lives under `readiness-events/` alongside (not inside) the three
v2 scenario inventories, with a receipt binding all nine readiness snapshot
files and both phases of original EventLists, independent admin lists and
native reports. Historical v2 manifest and RCA artifact layouts are
unchanged; the new workflow requires the supplement before publishing the
RCA and uploads its review receipt separately.

After verifying the downloaded v2 manifest, use the exact producing native
CLI to reproduce the receipt:

```bash
python3 demo/go-endpoint/event_witness.py review \
  --parent /path/to/go-endpoint-proof/readiness \
  --event-proof /path/to/go-endpoint-proof/readiness-events \
  --native-cli /path/to/sre-agent > /tmp/event-review.json
cmp /tmp/event-review.json /path/to/go-endpoint-proof/readiness-events/receipt.json
```

The receipt is a structural, lab-specific corroboration. Event retention,
aggregation, timestamps, reporting labels and offline files do not establish
authenticated source, precise event freshness, causality, recovery or
production authority. Raw messages may contain sensitive data; the receipt
has counts and identities only. The native control-plane unit integration
uses operator-authored Event fixtures, not genuine kubelet events. Only a
successful execution of the disposable Kind workload workflow can exercise
the actual kubelet-generated path. Do not equate the control-plane test or
downloaded replay with that live acceptance.

### Actual EndpointSlice controller, without kubelet or Service data plane

The Go contract job also runs `tests/test_endpoint_controller_live.py` against
checksum-pinned Kubernetes 1.34.1 / etcd 3.6.4 processes. Only the real
EndpointSlice controller creates and reconciles the slices. The test operator
creates a synthetic Node, binds two fixture Pods to it and changes their Pod
IP/Ready status, but does not author EndpointSlice status. A separate reader
uses the existing endpoint-only RBAC and a private loopback `kubectl proxy`.
The experiment observes **2 → 0 → 2** ready endpoints with the same Service
bytes and the same two Pod UIDs; each capture replays through the native CLI
and is corroborated by an admin read at the exact collection resourceVersion.
Unauthorized Service/EndpointSlice writes, Pod and Secret reads are denied.

Each unmodified controller capture is also paired with an explicitly
synthetic CCP GPU/reference archive whose Pod/Node identity comes from the
disposable API and whose simulated observation times align with the captured
read interval. The fresh installed Python CLI must match one reported Pod,
one device-plugin and one DRA claim reference in each phase, leave the
baseline RCA unchanged, reject a wrong digest and preserve all authority
flags as false. In Kubernetes 1.34.1 the controller omits optional
`targetRef.apiVersion`; the join accepts omission or explicit `v1` but does
not promote other explicit values. This tests real controller wire
compatibility, not actual CCP collection, kubelet or hardware.

Manual invocation in an exact clean checkout (use independently verified
binaries, including the controller-manager executable pin in `go.yml`):

```bash
SRE_KUBE_APISERVER_BIN=/verified/kube-apiserver \
SRE_ETCD_BIN=/verified/etcd \
SRE_KUBECTL_BIN=/verified/kubectl \
SRE_KUBE_CONTROLLER_MANAGER_BIN=/verified/kube-controller-manager \
SRE_ENDPOINT_ORACLE_NATIVE=/verified/sre-agent \
SRE_ENDPOINT_CONTROLLER_RCA_CLI=/verified/venv/bin/agentic-aiops \
SRE_ENDPOINT_CONTROLLER_EXPECTED_SHA="$(git rev-parse HEAD)" \
SRE_ENDPOINT_CONTROLLER_PROOF=/new/private/proof-directory \
  python -m pytest -v tests/test_endpoint_controller_live.py
```

The optional proof directory contains the three original native captures,
admin Node/Pod/Service/EndpointSlice bytes, replay receipts, RBAC results,
explicitly synthetic CCP archives and joint/baseline RCA outputs, and a
manifest with source/binary/file digests. It does not contain kubeconfigs,
credentials, a real kubelet or a traffic probe. This is controller convergence
on operator-authored Pod status only; it does not replace the dedicated Kind
workload gate or establish source authentication, workload recovery, root
cause, training admission or execution authority.


### Recheck a transferred controller proof independently

The proof producer publishes the SHA-256 of the 29-member proof manifest
separately as a job output, not as a pin derived by the recipient from
untrusted transferred bytes. The download acceptance job installs the pinned
readonly preview for the exact CI commit/tree into a fresh location and
executes the following offline verifier against the separately downloaded proof.

For manual review, obtain the full commit, tree and manifest SHA-256 through
an independently trusted channel. Use trusted reviewer CLIs from an
independently verified installation of that same source revision; do not
execute programs supplied inside the evidence.

```bash
python demo/go-endpoint/verify_controller_proof.py \
  --proof /private/transferred/endpointslice-controller \
  --manifest-sha256 "$EXPECTED_MANIFEST_SHA256" \
  --expected-sha "$EXPECTED_GIT_COMMIT" \
  --expected-tree "$EXPECTED_GIT_TREE" \
  --native-cli /verified/preview/bin/sre-agent \
  --rca-cli /verified/preview/.venv/bin/agentic-aiops
```

The verifier admits only the fixed inventory, checks the independently pinned
manifest and each member, and copies the exact read bytes into a private
staging directory. It compares Service and EndpointSlice administrator bytes
to the native capture, checks the same fixture Pod and Node identities,
readiness and chronological phases, and checks the synthetic GPU reference
identity and window against the administrator evidence. It recomputes the
native replay, baseline RCA and joint RCA for each phase and requires
byte-for-byte matching outputs. The independently installed native binary
can have a different build digest from the producer; the receipt reports
both identities. The supplied reviewer CLIs and their installed source
identity are in the caller's trust boundary (the CI installer checks the
preview's independent archive/commit/tree pins).

Success is **STRUCTURALLY_LINKED**; disagreement is exit 3 with no partial
receipt. The result does not authenticate the controller, prove actual GPU
assignment or kubelet observation, verify a real workload/production recovery,
grant capacity or execution authority, or attest hosted CI. The synthetic
GPU fixture remains synthetic even when the original EndpointSlice bytes were
produced by a real disposable control plane.

### Exercise the actual CCP producer against the disposable controller

The older controller proof uses a constructed CCP wire fixture. For a stronger
cross-repository check, the opt-in test below compiles the pinned CCP
`internal/provider` package and an isolated Go test harness from this SRE
tree. It invokes CCP's **production** ServiceAccount TLS reader, scoped GPU
collector, and (in strict Unix mode) peer-checked PodResources v1 gRPC client. No CCP source or
branch is changed: the test adds only a test file in a disposable detached
worktree and removes that worktree after compilation.

Run on Linux with the checksum-verified native Kubernetes tools above,
an installed SRE readonly preview (independently pin its archive/commit/tree),
Go matching CCP's toolchain, and a local CCP Git checkout with the expected
commit available. For example, this candidate was designed for CCP commit
`76b5eb7b49757fb24ff652ef60b4c8e7a5843dbf`, tree
`32b5070f8c6296fa29158c37aaced4d2130acf3e`:

```bash
export SRE_KUBE_APISERVER_BIN=/verified/kube-apiserver
export SRE_ETCD_BIN=/verified/etcd
export SRE_KUBECTL_BIN=/verified/kubectl
export SRE_KUBE_CONTROLLER_MANAGER_BIN=/verified/kube-controller-manager
export SRE_ENDPOINT_ORACLE_NATIVE=/verified/preview/bin/sre-agent
export SRE_ENDPOINT_CONTROLLER_RCA_CLI=/verified/preview/.venv/bin/agentic-aiops
export SRE_CCP_REPO=/local/compute-control-panel
export SRE_CCP_EXPECTED_SHA=76b5eb7b49757fb24ff652ef60b4c8e7a5843dbf
export SRE_CCP_EXPECTED_TREE=32b5070f8c6296fa29158c37aaced4d2130acf3e
export SRE_CCP_PODRESOURCES_MODE=unix-grpc
# Optional: export only from a clean, independently pinned SRE checkout.
export SRE_ENDPOINT_CONTROLLER_EXPECTED_SHA="$EXPECTED_SRE_COMMIT"
export SRE_CCP_CONTROLLER_PROOF=/new/private/ccp-controller-proof
python -m pytest -v tests/test_ccp_controller_live.py
```

The test starts only disposable loopback Kubernetes and private Unix-socket
fixtures. Each of three phases (ready 2 → 0 → 2) holds one PodResources List
open while the native SRE CLI captures controller-written EndpointSlices.
The CCP timestamps are generated by the real collectors, not taken from the
SRE archive. Metadata-only API audit records confirm exactly two GETs of
the pinned Node and two namespace/Node-filtered Pod LISTs in each identity
bracket. The operator's separate administrator reads verify Node and Pod
revisions, Service bytes and historical EndpointSlice LIST bytes. The
installed Python CLI must reproduce the original baseline unchanged and
match one reported Pod, one plugin reference and one claim reference, while
rejecting incorrect digest, producer and Node identity pins. A separate
collection changes the real Node resourceVersion inside the List call and
requires CCP to return `GPU_IDENTITY_CONFLICT` with no partial observation.

The optional exported proof includes original wire archives, captures, audit
projections, administrator objects, native replay and installed CLI results
plus a digest manifest; credentials, private keys and raw audit logs are
excluded. It is a cross-repository *fixture integration*, not a production
CCP CLI demonstration: the test harness calls the production provider with
the fixture process's actual UID rather than the CLI's root-only kubelet
peer policy. The PodResources server, GPU commands and Pod status are
synthetic. No physical GPU, real kubelet, workload, data-plane traffic,
source authentication, root cause, capacity or execution authority is
established. It does not satisfy the hosted CI or live Kind release gates.

Strict `unix-grpc` is the default: socket errors are failures, never a
silent downgrade. A restricted environment that denies AF_UNIX may instead
explicitly select `SRE_CCP_PODRESOURCES_MODE=in-process-fixture`. It uses
the same real TLS API client and scoped collector, but a normalized synthetic
PodResources reader with the same handshake. Its proof sets
`production_ccp_grpc_client=false` and `synthetic_in_process_reader=true`;
it cannot pass or substitute for the strict gRPC transport gate.

### Independently admit a CCP/controller transfer for the requested mode

The new v2 CCP-controller fixture adds a time-stamped Node revision change
between the two actual API read brackets in the conflict case and labels the
mode in **all four** collector logs. The v2 proof has 43 members including
its manifest; v1 historical transfers are not interchangeable.

On a Linux host that permits Unix sockets, run the strict fixture command
above with `SRE_CCP_PODRESOURCES_MODE=unix-grpc`. An unavailable AF_UNIX
socket fails the test before starting the lab, with no proof produced.
Run a fresh, separately verified installation of SRE for the reviewer.
Obtain the SRE and CCP full commit/tree IDs and the manifest SHA-256 through
an independently trusted channel. The reviewer executes only those external
CLIs, not anything delivered inside the proof.

```bash
python demo/go-endpoint/verify_ccp_controller_proof.py \
  --proof /private/transferred/ccp-controller-proof \
  --manifest-sha256 "$EXPECTED_MANIFEST_SHA256" \
  --expected-sre-sha "$EXPECTED_SRE_COMMIT" \
  --expected-sre-tree "$EXPECTED_SRE_TREE" \
  --expected-ccp-sha "$EXPECTED_CCP_COMMIT" \
  --expected-ccp-tree "$EXPECTED_CCP_TREE" \
  --native-cli /verified/reviewer/bin/sre-agent \
  --rca-cli /verified/reviewer/.venv/bin/agentic-aiops
```

The reviewer checks the fixed 42-file inventory plus pinned manifest using
bounded no-follow reads. It validates controller owner and Pod identities,
API scope/order and UTC nanosecond windows, the Node conflict patch bracket,
all mode declarations/logs and negative receipts. It independently runs
9 native/Python replays and 12 wrong-pin cases against private staged bytes.
A disagreement returns UNKNOWN, exit 3, no success receipt. The default
requires `unix-grpc`; `--expected-mode in-process-fixture` explicitly admits
the narrower fixture only and does not satisfy the strict gate.

A result of `STRUCTURALLY_LINKED` denotes structural recheck of reported
fixture evidence; even a strict-mode receipt has
`grpc_transport_independently_verified=false`. It cannot authenticate the
producer, attest transport execution from unsigned transferred bytes, prove
a real kubelet or GPU, certify hosted CI or authorize production actions.
An independently trusted Linux lab execution is still required for the
strict transport gate.
