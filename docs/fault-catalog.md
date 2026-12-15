# SRE Agent fault catalog — development coverage

The initial `benchmarks/fault-catalog.json` defines a **proposed 17-case
Kubernetes-first scope**, not 17 completed experiments, an official SREGym
score, or a claim that a model learned to diagnose these faults. The source
audit uses the existing native classifiers, disposable Kind scripts, Oracle
evaluators and SRE-specific Episode contract. General model training stays
in GRPO-RAG; this repository owns the diagnostic cases and their evidence.

## Inspect current checkout

Install the development package or use its source module path:

```bash
PYTHONPATH=src python scripts/audit_fault_catalog.py --format markdown
PYTHONPATH=src python scripts/audit_fault_catalog.py --format json
# Require an exact clean checkout when preserving CI results:
PYTHONPATH=src python scripts/audit_fault_catalog.py --repo . \
  --expected-sha "$(git rev-parse HEAD)" > /tmp/sre-fault-catalog.json
```

The Python CI matrix publishes a separate source audit JSON artifact pinned
to the checkout SHA. The audit hashes the exact catalog, referenced workflow
and harness files, Go entrypoint and both JSONL datasets. It checks referenced
workflow invocation, case/Oracle markers and registered native commands.
These checks are static source inventory, **not execution or semantic
verification** of the scripts. There is no automatic cluster access,
fault injection, model inference, training or write authority.

## Initial coverage interpretation

| Source coverage | Cases | What exists |
| --- | ---: | --- |
| `oracle_lab` | 13 | Service targetPort, selector, scale-to-zero, readiness sentinel, client resolver, Calico egress denial, controlled CrashLoopBackOff/recovery, CPU scheduling and corrected replacement binding, missing PVC and same-Pod binding, wrong readiness probe port rollout, invalid application configuration with replacement Pods, bounded same-Pod container memory-limit OOM, controlled liveness-probe restart storm |
| `signal_lab` | 0 | No current signal-only case; the CrashLoop case now has an independent Oracle harness |
| `synthetic` | 2 | Two paired test-only families; the synthetic OOM training family is retained alongside its new lab source |
| `planned` | 2 | Container creation error and node disk pressure |

Twelve Oracle lab cases have before/during/after harnesses (two scheduler-binding-only); the client-DNS
case has paired healthy and faulty clients rather than same-client recovery.
An executable script may still fail in a real cluster. The audit deliberately
reports `live_acceptance: NOT_ASSESSED` and `live_verified_case_count: null`,
rather than converting source presence into a completion count. All entries
carry a precise next independent acceptance gate. Synthetic and planned cases
do not have a live harness reference until an actual one is implemented.

The existing paired holdout JSONL provides twelve test-only Episodes with
one answerable and one unanswerable example per family. Scheduling retains its
paired synthetic holdout alongside its lab inventory; the two are different evidence classes. The existing
synthetic training fixture provides one answerable OOM Episode and a separate
test-only unresolved-upstream abstention control; the latter is not counted
as an additional fault case. The audit reuses the Episode loader across
both files to reject duplicate IDs, cross-split family leakage and exact
normalized observation leakage; it does not establish semantic near-duplicate
freedom or independently authenticated provenance.

## Wrong readiness probe port (source harness)

The independent `go-wrong-port-kind` workflow uses a single-replica Recreate
Deployment in a dedicated disposable Kind cluster. Only the readiness probe
port changes (8080 → 18081 → 8080); the application remains directly healthy
on 8080. The Python lab adapter verifies separate Pod identities, an unchanged
Service, the kubelet Event witness, and independently captured EndpointSlice
evidence. The source audit hashes the declared local Python import closure,
fixture and RBAC files and inspects literal native command calls in the Python
AST rather than counting shell comments. This is static inventory, not proof
that the workflow ran. The paired readiness-port holdout remains test-only.

The real Kind execution and fresh-runner artifact replay have not yet been
verified. Use only the named disposable cluster, never a production cluster.

## Invalid application configuration (source harness)

The independent `go-invalid-config-kind` workflow creates three sequential
standalone Pods and three immutable non-secret ConfigMaps, using the same
application source and image. The invalid configuration must produce exit
78, a fixed configuration error log, and kubelet BackOff; healthy controls
must serve the expected HTTP body. The restricted Pod and Event readers
are separate from the admin-only witness. The independent replay compares
retained original Pod and Event bytes with native reports.

The source audit binds the literal embedded application source, collector,
independent Oracle, RBAC and workflow replay invocation. It checks literal
native calls in the Python AST, not comments. This is a replacement-Pod
experiment, not same-Pod recovery. Local process and synthetic replay tests
do not establish actual Kubernetes execution. The paired invalid-config
holdout remains test-only and live acceptance remains NOT_ASSESSED.

## Controlled CrashLoopBackOff recovery (source harness)

The `go-pod-kind` workflow runs the existing Pod and Event signal exercises
and a separate same-Pod recovery experiment. The app serves a known HTTP
body until the test admin creates an emptyDir sentinel from a stable witness
container. The app exits with code 42, including on retry while the sentinel
exists. Removing the sentinel permits kubelet to restart the app; the Pod
and its witness container must not be replaced.

The restricted observer can GET only the named Pod; it cannot access the
admin witness, Events, logs, Secrets, or mutations. The harness takes
admin/observer/admin reads around each witness-side HTTP probe and requires
the exact same native Pod object at each phase, unchanged Pod spec and
witness identity across phases, increasing app restart count, replacement
app container ID, and a kubelet BackOff Event scoped to the app during the
fault. A successful exec with a failed HTTP probe is distinct from a failed
exec. Healthy phases require both a ready app and the expected HTTP body.
The native report is separately verified and continues to make no causal,
recovery or source-authentication claim.

Run only on a disposable Kind cluster named `sre-pod-diagnosis`:

```bash
EXPECTED_SHA="$(git rev-parse HEAD)" PROOF_DIR=/tmp/sre-crashloop-proof \
  bash demo/go-observe/pod-crashloop-kind.sh
```

The output directory must be new and outside the checkout. The workflow
retains original per-phase Pod bytes, independent admin Pod/Event bytes,
probe records and native reports for 14 days. Credentials and the native
binary are not uploaded. Incomplete runs cannot produce a valid receipt.
For independent replay, build the native CLI from the exact recorded
revision, obtain the independently selected Pod UID and SHA from the run log,
and invoke:

```bash
python3 demo/go-observe/pod-crashloop-oracle.py verify \
  --directory /tmp/sre-crashloop-proof --uid "$POD_UID" \
  --expected-sha "$RUN_SHA" --native "$NATIVE_BINARY"
```

A matching receipt is a structural check of this controlled lab's evidence,
not authentication of the run, freshness, a production RCA, permission to
execute, or proof of general diagnostic capability. The source inventory
hashes the fixture and independent evaluator; hosted Kind execution and
independent artifact review are still required for live acceptance.

## Controlled CPU scheduling (scheduler binding only)

The native Pod reader now admits an explicitly Pending pre-container Pod
with the unique condition `PodScheduled=False, Unschedulable`, emitting
a Pod-scoped `PodUnschedulable` finding (empty container name). Neither
the signal nor a scheduler message alone proves CPU causality. A bound
Pending Pod with explicit `PodScheduled=True` remains UNKNOWN for workload health.

The disposable one-node Kind harness creates three distinct Pod UIDs from the
same workload spec: 10m CPU (before), an impossible 100001 CPU request (during),
and 10m CPU (after). The independent reviewer checks unchanged node identity
and allocatable CPU, unchanged normalized spec, scheduler-generated
`FailedScheduling` / `Scheduled` Events, and the original restricted
observer Pod report. It proves corrected scheduling of a replacement Pod,
not same-Pod recovery, application readiness, or source authentication.

```bash
EXPECTED_SHA="$(git rev-parse HEAD)" PROOF_DIR=/tmp/sre-scheduling-proof \
  bash demo/go-observe/pod-scheduling-kind.sh
```

For a CPU-only **control-plane component** experiment without Docker,
provide separately verified Kubernetes API server, scheduler, kubectl and
etcd executables, and run:

```bash
EXPECTED_SHA="$(git rev-parse HEAD)" PROOF_DIR=/tmp/sre-scheduling-controlplane-proof \
  SCHEDULING_KUBE_BIN_DIR=/path/to/kubernetes-binaries SCHEDULING_ETCD_BIN=/path/to/etcd \
  bash demo/go-observe/pod-scheduling-controlplane.sh
```

This starts loopback-only processes with temporary TLS credentials and an
operator-authored Node capacity fixture. It never authors Pod scheduling
conditions or Events. It deliberately has no kubelet or actual worker; the
`control-plane-fixture` receipt scope must not be promoted to real Kind
data-plane acceptance. Independently replay the retained evidence with the
exact-revision native binary:

```bash
python3 demo/go-observe/pod-scheduling-oracle.py verify \
  --directory /tmp/sre-scheduling-controlplane-proof --expected-sha "$RUN_SHA" \
  --mode control-plane-fixture --native "$NATIVE_BINARY"
```

## Promotion rules

For a case to be accepted as a **live lab** experiment, obtain a real
disposable-cluster run on a known exact source revision and independently
recheck the original observations, separate admin/injector witness and
Oracle. Where recovery is claimed, require distinct before/during/after real
client probes. Keep healthy and contradictory controls, failed runs and
the original artifact; never use a green unrelated unit test, a historical
run for a different revision, a synthetic Episode or a user-supplied
summary as promotion evidence. Paired DNS versus direct-IP success describes
an isolated client fault, not a production CoreDNS causal verdict.

The inventory does not assert live or production acceptance and cannot
grant authority. Upgrade coverage categories only alongside real source
and corresponding tests; attach actual run evidence separately. The
`next_gate` for each case gives the next implementation/acceptance target.


## Missing PVC (scheduler binding only)

The disposable one-node lab first binds a no-volume control Pod, then creates a
separate Pod referencing absent `work-data`. An independent Oracle checks a
complete empty claim list, the target Pod's Unschedulable condition, and the
scheduler's FailedScheduling Event for that exact missing claim. The injector
creates a static PV and PVC, leaving binding/status to the real PV controller.
The same target Pod UID must bind to the same node; the Oracle also checks
both Bound phases and the PV claim reference's namespace, name and UID.
The Go observer retains its noncausal PodUnschedulable signal; the Oracle
replays the exact captured bytes through verify-pod-report.

Run the existing isolated Kind lab (dedicated one-node cluster only):

```bash
EXPECTED_SHA="$(git rev-parse HEAD)" PROOF_DIR=/tmp/sre-pvc-proof \
  SCHEDULING_LAB_SCENARIO=missing-pvc bash demo/go-observe/pod-scheduling-kind.sh
```

The local control-plane alternative additionally requires a verified
kube-controller-manager binary matching the other Kubernetes components:

```bash
EXPECTED_SHA="$(git rev-parse HEAD)" PROOF_DIR=/tmp/sre-pvc-controlplane-proof \
  SCHEDULING_LAB_SCENARIO=missing-pvc \
  SCHEDULING_KUBE_BIN_DIR="$KUBE_BIN" SCHEDULING_ETCD_BIN="$ETCD_BIN" \
  bash demo/go-observe/pod-scheduling-controlplane.sh
```

Replay with `pod-pvc-oracle.py verify --directory ... --expected-sha ...
--mode control-plane-fixture --native ...` (use kind-node only for actual
Kind evidence). No mount, storage I/O, workload health, production source
authentication, live execution authentication, or execution authority is
established by the receipt. The earlier paired holdout remains test-only.

## Bounded container memory-limit failure (source harness)

The dedicated `go-pod-memory-kind` workflow selects `memory-limit` in the
existing same-Pod lifecycle harness, in its own disposable `sre-pod-memory`
Kind cluster and namespace. The app has a 64 MiB memory limit and an exact
pinned allocation program that touches at most 128 MiB. If the runtime does
not kill it, the program exits 79 rather than manufacturing OOMKilled or 137.
The witness has a 32 MiB limit and a separate container identity. The
restricted observer may only GET the named Pod; injection/probing is admin-only.

The independent Oracle requires the unchanged bounded Pod spec, a stable
witness and Pod UID, a failed HTTP probe and kubelet BackOff with last
termination **OOMKilled/137** during the fault, and healthy HTTP with a new
app container after removing the sentinel. A recovered app must retain the
OOMKilled signal as **historical only**, not as a current failure or verified
generic root cause. The workflow pins the completed receipt separately from
the downloaded artifact and replays the raw Pod/report bytes on a fresh runner.
The source audit binds the scenario, fixture and replay entrypoint.

Local subprocess RLIMIT_AS checks and synthetic native replay are not cgroup
or kubelet OOM evidence. Real Kind execution and cross-runner proof have not
yet been verified. The existing OOM Episode stays synthetic training only;
this lab receipt is not automatically a training admission or production claim.


## Liveness-induced restart storm (source harness)

The separate `go-pod-liveness-kind` workflow runs only in the named disposable
Kind cluster. The bounded app serves normal HTTP even when its dedicated
`/livez` endpoint returns 503. Readiness checks the normal application path;
the sentinel never terminates the process. The app handles an external SIGTERM
with exit 0, distinct from crashes or OOMKilled. The independent Oracle requires
five captured phases: healthy baseline; original still-Ready app with failed
liveness and healthy business HTTP; at least two restarts with kubelet's
probe-specific Unhealthy and Killing events, BackOff and failed app HTTP;
replacement Ready app with both probes restored; and a stable recovery
observation using the same container and unchanged restart and Event counts.
The producer waits 20 seconds between the final two observations. Offline
replay verifies their contents, not the authenticity of elapsed time.

The observer has named-Pod GET only; the admin-only witness reads Events and
controls the sentinel, and the workload has no mounted service-account token.
Raw evidence and native Pod reports are bound to the same Pod UID, unchanged
resource spec, immutable image IDs and stable witness. A separate runner pins
and replays the artifact; no evidence is admitted to training solely by this
source inventory. Local HTTP, admission and synthetic replay tests are not
real kubelet probe-triggered restarts. Real Kind acceptance remains required.
