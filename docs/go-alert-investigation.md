# G2o — Alertmanager plan → read-only Evidence Bundle (experimental)

**Dependency:** stacked Draft PR #16 on [PR #15](https://github.com/avaargsh/sre-agent/pull/15). This is an **offline CLI demo**. A separate [loopback alert admission preview](alert-webhook-preview.md) can freeze the first two input files over pinned mutual TLS; the CLI itself does not run an Alertmanager listener, authenticate alert provenance, authorize work, guarantee exactly-once, diagnose a root cause, or perform a remediation.

## Two-stage reproduction

The Alertmanager JSON must contain a firing group with a nonempty groupKey, matching common and member target labels, and unique member fingerprints. The alert file is treated as untrusted bytes. Store the exact original payload (no reformatting) in `alert.json`.

**1. Prepare a reviewable immutable plan** with operator-configured scope. `plan-alert` creates a mode-0600 new file and rejects resolved/cross-target/malformed notifications.

```bash
go run ./cmd/sre-agent plan-alert \
  --file alert.json --cluster golden-aiops \
  --namespace golden-demo --deployment checkout-api \
  --out incident-plan.json
```

**2. Independently review operator read access and explicitly select the two endpoints and PromQL.** Use a short-lived namespace-scoped reader token, not cluster-admin credentials. Then run:

```bash
go run ./cmd/sre-agent investigate-alert \
  --alert-file alert.json --plan incident-plan.json \
  --cluster golden-aiops --namespace golden-demo --deployment checkout-api \
  --kube-api "$KUBE_API" --ca-file "$KUBE_CA_PEM" \
  --kube-token-file "$READER_TOKEN_FILE" \
  --prometheus http://127.0.0.1:19090 \
  --query 'max(checkout_request_latency_seconds)' \
  --out incident-evidence.json

go run ./cmd/sre-agent verify-bundle --file incident-evidence.json
```

**3. Independently review all three original artifacts offline** — this performs no Kubernetes/Prometheus requests:

```bash
go run ./cmd/sre-agent verify-alert-evidence \
  --alert-file alert.json --plan incident-plan.json \
  --bundle incident-evidence.json \
  --cluster golden-aiops --namespace golden-demo --deployment checkout-api \
  --expected-query 'max(checkout_request_latency_seconds)'
```

The read-only v1 audit accepts only the fields emitted by the current Go observer for incident, metadata, each evidence item, and Kubernetes/Prometheus attributes. It rejects extra authorization/recovery assertions even if a producer recalculates a valid bundle SHA, and verifies that the top-level, evidence-item, and attribute-level `observed_at` timestamps agree. The reviewer also parses the collector's embedded `pods_json` and `samples_json` string fields. It checks bounded, unique Pod UIDs and names; that the Prometheus `series_count` matches parsed samples; finite numeric values; valid metrics; and sample timestamps consistent with the bundle's observation clock and recorded `max_age_seconds`. Malformed or contradictory inner snapshots fail `UNKNOWN` even when the outer SHA-256 is valid. The reviewer additionally recomputes each v1 `evidence_id` from its `source` name and exact source attributes, reconstructs the collector's human-readable Kubernetes/Prometheus observation strings, and requires the explicit empty `entity_refs: []` array (read-only observations cannot silently invent entity links). These are deterministic consistency checks: an attacker controlling the original data and all self-hashes can still forge a mutually consistent bundle; externally pinned signatures/authorized trust policy are separate. Subsecond freshness budgets whose integer-second source representation rounds to zero are conservatively rejected because the original precision is unrecoverable. This proves internal clock and sample-content consistency **only**; it does not verify actual sampling freshness at the time of this later offline review or external source authenticity.

A successful review returns JSON `sre.alert-evidence-review/v1` with `status=STRUCTURALLY_LINKED`, the stable incident ID, exact original alert SHA-256, plan-file SHA-256, canonical bundle SHA-256 and observation count. The fields `source_authenticated`, `authorizes_execution`, `root_cause_verified`, and `recovery_verified` are **always false**. Invalid, stale or mismatched inputs return `UNKNOWN` (exit 3), with no success receipt. The reviewer checks the incident ID/summary/severity and namespace/Deployment in Kubernetes evidence, exactly one Kubernetes plus one Prometheus source, operator-pinned PromQL, a full read-only observation and zero promoted hypotheses. Tests explicitly forge self-hashed but cross-incident, cross-namespace or cross-query bundles, which must still be rejected.

This is not a signed provenance chain. A malicious actor who controls all three files can forge mutually consistent hashes. The `index-evidence` / `sign-evidence` / `verify-evidence` v2 commands elsewhere in the repository can separately bind original files to an externally authorized Ed25519 key and exact workflow attempt, but that authorized signer policy and immutable artifact storage are **not** supplied by this offline command.

`investigate-alert` first recomputes the v1 plan **from the exact original alert file and independently supplied target**. It demands byte-for-byte equality with the canonical output of `plan-alert` (including the newline). It rejects a stale plan if annotations change, forged `source_authenticated`/`authorizes_execution` flags, changed target, extra/duplicate JSON keys, invalid or oversized files, and an existing output path. **No Kubernetes or Prometheus request happens before this preflight.** The existing Go `investigate` command owns all subsequent HTTP reads, TLS, timeouts, sample freshness, evidence generation and exclusive output creation.

The bundle's `incident.incident_id`, `summary` and `severity` are re-derived from the plan; its sources are currently Deployment, matching Pods and a Prometheus instant-vector query. The **separate** `incident-plan.json` carries the exact source alert SHA-256. This implementation does **not** embed a signed alert-identity or source-SHA chain in the Evidence Bundle itself. Preserve both original files and verify them together; a schema-valid SHA-256 is not a proof of source authenticity.

## Test and return codes

| Condition | Expected result |
| --- | --- |
| Matching fresh alert + exact plan + live sources | Exit 0, new mode-0600 v1 Evidence Bundle with **zero promoted RCA hypotheses** |
| Changed raw alert, corrupted plan, cross-target routing, expired/resolved notification, oversized input | Exit 3, `UNKNOWN`, no network reads and no bundle |
| Missing or stale Kubernetes/Prometheus data after valid preflight | Exit 3, `UNKNOWN`, no bundle |
| Output path already exists | Exit 1, old bytes unchanged; no unnecessary snapshot on the early conflict path |
| Incorrect command flags | Exit 2 |

The disposable-kind test in `.github/workflows/go-readonly-kind.yml` uses a **synthetic** Alertmanager notification, a **real** short-lived Kubernetes read-only ServiceAccount, **real** running Prometheus instant-vector samples, and a negative forged-plan case. It proves this narrow source-binding and read-only execution path, not a real Alertmanager firing event or a live injected incident RCA.

## Remaining production gates

- **Authenticity**: the separate loopback receiver checks a pinned transport peer in TLS mode, but durable source provenance, managed ingress and externally pinned policy are still required; a user-supplied scope string and raw SHA cannot attest source.
- **Deduplication**: the optional local mode below coalesces exact deliveries on a single operator-owned filesystem. The incident ID remains a correlation key; distributed idempotency, automatic crash reconciliation and an ingress lifecycle journal remain external responsibilities.
- **Atomicity**: the three Kubernetes/Prometheus reads are not a single atomic snapshot. Reject incomplete source evidence; don't confuse a successful HTTP GET with root-cause proof or SLI recovery.
- **Boundaries**: keep G1/G2 native-source strict JSON hardening in [PR #14](https://github.com/avaargsh/sre-agent/pull/14) distinct from this stacked PR; both require review. ACP/EngageGuard/Temporal own any future approval, scoped Permit, durable execution and action reconciliation; the SRE Agent does not grant itself writes.
- **Acceptance**: exact-HEAD Go race/vet/build, legacy Python tests, disposable-kind original artifacts, independent reviewer and branch rule inspection. This PR stays Draft until its parent PR #15 and these gates are satisfied.

## Optional local exact-delivery deduplication

For an operator-owned notification spool on one local filesystem, create a
private directory (mode 0700, no untrusted writers or symlink aliases) and
replace `--out incident-evidence.json` in step 2 with
`--dedup-dir /absolute/private-delivery-directory`. The two modes are mutually
exclusive. The other flags, original alert bytes and canonical plan are still
required on every invocation. The dedup mode accepts a bounded PromQL query
and whole-second metric freshness budgets of at least one second.

- The deterministic delivery key covers the original alert hash, plan hash,
  scoped incident ID, operator-selected URLs/query, timeout, freshness budget
  and absolute configured token/CA paths. It does not retain credential
  contents. The stable incident ID groups notifications; changing the alert
  bytes (even annotations) or configured read profile creates a distinct
  delivery key, not a silently reused observation.
- Query the JSON receipt on stdout: `status=COLLECTED` means this invocation
  performed a new read-only investigation; `status=REUSED` and
  `fresh_observation=false` mean a historical bundle was structurally reviewed
  without any new source read. It is **not** a current-health or recovery claim.
  Use `bundle_path` for the unchanged `verify-alert-evidence` command.
- A create-only local claim excludes concurrent cooperating processes before
  source reads. The bundle is reviewed before publishing it and an immutable
  binding marker (alert/plan hashes, delivery key, canonical and file-byte
  bundle hashes). A replay revalidates both artifacts. Corruption, partial
  publication or an interrupted claim returns UNKNOWN (exit 3) without
  repeating the investigation. No claim is automatically stolen.
- A normal failed read releases its own claim so a retry can recollect. A
  crashed worker can leave a claim and private staging directory; preserve
  both and reconcile with the operator before removing any failed-attempt
  material. Never remove a claim while its worker might still run. A
  successfully published pair can be reused even if the publishing worker
  died after committing it.
- The receipt always denies source authentication, execution authority,
  root-cause proof and recovery proof. A cache hit does not consult current
  credentials; if credentials or endpoint identity change in place use a new
  private directory for the new collection profile. Retention/rotation is
  operator-managed. This is not a webhook server, signed provenance,
  distributed exactly-once contract, or a replacement for ACP/Temporal.

The Go contract job repeats the concurrency/negative tests with the actual
built binary using loopback HTTP fixtures; it also kills a test-owned child
during the first read and checks that a retry fails closed. This is process
boundary validation, not a real Kubernetes/Alertmanager outage run.
