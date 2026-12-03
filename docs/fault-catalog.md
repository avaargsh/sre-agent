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
| `oracle_lab` | 6 | Service targetPort, selector, scale-to-zero, readiness sentinel, client resolver, Calico egress denial |
| `signal_lab` | 1 | CrashLoopBackOff/BackOff signals and healthy control; no independent recovery Oracle |
| `synthetic` | 7 | Six paired test-only families and one synthetic OOM training family |
| `planned` | 3 | Container creation error, node disk pressure and liveness restart storm |

Five Oracle lab cases have before/during/after harnesses; the client-DNS
case has paired healthy and faulty clients rather than same-client recovery.
An executable script may still fail in a real cluster. The audit deliberately
reports `live_acceptance: NOT_ASSESSED` and `live_verified_case_count: null`,
rather than converting source presence into a completion count. All entries
carry a precise next independent acceptance gate. Synthetic and planned cases
do not have a live harness reference until an actual one is implemented.

The existing paired holdout JSONL provides twelve test-only Episodes with
one answerable and one unanswerable example per family. The existing
synthetic training fixture provides one answerable OOM Episode and a separate
test-only unresolved-upstream abstention control; the latter is not counted
as an additional fault case. The audit reuses the Episode loader across
both files to reject duplicate IDs, cross-split family leakage and exact
normalized observation leakage; it does not establish semantic near-duplicate
freedom or independently authenticated provenance.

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
