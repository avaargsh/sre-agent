# Local disposable Kind acceptance (Endpoint and isolated-client DNS)

The read-only preview is not a release candidate until the required hosted
CI, real workload-data-plane acceptance and independent review have passed.
This source-only tool makes **two** of the real Kind gates runnable on a
separate operator-approved Linux Docker host when hosted CI is unavailable.
It does not replace the other Kind, hosted CI, or dedicated upstream CoreDNS
gates. No production access, authority, or causal claim is granted.

## Requirements and preflight

Use an exclusive, disposable Linux host with a working local Docker daemon,
Kind, kubectl, Go (at least the repository's go.mod version), Python 3.11+
and venv/ensurepip, Bash and curl. Image pulls require network access.
For Endpoint review, install the source checkout's Python build backend
(`hatchling>=1.25`) and pip in the review interpreter in advance; the
review builds a fresh wheel offline. The review host does not need Docker,
Kind, or kubectl. Select the Docker Unix-socket context with
`docker context use` yourself; ambient DOCKER_HOST/DOCKER_CONTEXT overrides
are rejected. Do not run on a shared or production Docker daemon.

Check out the independently selected commit, then obtain its expected
40-character commit and tree SHA from the release record (do not equate
whatever HEAD happens to be with the trusted pins). Use a fresh, clean
checkout, no hidden index flags or ignored files (including local bytecode/cache/venv),
and output paths outside it. The gate refuses ignored inputs that can alter a
Go build or Python evaluation without changing Git status. Use a new checkout
for capture or review; the entrypoint and its children disable bytecode writes.

```bash
python3 scripts/local_kind_gate.py check --case endpoint \
  --expected-sha "$EXPECTED_SHA" --expected-tree "$EXPECTED_TREE"
python3 scripts/local_kind_gate.py check --case dns \
  --expected-sha "$EXPECTED_SHA" --expected-tree "$EXPECTED_TREE"
```

`READY_TO_ATTEMPT` only means the host tools and local daemon are reachable,
the reserved cluster name is not present, and the selected Git revision
matches. This check performs no cluster creation or mutation. Missing tools,
an unreachable daemon, a remote Docker endpoint, dirty checkout, or a
pre-existing reserved cluster is `HOLD` (exit 3), not a skipped pass.

## Real capture on the dedicated host

Run each case serially, with a new output directory in an operator-owned
parent. The script creates a new Kind cluster named `golden-endpoint`
or `golden-dns`. It never reuses or deletes a cluster that already exists.
It generates an isolated temporary kubeconfig and sets the proof path to
the new run directory. Both underlying lab scripts verify the named Kind
context, read their own private kubeconfig from Kind, reserve a new
`golden-demo` namespace, and reject existing proof paths. The observer has
only its original restricted permissions; the lab admin performs injection
and recovery. Endpoint starts a dynamically allocated loopback proxy.

```bash
# Capture healthy control, scale-zero fault, readiness fault, recovery, Events.
python3 scripts/local_kind_gate.py capture --case endpoint \
  --expected-sha "$EXPECTED_SHA" --expected-tree "$EXPECTED_TREE" \
  --out "$HOME/sre-endpoint-capture"

# Capture healthy DNS and isolated-client DNS failure, preserving direct IP HTTP.
python3 scripts/local_kind_gate.py capture --case dns \
  --expected-sha "$EXPECTED_SHA" --expected-tree "$EXPECTED_TREE" \
  --out "$HOME/sre-dns-capture"
```

The tool deletes only the cluster it successfully created, even on a lab
failure. A failed or interrupted cluster creation is not proof of ownership:
inspect the dedicated host manually for a partial cluster. Do not delete
an unrelated cluster. Create, capture and cleanup logs remain private in
the run directory; review them locally before sharing (diagnostics may
contain sensitive information). Only a successful lab, successful cleanup
and unchanged exact Git checkout produce `capture.json` with status
`CAPTURED`. Failed and interrupted runs may retain diagnostics but are
not completed captures. A receipt binds every regular proof file by
relative path, length and SHA-256; it is not source authentication.

## Transfer and independent replay

On the producer, record the SHA-256 of `capture.json` through an independent
trusted channel. Transfer **only** `capture.json` and the complete `proof/`
directory to a new, private directory on the review host. Retain the
original unchanged. Independently obtain the same exact Git checkout.
The reviewer must supply the original producer pin, not just hash the
untrusted received receipt.

```bash
python3 scripts/local_kind_gate.py review --case endpoint \
  --expected-sha "$EXPECTED_SHA" --expected-tree "$EXPECTED_TREE" \
  --input "$HOME/sre-endpoint-transferred" \
  --receipt-sha256 "$EXPECTED_ENDPOINT_CAPTURE_SHA256" \
  --out "$HOME/sre-endpoint-reviewed"

python3 scripts/local_kind_gate.py review --case dns \
  --expected-sha "$EXPECTED_SHA" --expected-tree "$EXPECTED_TREE" \
  --input "$HOME/sre-dns-transferred" \
  --receipt-sha256 "$EXPECTED_DNS_CAPTURE_SHA256" \
  --out "$HOME/sre-dns-reviewed"
```

The reviewer checks the pinned receipt, exact commit/tree, complete
regular-file inventory and independent native rebuild. Endpoint repeats
manifest, readiness, Event witness and Oracle verification and renders
JSON/Markdown RCA using a newly built and installed wheel. DNS rebuilds
the test-admin episode from frozen source objects, repeats the native
observer diagnoses and evaluates the isolated-fault verdict, including
typed transport failure and direct-IP retry witnesses. The output is
outside the frozen source and is create-only. It is `LOCALLY_REPLAYED`
only after verification and a final unchanged-proof/revision check.

Neither local receipt claims hosted CI, issuer or source authentication,
production causality, automatic remediation, or release eligibility.
A synthetic proof can exercise these structural/semantic checks; such a
result must remain labeled synthetic. A true local capture requires the
actual disposable Kind workloads and ordinary cluster dataplane.
