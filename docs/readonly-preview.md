# SRE Agent v0.1 — read-only preview (Linux/amd64)

This package is a **development preview**, with synthetic Endpoint replay
fixtures, a Go CLI built with CGO disabled, a Python wheel without runtime
dependencies, and a content inventory. Package schema v2 also includes the
existing one-shot alert receiver, worker v4, local status, topology/rollout
replay scripts and scoped RBAC examples. It contains no live credentials or
raw production observations. Package schema v3 adds the Event supplement
entrypoint; schema v4 adds the separate Event-only RBAC and native synthetic Event replay/verification smoke. Schema v5 adds mandatory installed CCP GPU aggregate and Endpoint reference-context smoke, using only synthetic data. Complete historical v1–v4 archives remain verifiable.
It is not a production release,
permission boundary, source authentication, verified root cause or verified
recovery. Only the read-only/offline workflow is accepted here. Do not run
against a live cluster without separate authorization and scoped credentials.

## Verify and install offline

You need Linux x86-64, Python 3.11+ with venv/ensurepip, tar and sha256sum.
No Go toolchain, cluster, GPU, model API or network is needed after download.
Obtain the expected archive SHA-256 and source Git commit from a trusted
independent channel. A co-delivered checksum alone is not an issuer signature.

### One-command installation (recommended)

Obtain `scripts/readonly_preview.py` from the independently trusted source
revision, not from unverified archive contents. It is a standalone Python
script. With the expected archive SHA-256, full Git commit and tree from an
independent channel, run:

```bash
python3 readonly_preview.py install \
  --archive sre-agent-readonly-preview-COMMIT_PREFIX-linux-amd64.tar.gz \
  --sha256 "$EXPECTED_ARCHIVE_SHA256" \
  --expected-sha "$EXPECTED_GIT_COMMIT" \
  --expected-tree "$EXPECTED_GIT_TREE" \
  --dest "$HOME/sre-agent-preview"
```

The destination parent must exist; the final directory must not exist (even
an empty directory or symlink is rejected). The installer validates the same
opened archive bytes, expands only allowlisted files in a private directory,
creates `.venv` at its final path, installs the local wheel without an index
or dependencies, and runs the complete version-specific synthetic smoke on
the installed CLI. Ambient pip/Python environment overrides are removed.
Only after the smoke and installed member checks pass does it publish
`installation.json` with status `INSTALLED`. Failure cleans the newly created
private directory when it is still the same directory; interrupted or
externally modified directories without a completion receipt are not valid
installations. Do not move the installed directory (virtualenv paths are
absolute). No Go toolchain, cluster, GPU or network is required.

```bash
cd "$HOME/sre-agent-preview"
.venv/bin/agentic-aiops demo-endpoint --case readiness
bin/sre-agent verify-bundle --scenario --file benchmarks/scenarios/checkout-latency.json
```

The new installer also accepts complete v1–v5 archives with their
own independent pins. Its receipt is local content verification and synthetic
smoke, not an issuer signature or production eligibility.

### Manual extraction (alternative)

```bash
# In a directory containing the tar.gz and its .sha256 file:
archive=sre-agent-readonly-preview-COMMIT_PREFIX-linux-amd64.tar.gz
# Set EXPECTED_ARCHIVE_SHA256 to the independently obtained digest first.
printf '%s  %s\n' "$EXPECTED_ARCHIVE_SHA256" "$archive" | sha256sum -c -
sha256sum -c "$archive.sha256"
mkdir sre-preview
tar -xzf "$archive" -C sre-preview
cd sre-preview
# Compare manifest.json source_commit and source_tree with the expected Git identities.
python3 -m venv .venv
.venv/bin/python -m pip install --disable-pip-version-check --no-index --no-deps wheel/*.whl
bin/sre-agent verify-bundle --scenario --file benchmarks/scenarios/checkout-latency.json
.venv/bin/agentic-aiops demo-endpoint --case scale-zero
.venv/bin/agentic-aiops demo-endpoint --case readiness
.venv/bin/python scripts/verify_replay_endpoint_rca.py \
  --cli "$PWD/.venv/bin/agentic-aiops" --native-cli "$PWD/bin/sre-agent"
```

Use the repository's independently obtained `scripts/readonly_preview.py verify`
with the pinned archive hash and Git commit if you want strict member inventory
checking and safe extraction to a private temporary directory before offline
smoke testing:

```bash
python3 scripts/readonly_preview.py verify \
  --archive /path/to/preview.tar.gz --sha256 EXPECTED_ARCHIVE_SHA256 \
  --expected-sha EXPECTED_GIT_COMMIT --smoke
```

The original fixture archives are synthetic. Successful native replay shows
recomputed observations and digest-linked unverified hypotheses, not a
real Kubernetes fault or independent root-cause or recovery proof.


## Installed alert investigation (preview packages v2–v5)

From the extracted package, use the same native and installed Python CLI
without building from source:

```bash
.venv/bin/python demo/go-observe/alert_webhook.py --help
.venv/bin/python demo/go-observe/alert_worker.py --help
.venv/bin/python demo/go-observe/alert_status.py --help
.venv/bin/python demo/go-observe/render_alert_topology_report.py --help
```

Follow the [loopback admission guide](docs/alert-webhook-preview.md) and
[one-shot worker guide](docs/alert-worker-preview.md), substituting the
absolute paths `$PWD/bin/sre-agent` and
`$PWD/.venv/bin/agentic-aiops` for the development binaries. The packaged
RBAC examples are in `demo/go-observe/`; apply them only to an independently
authorized, isolated test namespace. The optional ownership and Service
readers are never auto-applied. The optional timeline uses the separate
`demo/go-changes/reader-role.yaml`. The full disposable Golden workload
setup remains in the source repository. No automatic repairs, retries or production
deployment are enabled.

The version-specific offline smoke checks seven v2 or eight v3/v4/v5 operator entrypoints,
admits a synthetic alert with the actual native planner, verifies exact
delivery reuse and observes a private PENDING result store without querying
Kubernetes or Prometheus. It does **not** run a live worker investigation,
prove a fault or recovery, establish source identity, or release a claim.
A separately obtained native control-plane/Kind proof must be evaluated
against its own exact source revision and scope. Do not expose the local
Python receiver as a production ingress.

For schema v3–v5, the extracted package additionally provides:

```bash
.venv/bin/python demo/go-observe/render_alert_event_report.py --help
```

Use the Worker v4 Event supplement directions in the worker guide with an
independently pinned Event manifest and the reviewed local Worker result.
The added smoke check checks entrypoint availability, not a live event
capture, successful full parent replay, event freshness, or a causal verdict.
Schema v4 also verifies the native synthetic Event projection and omits its message; it packages the optional standalone Event reader but never applies the role. Historical v2 and v3 archives are unchanged.

## Hosted download acceptance

The preview build job publishes the archive SHA-256 and build-receipt
SHA-256 as separate job outputs. A dependent job downloads the exact
revision artifact into a fresh runner, checks its three-file inventory
and receipt against these upstream pins, validates the archive using the
source-tree verifier, installs into a new private directory and
re-runs the complete synthetic smoke on that persistent installation. The replay receipt must match the
original smoke result (excluding build-only envelope fields). The
separate download review and installation receipt record the result. These same-workflow pins
are transport/integrity checks, not an external issuer signature,
independent fault oracle or production approval.

For operator-approved, real disposable Kind Endpoint and isolated-client
DNS capture plus independent offline replay on another host, see
`docs/local-kind-gate.md` in the exact source checkout.
It is not part of the offline preview package and cannot substitute for
hosted CI or the remaining release gates.

## Installed CCP GPU context (v5)

This preview adds a synthetic, offline self-test of both new read-only
commands. It uses a historical test clock and **fabricated** GPU, kubelet
reference and Endpoint records, not real device or cluster observations.

```bash
.venv/bin/python scripts/verify_installed_ccp_gpu.py --cli "$PWD/.venv/bin/agentic-aiops"
```

The synthetic EndpointSlice uses the real controller wire shape (optional
Pod `targetRef.apiVersion` omitted). Successful installation requires one
reported Pod identity match with one
plugin reference and one DRA claim reference, an unchanged baseline RCA,
no raw individual identifiers in the GPU context, three rejected pin/identity
conflicts and a missing-identity case that cannot produce a positive match.
Build and independently downloaded install receipts must agree.

To inspect an operator-authorized real CCP archive separately, use
`agentic-aiops render-ccp-gpu-capture --help` and
`agentic-aiops render-endpoint-capture --help` for explicit external archive,
producer commit, scope, Node UID and historical evaluation clock pins.
No tenant attribution, physical GPU mapping, actual GPU or kubelet collection,
root-cause verification, capacity authority or execution permission is granted.
Do not distribute host-wide observations across tenant boundaries.
