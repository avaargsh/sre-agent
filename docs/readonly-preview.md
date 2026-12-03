# SRE Agent v0.1 — read-only preview (Linux/amd64)

This package is a **development preview**, with synthetic Endpoint replay
fixtures, a Go CLI built with CGO disabled, a Python wheel without runtime
dependencies, and a content inventory. It is not a production release,
permission boundary, source authentication, verified root cause or verified
recovery. Only the read-only/offline workflow is accepted here. Do not run
against a live cluster without separate authorization and scoped credentials.

## Verify and install offline

You need Linux x86-64, Python 3.11+ with venv/ensurepip, tar and sha256sum.
No Go toolchain, cluster, GPU, model API or network is needed after download.
Obtain the expected archive SHA-256 and source Git commit from a trusted
independent channel. A co-delivered checksum alone is not an issuer signature.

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
