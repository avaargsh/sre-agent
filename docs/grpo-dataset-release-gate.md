# GRPO three-way dataset release gate

## Purpose

scripts/build_grpo_dataset_release.py is the structural release gate for the
three immutable SRE GRPO splits. It replaces separate Train/Holdout checks as
the final dataset assembly check; it does not replace the per-split provenance
builder or the per-Episode Oracle importer.

The gate requires nine independently pinned inputs:

| Split | Dataset | Import receipt ledger | Provenance manifest |
|---|---|---|---|
| Train | train.jsonl | train-receipts.jsonl | train.provenance.json |
| Validation | validation.jsonl | validation-receipts.jsonl | validation.provenance.json |
| Test | test.jsonl | test-receipts.jsonl | test.provenance.json |

Each split is independently passed through verify_dataset_provenance.
The gate then parses all three exact dataset byte streams and checks all three
split pairs: Train/Validation, Train/Test and Validation/Test.

## Checks

For each pair, the gate rejects:

- duplicate episode_id;
- overlapping fault_family;
- any repeated individual observation, matching exact tool + text after
  Unicode case-folding and whitespace normalization;
- repeated complete observation sets.

It also enforces split purity and non-empty datasets. The evidence checks are
exact structural matching, not semantic near-duplicate detection. They do not
prove that two differently worded observations describe different events.

The nine input paths must be distinct regular files. Symlinks and hard-linked
input files are rejected. The unified receipt is published create-only after
all checks pass; an existing output is never overwritten.

## Build

Obtain every digest from the trusted delivery channel. Do not derive an
expected digest from the same unreviewed file being verified.

~~~bash
PYTHONPATH=src python scripts/build_grpo_dataset_release.py \
  --train-dataset /delivery/train.jsonl \
  --train-receipts /delivery/train-receipts.jsonl \
  --train-manifest /delivery/train.provenance.json \
  --expected-train-dataset-sha256 "$TRAIN_DATASET_SHA256" \
  --expected-train-receipts-sha256 "$TRAIN_RECEIPTS_SHA256" \
  --expected-train-manifest-sha256 "$TRAIN_MANIFEST_SHA256" \
  --validation-dataset /delivery/validation.jsonl \
  --validation-receipts /delivery/validation-receipts.jsonl \
  --validation-manifest /delivery/validation.provenance.json \
  --expected-validation-dataset-sha256 "$VALIDATION_DATASET_SHA256" \
  --expected-validation-receipts-sha256 "$VALIDATION_RECEIPTS_SHA256" \
  --expected-validation-manifest-sha256 "$VALIDATION_MANIFEST_SHA256" \
  --test-dataset /delivery/test.jsonl \
  --test-receipts /delivery/test-receipts.jsonl \
  --test-manifest /delivery/test.provenance.json \
  --expected-test-dataset-sha256 "$TEST_DATASET_SHA256" \
  --expected-test-receipts-sha256 "$TEST_RECEIPTS_SHA256" \
  --expected-test-manifest-sha256 "$TEST_MANIFEST_SHA256" \
  --output /delivery/unified-release-receipt.json
~~~

A successful build returns STRUCTURAL_ACCEPTANCE_PENDING_INDEPENDENT_APPROVAL
and prints the SHA-256 of the unified receipt. Any invalid pin, manifest
mismatch, split violation or cross-split collision returns exit code 3;
the output receipt is not published.

## Verify after delivery

The verifier recomputes all three provenance manifests and the complete
three-way audit, then byte-compares the expected unified receipt. It does not
write a rebuilt manifest or receipt.

~~~bash
PYTHONPATH=src python scripts/verify_grpo_dataset_release.py \
  [the same nine input paths and nine expected input SHA-256 flags] \
  --release-receipt /delivery/unified-release-receipt.json \
  --expected-release-receipt-sha256 "$UNIFIED_RELEASE_RECEIPT_SHA256"
~~~

CONTENT_MATCH means the delivered receipt is byte-identical to a fresh
reconstruction from the nine pinned inputs. Re-pinning a modified receipt does
not make its content valid.

## Approval boundary

import_scenario_episode requires a separate
sre.grpo.import-approval/v1 file and an out-of-band
--expected-approval-sha256. It checks the approval digest, source digest,
case/Episode identity, split, evidence-tool map and Oracle contract before
publishing the Episode. The import receipt binds that approval digest to the
exact Episode line; the provenance manifest verifies the one-to-one mapping.

The unified gate verifies that every Train Episode has a corresponding
import-receipt entry with a syntactically valid approval digest. It does not
reopen the per-Episode approval files, authenticate the approver's identity,
or prove that the approval was issued by an independent authority. Those
trust decisions remain outside this structural gate.

For that reason, the unified receipt always records:

- approval.status = IMPORT_APPROVAL_DIGESTS_BOUND;
- approval.issuer_identity_authenticated = false;
- approval.independent_release_approval_required = true;
- training_admission_authorized = false;
- production_eligible = false.

A structurally clean release is not a training authorization. An independent
release approver must review the pinned Train data and approval evidence before
a separate training-admission decision. No Base/SFT/GRPO run is authorized by
this receipt alone.

## Oracle → Importer → Release Gate

The intended data path is:

~~~text
Oracle lab receipt
  -> package_crashloop_receipt
  -> unreviewed source scenario
  -> independent data-owner approval file + out-of-band SHA-256
  -> import_scenario_episode
  -> Episode JSONL + import receipt
  -> per-split provenance manifest
  -> three-way dataset release gate
  -> independent release approval (separate decision)
~~~

The Oracle package does not create labels or approval. The importer does not
authenticate the issuer or the live fault. The release gate does not upgrade
those claims. oracle-lab-unverified remains an unverified source
classification until separately authenticated evidence is available.

Focused regression tests:

~~~bash
PYTHONPATH=src python -m pytest -q \
  tests/test_grpo_dataset_release.py \
  tests/test_grpo_dataset_audit.py \
  tests/test_grpo_dataset_provenance.py \
  tests/test_oracle_receipt_package.py
~~~
