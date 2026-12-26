"""Static contract for the live EndpointSlice main-branch verification workflow."""
from pathlib import Path

WORKFLOW = Path(__file__).resolve().parents[1] / ".github" / "workflows" / "go-endpoint-kind.yml"


def test_endpoint_kind_workflow_keeps_exact_main_fallback_contract():
    text = WORKFLOW.read_text(encoding="utf-8")
    assert "push:\n    branches: [main]" in text
    assert "schedule:\n    - cron: '43 4 * * *'" in text
    assert 'test "$actual" = "${{ github.sha }}"' in text
    assert "go-endpoint-kind-proof-${{ github.sha }}" in text
    assert "bash demo/go-endpoint/run-kind.sh" in text


def test_endpoint_kind_upload_requires_artifact_and_reverifies_download():
    text = WORKFLOW.read_text(encoding="utf-8")
    assert "if-no-files-found: error" in text
    assert "  artifact-roundtrip:\n    needs: endpoint-evidence" in text
    assert "uses: actions/download-artifact@v4" in text
    assert "name: go-endpoint-kind-proof-${{ github.sha }}" in text
    assert "path: ${{ runner.temp }}/endpoint-proof" in text
    assert 'test "$(git rev-parse HEAD)" = "${{ github.sha }}"' in text
    assert 'test -f "$RUNNER_TEMP/endpoint-proof/incident-manifest.json"' in text
    assert 'python3 demo/go-endpoint/incident_manifest.py verify "$RUNNER_TEMP/endpoint-proof"' in text


def test_endpoint_kind_reverifies_readiness_witness_after_download():
    text = WORKFLOW.read_text(encoding="utf-8")
    assert 'python3 demo/go-endpoint/readiness_witness.py verify "$RUNNER_TEMP/endpoint-proof/readiness"' in text


def test_downloaded_proof_to_installed_native_rca():
    text = WORKFLOW.read_text(encoding="utf-8")
    verify = 'python3 demo/go-endpoint/readiness_witness.py verify "$RUNNER_TEMP/endpoint-proof/readiness"'
    install = 'python -m pip wheel --no-deps --wheel-dir "$RUNNER_TEMP/endpoint-wheel" .'
    replay = 'python demo/go-endpoint/render_lab_rca.py'
    upload = 'name: go-endpoint-rca-${{ github.sha }}'
    assert text.index(verify) < text.index(install) < text.index(replay) < text.index(upload)
    assert 'go build -o "$RUNNER_TEMP/sre-endpoint-replay" ./cmd/sre-agent' in text
    assert '--cli "$RUNNER_TEMP/endpoint-venv/bin/agentic-aiops"' in text
    assert '--native-cli "$RUNNER_TEMP/sre-endpoint-replay"' in text
    assert '--proof "$RUNNER_TEMP/endpoint-proof"' in text
    assert '--out "$RUNNER_TEMP/endpoint-rca"' in text
    assert '      - "src/agentic_aiops/**"' in text
    assert '      - "pyproject.toml"' in text


def test_downloaded_oracle_gate_is_mandatory_before_reports_published():
    text = WORKFLOW.read_text(encoding="utf-8")
    replay = 'python demo/go-endpoint/render_lab_rca.py'
    assert text.index(replay) < text.index('--recheck-oracle') < text.index('name: go-endpoint-rca-${{ github.sha }}')
    contracts = WORKFLOW.with_name("go.yml").read_text(encoding="utf-8")
    assert 'SRE_ENDPOINT_ORACLE_NATIVE="$RUNNER_TEMP/sre-exact-go/sre-agent"' in contracts
    assert 'SRE_ENDPOINT_ORACLE_RCA_CLI="$RUNNER_TEMP/sre-alert-venv/bin/agentic-aiops"' in contracts
    assert 'python -B -m pytest -p no:cacheprovider -v tests/test_endpoint_lab_oracle_recheck.py' in contracts
    assert 'git worktree add --detach "$replay_tree" "$GITHUB_SHA"' in contracts
    assert 'export PYTHONDONTWRITEBYTECODE=1' in contracts


def test_downloaded_event_witness_is_required_before_publication():
    text = WORKFLOW.read_text(encoding="utf-8")
    event = 'python demo/go-endpoint/event_witness.py review'
    assert text.index('incident_manifest.py verify') < text.index(event) < text.index('render_lab_rca.py')
    assert '--event-proof "$RUNNER_TEMP/endpoint-proof/readiness-events"' in text
    assert 'cmp "$RUNNER_TEMP/endpoint-event-review.json" "$RUNNER_TEMP/endpoint-proof/readiness-events/receipt.json"' in text
    assert 'demo/go-observe/sre-agent-event-rbac.yaml' in text
    lab = (WORKFLOW.parents[2] / "demo/go-endpoint/run-kind.sh").read_text()
    assert lab.index('capture_readiness_events before') < lab.index('exec "$pod" -c checkout -- touch')
    assert lab.index('readiness_snapshot "$READINESS" during') < lab.index('capture_readiness_events during')
    assert lab.index('capture_readiness_events during') < lab.index('exec "$pod" -c checkout -- rm', lab.index('capture_readiness_events during'))
    assert 'create token sre-agent-event-reader' in lab
    assert 'list events --as="$SA"' in lab


def test_local_transfer_native_replay_must_not_skip_in_hosted_go_job():
    contracts = WORKFLOW.with_name("go.yml").read_text(encoding="utf-8")
    assert "SRE_LOCAL_KIND_REPLAY=1" in contracts
    assert "tests/test_endpoint_lab_oracle_recheck.py tests/test_local_kind_gate.py" in contracts
    assert "::test_local_kind_review_transferred_endpoint PASSED" in contracts
    assert "::test_real_native_dns_review PASSED" in contracts
