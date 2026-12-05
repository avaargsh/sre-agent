from __future__ import annotations

import argparse
import json
from dataclasses import asdict
from pathlib import Path

from .bundle import EvidenceBundle
from .endpoint_report import attach_topology_context, render_endpoint_rca, summarize_endpoint_capture
from .evaluation import evaluate_aiops
from .release_metrics import evaluation_metric_map
from .report import render_rca_json, render_rca_markdown
from .scenario import ScenarioFieldError, load_evaluation_scenario


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="agentic-aiops"
    )
    subparsers = parser.add_subparsers(
        dest="command",
        required=True,
    )

    evaluate = subparsers.add_parser(
        "evaluate-scenarios"
    )
    evaluate.add_argument(
        "scenarios",
        nargs="+",
        help="scenario JSON files with distinct case IDs",
    )
    evaluate.add_argument(
        "--metrics-only",
        action="store_true",
    )

    rca = subparsers.add_parser(
        "render-rca", help="render a local Python evidence bundle as Markdown or JSON"
    )
    rca.add_argument("path")
    rca.add_argument("--format", choices=("markdown", "json"), default="markdown")
    rca.add_argument("--scenario", action="store_true", help="read the bundle field of a scenario")

    endpoint = subparsers.add_parser(
        "render-endpoint-capture", help="display an archived Go Endpoint observation"
    )
    endpoint.add_argument("path")
    endpoint.add_argument("--format", choices=("summary", "rca-json"), default="summary")

    endpoint.add_argument("--topology-snapshot", help="attach a separate local Service inventory to RCA JSON")
    endpoint.add_argument("--ccp-gpu-capture", help="co-display a pinned local GPU archive in RCA JSON")
    endpoint.add_argument("--endpoint-sha256", help="independent Endpoint archive pin for GPU context")
    endpoint.add_argument("--gpu-sha256", help="independent GPU archive pin")
    endpoint.add_argument("--gpu-producer-sha", help="expected reported CCP build revision")
    endpoint.add_argument("--gpu-node")
    endpoint.add_argument("--gpu-node-uid")
    endpoint.add_argument("--gpu-namespace")
    endpoint.add_argument("--gpu-as-of", help="independent UTC evaluation clock for both archives")

    replay = subparsers.add_parser(
        "replay-endpoint-rca", help="replay a pinned Endpoint capture with the native Go CLI, then render RCA"
    )
    replay.add_argument("path")
    replay.add_argument("--native-cli", required=True, help="absolute path to a trusted local sre-agent binary")
    replay.add_argument("--sha256", required=True, help="independent archive SHA-256")
    replay.add_argument("--namespace", required=True)
    replay.add_argument("--service", required=True)
    replay.add_argument("--uid", required=True)
    replay.add_argument("--expected-target-port", type=int, required=True)
    replay.add_argument("--expected-selector", required=True)
    replay.add_argument("--topology-snapshot", help="separate unverified Service inventory")
    replay.add_argument("--format", choices=("json", "markdown"), default="markdown")

    gpu = subparsers.add_parser(
        "render-ccp-gpu-capture", help="summarize a pinned unsigned CCP GPU archive (read-only)"
    )
    gpu.add_argument("path")
    gpu.add_argument("--sha256", required=True, help="independent archive SHA-256")
    gpu.add_argument("--producer-sha", required=True, help="expected reported CCP build revision")
    gpu.add_argument("--node", required=True)
    gpu.add_argument("--node-uid", required=True)
    gpu.add_argument("--namespace", required=True)
    gpu.add_argument("--as-of", required=True, help="independent evaluation clock in UTC RFC3339")

    demo = subparsers.add_parser("demo-endpoint", help="run a synthetic offline Endpoint RCA example")
    demo.add_argument("--case", choices=("scale-zero", "readiness"), default="scale-zero")

    demo.add_argument("--format", choices=("report", "fixture"), default="report")

    fixture = subparsers.add_parser("render-endpoint-fixture", help="render an exported synthetic Endpoint fixture")
    fixture.add_argument("path")

    args = parser.parse_args()

    if args.command == "replay-endpoint-rca":
        import subprocess
        from .endpoint_replay_report import replay_endpoint_rca, render_replayed_endpoint_markdown

        try:
            result = replay_endpoint_rca(
                args.path, native_cli=args.native_cli, sha256=args.sha256,
                namespace=args.namespace, service=args.service, uid=args.uid,
                expected_target_port=args.expected_target_port, expected_selector=args.expected_selector,
                topology_snapshot=args.topology_snapshot,
            )
            output = (render_replayed_endpoint_markdown(result) if args.format == "markdown"
                      else json.dumps(result, indent=2, allow_nan=False) + "\n")
        except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError, subprocess.TimeoutExpired):
            replay.error("UNKNOWN: Endpoint replay or report rejected; no RCA emitted")
        print(output, end="")
        return

    if args.command == "render-ccp-gpu-capture":
        from .ccp_gpu_capture import summarize_ccp_gpu_capture

        try:
            result = summarize_ccp_gpu_capture(
                args.path, sha256=args.sha256, producer_sha=args.producer_sha,
                node=args.node, node_uid=args.node_uid, namespace=args.namespace, as_of=args.as_of,
            )
            output = json.dumps(result, indent=2, allow_nan=False)
        except (OSError, ValueError, TypeError, KeyError, RecursionError, OverflowError):
            gpu.error("UNKNOWN: CCP GPU archive or scope rejected; no observation emitted")
        print(output)
        return

    if args.command == "render-endpoint-fixture":
        from .demo_endpoint import render_exported_fixture

        try:
            result = render_exported_fixture(args.path)
        except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError):
            fixture.error("invalid synthetic Endpoint fixture")
        print(json.dumps(result, indent=2, allow_nan=False))
        return

    if args.command == "demo-endpoint":
        from .demo_endpoint import export_demo_fixture, render_demo

        try:
            result = export_demo_fixture(args.case) if args.format == "fixture" else render_demo(args.case)
        except (OSError, ValueError):
            demo.error("cannot render offline demo")
        print(json.dumps(result, indent=2, allow_nan=False))
        return

    if args.command == "render-endpoint-capture":
        if args.topology_snapshot is not None and args.format != "rca-json":
            endpoint.error("--topology-snapshot requires --format rca-json")
        gpu_pins = (args.endpoint_sha256, args.gpu_sha256, args.gpu_producer_sha,
                    args.gpu_node, args.gpu_node_uid, args.gpu_namespace, args.gpu_as_of)
        if args.ccp_gpu_capture is None and any(pin is not None for pin in gpu_pins):
            endpoint.error("GPU context pins require --ccp-gpu-capture")
        if args.ccp_gpu_capture is not None and (args.format != "rca-json" or not all(gpu_pins)):
            endpoint.error("GPU context requires --format rca-json and all independent archive/scope/clock pins")
        context = None
        if args.ccp_gpu_capture is not None:
            from .ccp_gpu_capture import build_ccp_gpu_context

            try:
                summary, context = build_ccp_gpu_context(
                    args.path, args.ccp_gpu_capture,
                    endpoint_sha256=args.endpoint_sha256, sha256=args.gpu_sha256,
                    producer_sha=args.gpu_producer_sha, node=args.gpu_node,
                    node_uid=args.gpu_node_uid, namespace=args.gpu_namespace, as_of=args.gpu_as_of,
                )
            except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError, OverflowError):
                endpoint.error("UNKNOWN: GPU incident context rejected; no RCA emitted")
        try:
            if context is None:
                summary = summarize_endpoint_capture(args.path)
            if args.format == "rca-json":
                summary = render_endpoint_rca(summary)
        except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError):
            endpoint.error(f"{args.path!r}: invalid endpoint capture")
        if args.topology_snapshot is not None:
            try:
                summary = attach_topology_context(summary, args.topology_snapshot)
            except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError):
                endpoint.error("invalid or mismatched topology snapshot")
        if context is not None:
            summary["ccp_gpu_context"] = context
        print(json.dumps(summary, indent=2, allow_nan=False))
        return

    if args.command == "render-rca":
        try:
            payload = json.loads(Path(args.path).read_text(encoding="utf-8"))
            if args.scenario:
                payload = payload["bundle"]
            if args.format == "json":
                report = render_rca_json(payload)
            else:
                bundle = EvidenceBundle.from_dict(payload)
                report = render_rca_markdown(bundle)
        except OSError:
            rca.error(f"{args.path!r}: cannot read RCA input")
        except (UnicodeDecodeError, json.JSONDecodeError):
            rca.error(f"{args.path!r}: expected UTF-8 JSON")
        except (KeyError, TypeError, ValueError, AttributeError):
            rca.error(f"{args.path!r}: invalid evidence bundle")
        if args.format == "json":
            print(report)
            return
        print(
            "> Offline rendering of supplied evidence and hypothesis statuses; "
            "not independent verification or execution authorization.\n\n"
            + report,
            end="",
        )
        return

    scenarios = []
    case_ids: set[str] = set()
    for path in args.scenarios:
        try:
            scenario = load_evaluation_scenario(path)
        except OSError:
            evaluate.error(f"{path!r}: cannot read scenario file")
        except (UnicodeDecodeError, json.JSONDecodeError):
            evaluate.error(f"{path!r}: expected UTF-8 JSON")
        except ScenarioFieldError as exc:
            evaluate.error(f"{path!r}: {exc}")
        except (KeyError, TypeError, ValueError, AttributeError):
            evaluate.error(f"{path!r}: invalid scenario structure")
        if scenario.case_id in case_ids:
            evaluate.error(f"{path!r}: duplicate scenario case ID")
        case_ids.add(scenario.case_id)
        scenarios.append(scenario)
    result = evaluate_aiops(
        [
            item.bundle
            for item in scenarios
        ],
        [
            item.outcome
            for item in scenarios
        ],
    )

    payload = (
        evaluation_metric_map(result)
        if args.metrics_only
        else {
            "evaluation": asdict(result),
            "metrics": evaluation_metric_map(
                result
            ),
        }
    )

    print(
        json.dumps(
            payload,
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
