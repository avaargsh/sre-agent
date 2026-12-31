#!/usr/bin/env python3
"""Audit repository fault coverage, not live execution or model quality.

The operator supplies a trusted source checkout. No subprocess runs a lab,
fault injector, Kubernetes command or model. All referenced source bytes are
hashed; the source markers are static inventory checks, not acceptance proof.
"""
from __future__ import annotations

import argparse
import ast
from collections import Counter
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys

from agentic_aiops.grpo_training import load_episodes_bytes
from audit_python_lab import python_lab_commands

CATALOG = "benchmarks/fault-catalog.json"
DATASETS = {
    "paired_holdout": "benchmarks/grpo/diagnostic-pairs-holdout.jsonl",
    "synthetic_train": "benchmarks/grpo/synthetic-episodes.jsonl",
}
CLI = "cmd/sre-agent/main.go"
COVERAGE = ("oracle_lab", "signal_lab", "synthetic", "planned")
ID = re.compile(r"[a-z0-9][a-z0-9-]{0,95}\Z")
MAX_BYTES = 4 << 20


def require(ok, message):
    if not ok:
        raise ValueError(message)


def fields(value, keys):
    require(type(value) is dict and set(value) == set(keys), "unexpected catalog fields")
    return value


def text(value):
    require(type(value) is str and 0 < len(value) <= 512 and bool(value.strip())
            and all(ord(c) >= 32 and ord(c) != 127 for c in value),
            "invalid catalog text")
    value.encode("utf-8", errors="strict")
    return value


def identifier(value):
    require(type(value) is str and ID.fullmatch(value) is not None, "invalid identifier")
    return value


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate catalog key")
        result[key] = value
    return result


def reject_constant(value):
    raise ValueError("non-finite catalog number")


def string_list(value):
    require(type(value) is list and 0 < len(value) <= 16, "invalid source list")
    entries = [text(item) for item in value]
    require(len(entries) == len(set(entries)), "duplicate source list entry")
    return entries


def audit(repo):
    root = Path(repo).resolve(strict=True)
    sources = {}

    def read(rel):
        require(type(rel) is str, "invalid source path")
        path = PurePosixPath(rel)
        require(not path.is_absolute() and ".." not in path.parts and path.as_posix() == rel,
                "unsafe source path")
        if rel not in sources:
            local = root / rel
            require(local.is_file() and local.resolve(strict=True) == local,
                    "missing or aliased source file")
            with local.open("rb") as stream:
                raw = stream.read(MAX_BYTES + 1)
            require(0 < len(raw) <= MAX_BYTES, "empty or oversized source")
            sources[rel] = raw
        return sources[rel]

    raw = read(CATALOG)
    catalog = fields(json.loads(raw.decode("utf-8"), object_pairs_hook=unique,
                               parse_constant=reject_constant),
                     ("schema_version", "target_count", "cases"))
    require(catalog["schema_version"] == "sre.fault-catalog/v1"
            and type(catalog["target_count"]) is int and catalog["target_count"] == 17
            and type(catalog["cases"]) is list and len(catalog["cases"]) == catalog["target_count"],
            "invalid catalog version or target size")
    native = read(CLI).decode("utf-8")
    dataset_bytes = {kind: read(path) for kind, path in DATASETS.items()}
    # A single admission check catches duplicate IDs, family-split leakage and
    # exact normalized observation leakage even across the two separate files.
    combined = b"\n".join(data.rstrip(b"\n") for data in dataset_bytes.values()) + b"\n"
    load_episodes_bytes(combined)
    datasets = {kind: load_episodes_bytes(data) for kind, data in dataset_bytes.items()}
    holdout = datasets["paired_holdout"]
    training = datasets["synthetic_train"]
    require(all(e.split == "test" for e in holdout), "paired holdout must be test-only")
    seen = set()
    assigned = set()
    covered_episodes = set()
    rows = []
    counts = Counter({level: 0 for level in COVERAGE})
    for record in catalog["cases"]:
        row = fields(record, ("id", "title", "mechanism", "coverage", "lab", "dataset", "next_gate"))
        case = identifier(row["id"])
        require(case not in seen, "duplicate case")
        seen.add(case)
        for key in ("title", "mechanism", "next_gate"):
            text(row[key])
        level = row["coverage"]
        require(level in COVERAGE, "invalid coverage")
        counts[level] += 1
        episodes = []
        if level in ("oracle_lab", "signal_lab"):
            # A lab case can retain independently labelled synthetic Episodes.
            # The dataset kind/split checks below are unchanged; source presence
            # does not upgrade either dataset to observed fault evidence.
            require(row["dataset"] is None or (type(row["dataset"]) is dict and
                    row["dataset"].get("kind") in DATASETS), "lab dataset must remain explicitly synthetic")
            lab = row["lab"]
            base_keys = {"workflow", "scripts", "markers", "native_commands", "recovery_scope"}
            require(type(lab) is dict and set(lab) in (base_keys, base_keys | {"independent_evaluator", "fixture"},
                    base_keys | {"independent_evaluator", "fixture", "lifecycle_scenario"},
                    base_keys | {"python_entrypoint", "support_files"},
                    base_keys | {"python_entrypoint", "support_files", "python_replay"}),
                    "unexpected lab fields")
            workflow = text(lab["workflow"])
            require(workflow.startswith(".github/workflows/") and workflow.endswith(".yml"),
                    "invalid lab workflow")
            workflow_text = read(workflow).decode("utf-8")
            scripts = string_list(lab["scripts"])
            script_texts = []
            for script in scripts:
                require(script.startswith("demo/") and script.endswith(".sh"), "invalid lab script")
                require(re.search(r"^\s*run:\s*bash\s+" + re.escape(script) + r"\s*$",
                                  workflow_text, re.MULTILINE) is not None,
                        "workflow does not invoke referenced lab")
                script_texts.append(read(script).decode("utf-8"))
            for marker in string_list(lab["markers"]):
                require(any(marker in content for content in script_texts), "missing lab case marker")
            python_commands = set()
            if "python_entrypoint" in lab:
                read("scripts/audit_python_lab.py")
                replay_entry = text(lab["python_replay"]) if "python_replay" in lab else None
                python_commands = python_lab_commands(text(lab["python_entrypoint"]),
                    string_list(lab["support_files"]), script_texts, read,
                    replay_entry=replay_entry, workflow=workflow_text)
            lifecycle_commands = set()
            if "lifecycle_scenario" in lab:
                scenario = identifier(lab["lifecycle_scenario"])
                evaluator = text(lab["independent_evaluator"])
                evaluator_source = read(evaluator).decode("utf-8")
                require(re.search(r"^\s*POD_LIFECYCLE_SCENARIO:\s*" + re.escape(scenario) + r"\s*$",
                                  workflow_text, re.MULTILINE) is not None
                        and re.search(r"^\s*python3\s+" + re.escape(evaluator) + r"\s+verify\s+--scenario\s+"
                                      + re.escape(scenario) + r"(?:\s|$)", workflow_text, re.MULTILINE) is not None
                        and any(re.search(r"^\s*" + re.escape(scenario) + r"\)\s*$", script, re.MULTILINE)
                                for script in script_texts), "missing lifecycle scenario invocation or replay")
                # The native verifier is invoked indirectly by this Python Oracle,
                # not by an inert shell comment naming a native command.
                try:
                    evaluator_ast = ast.parse(evaluator_source)
                except SyntaxError as exc:
                    raise ValueError("invalid lifecycle evaluator source") from exc
                require(any(isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                            and isinstance(node.func.value, ast.Name) and node.func.value.id == "subprocess"
                            and node.func.attr == "run" and node.args and isinstance(node.args[0], ast.List)
                            and len(node.args[0].elts) >= 2
                            and ast.dump(node.args[0].elts[0]) == ast.dump(ast.parse("str(native)", mode="eval").body)
                            and isinstance(node.args[0].elts[1], ast.Constant)
                            and node.args[0].elts[1].value == "verify-pod-report"
                            for node in ast.walk(evaluator_ast)), "missing lifecycle native verify call")
                lifecycle_commands.add("verify-pod-report")
            commands = string_list(lab["native_commands"])
            if "lifecycle_scenario" in lab:
                require({"capture-pod", "replay-pod", "verify-pod-report"} <= set(commands),
                        "incomplete lifecycle native command inventory")
            for command in commands:
                identifier(command)
                require(f'if args[0] == "{command}"' in native and
                        (command in python_commands if "python_entrypoint" in lab else
                         (command in lifecycle_commands or any(command in content for content in script_texts))),
                        "missing registered or invoked native command")
            external_evaluator = "python_replay" in lab
            if external_evaluator:
                require({"replay-pod", "replay-events"} <= set(commands),
                        "independent replay must declare native replay commands")
            if "independent_evaluator" in lab:
                evaluator, fixture = text(lab["independent_evaluator"]), text(lab["fixture"])
                require(evaluator.startswith("demo/") and evaluator.endswith(".py")
                        and fixture.startswith("demo/") and fixture.endswith(".yaml")
                        and any(evaluator in content and fixture in content for content in script_texts),
                        "missing independent evaluator or fixture invocation")
                evaluator_text = read(evaluator).decode("utf-8")
                read(fixture)
                require("def review(" in evaluator_text and "verify-pod-report" in evaluator_text,
                        "missing independent replay entrypoint")
                external_evaluator = True
            if level == "oracle_lab":
                require((external_evaluator or any(cmd.startswith("evaluate-") for cmd in commands))
                        and lab["recovery_scope"] in ("before_during_after", "paired_healthy_control_only"),
                        "oracle lab must declare its evaluator and scope")
            else:
                require(not external_evaluator and not any(cmd.startswith("evaluate-") for cmd in commands)
                        and lab["recovery_scope"] == "none", "signal-only lab cannot claim recovery")
        elif level == "synthetic":
            require(row["lab"] is None and row["dataset"] is not None, "synthetic case needs only a dataset")
        else:
            require(row["lab"] is None and row["dataset"] is None, "planned case cannot claim implementation")
        if row["dataset"] is not None:
            ref = fields(row["dataset"], ("kind", "family"))
            kind, family = ref["kind"], identifier(ref["family"])
            require(kind in datasets and (kind, family) not in assigned, "invalid or duplicate dataset family")
            assigned.add((kind, family))
            group = [ep for ep in datasets[kind] if ep.fault_family == family]
            if kind == "paired_holdout":
                require(len(group) == 2 and sum(e.oracle.answerable for e in group) == 1
                        and group[0].alert == group[1].alert
                        and group[0].observations != group[1].observations, "invalid paired holdout")
            else:
                require(bool(group) and all(ep.split == "train" and ep.oracle.answerable for ep in group),
                        "invalid synthetic training family")
            episodes = sorted(ep.episode_id for ep in group)
            covered_episodes.update(episodes)
        rows.append({**row, "episode_ids": episodes, "live_acceptance": "NOT_ASSESSED"})
    require(all(ep.episode_id in covered_episodes for ep in holdout), "uncatalogued paired holdout")
    require(all(ep.episode_id in covered_episodes for ep in training if ep.split == "train"),
            "uncatalogued synthetic training family")
    controls = sorted(ep.episode_id for ep in training if ep.episode_id not in covered_episodes)
    require(all(ep.split == "test" and not ep.oracle.answerable for ep in training
                if ep.episode_id in controls), "unassigned episodes must be abstention controls")
    return {
        "schema_version": "sre.fault-catalog-audit/v1",
        "target_count": catalog["target_count"],
        "coverage_counts": dict(counts),
        "synthetic_holdout_episodes": len(holdout),
        "synthetic_training_episodes": sum(ep.split == "train" for ep in training),
        "unassigned_control_episodes": controls,
        "cases": rows,
        "source_sha256": {rel: hashlib.sha256(raw).hexdigest() for rel, raw in sorted(sources.items())},
        "live_acceptance": "NOT_ASSESSED",
        "live_verified_case_count": None,
        "model_training_verified": False,
        "execution_authorized": False,
        "production_eligible": False,
    }


def exact_tree(repo, expected):
    require(re.fullmatch(r"[a-f0-9]{40}", expected) is not None, "invalid expected Git SHA")
    def git(*args):
        return subprocess.check_output(["git", "-C", str(repo), *args], text=True, timeout=15).strip()
    require(git("rev-parse", "HEAD") == expected and not git("status", "--porcelain", "--untracked-files=normal"),
            "expected exact clean Git checkout required")


def markdown(report):
    counts = report["coverage_counts"]
    lines = ["# SRE fault catalog — source inventory", ""]
    if "git_sha" in report:
        lines += [f"Exact checkout: `{report['git_sha']}`.", ""]
    lines += [f"Target: {report['target_count']} distinct cases; live acceptance: {report['live_acceptance']}.",
             "Source markers, synthetic labels and existing harnesses are NOT evidence of live fault recovery.",
             "", ", ".join(f"{key}: {value}" for key, value in counts.items()), "",
             "| Case | Coverage | Next independent gate |", "|---|---|---|"]
    for row in report["cases"]:
        lines.append(f"| {row['id']} | {row['coverage']} | {row['next_gate'].replace('|', '/')} |")
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--format", choices=("json", "markdown"), default="json")
    parser.add_argument("--expected-sha", help="require exact clean producer checkout")
    args = parser.parse_args()
    try:
        if args.expected_sha:
            exact_tree(args.repo, args.expected_sha)
        report = audit(args.repo)
        if args.expected_sha:
            exact_tree(args.repo, args.expected_sha)
            report["git_sha"] = args.expected_sha
        print(json.dumps(report, indent=2, sort_keys=True) if args.format == "json"
              else markdown(report), end="\n" if args.format == "json" else "")
        return 0
    except (ValueError, OSError, KeyError, TypeError, RecursionError, subprocess.SubprocessError) as exc:
        print("UNKNOWN: fault catalog source inventory rejected: " + str(exc), file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.exit(main())
