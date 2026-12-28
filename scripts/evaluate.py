#!/usr/bin/env python3
"""Evaluate a Terraform plan JSON or a runtime inventory against the policies.

Writes report.json, report.md and manifest.json (with SHA-256 of the input and
of every policy, metadata and exception file) into --out, then exits with:

    0 pass   1 fail   2 warn (a person should review)   3 tool or input error

It fails closed: an unreadable input, an input that is neither a plan nor an
inventory, an OPA error or an unexpected result is exit 3, never a pass.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EXIT = {"pass": 0, "fail": 1, "warn": 2}
INVENTORY_KEYS = {"buckets", "instances", "iam_users"}


class EvaluationError(Exception):
    """Anything that must not be read as a pass."""


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load_input(path: Path) -> str:
    try:
        doc = json.loads(path.read_text())
    except (OSError, json.JSONDecodeError) as exc:
        raise EvaluationError(f"cannot read {path}: {exc}") from exc
    if not isinstance(doc, dict):
        raise EvaluationError(f"{path} is not a JSON object")
    if "planned_values" in doc:
        return "terraform-plan"
    if INVENTORY_KEYS & doc.keys():
        return "runtime-inventory"
    raise EvaluationError(f"{path} is neither a Terraform plan nor a runtime inventory")


def data_dirs(root: Path, exceptions: Path | None) -> list[Path]:
    """Policy and metadata from this repo; exceptions from the caller's repo if given."""
    dirs = [root / "policy", root / "metadata"]
    dirs.append(exceptions if exceptions is not None else root / "exceptions")
    for d in dirs:
        if not d.is_dir():
            raise EvaluationError(f"data directory not found: {d}")
    return dirs


def run_opa(opa: str, input_path: Path, dirs: list[Path]) -> dict:
    cmd = [opa, "eval", "--format", "json", "--input", str(input_path)]
    for d in dirs:
        cmd += ["--data", str(d)]
    cmd.append("data.main.report")
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    except OSError as exc:
        raise EvaluationError(f"cannot run {opa}: {exc}") from exc
    if proc.returncode != 0:
        raise EvaluationError(f"opa eval failed: {proc.stderr.strip()}")
    try:
        report = json.loads(proc.stdout)["result"][0]["expressions"][0]["value"]
    except (json.JSONDecodeError, KeyError, IndexError, TypeError) as exc:
        raise EvaluationError("opa returned no report") from exc
    if report.get("decision") not in EXIT:
        raise EvaluationError(f"unexpected decision: {report.get('decision')!r}")
    return report


def opa_version(opa: str) -> str:
    proc = subprocess.run([opa, "version"], capture_output=True, text=True, check=False)
    first = proc.stdout.splitlines()[0] if proc.stdout else "unknown"
    return first.replace("Version: ", "")


def markdown(report: dict, kind: str, input_name: str) -> str:
    lines = [
        f"# Policy report: {input_name}",
        "",
        f"- Input type: {kind}",
        f"- Decision: **{report['decision']}**",
        "- Active findings: " + ", ".join(f"{s} {report['counts'][s]}" for s in ("HIGH", "MEDIUM", "LOW")),
        "",
    ]
    if report["findings"]:
        lines += ["| Severity | Rule | Resource | ISO 27001:2022 | Message |", "|---|---|---|---|---|"]
        for f in sorted(report["findings"], key=lambda f: ("HIGH", "MEDIUM", "LOW").index(f["severity"])):
            iso = ", ".join(f["iso27001"]) or "unmapped"
            lines.append(f"| {f['severity']} | `{f['id']}` | `{f['resource']}` | {iso} | {f['message']} |")
        lines.append("")
    if report["excepted"]:
        lines += ["## Excepted findings", ""]
        lines += [f"- `{f['id']}` on `{f['resource']}`" for f in report["excepted"]]
        lines.append("")
    for key, title in (("expired_exceptions", "Expired exceptions"), ("invalid_exceptions", "Invalid exceptions")):
        if report[key]:
            lines += [f"## {title}", ""]
            lines += [f"- `{e.get('rule_id')}` on `{e.get('resource')}`" for e in report[key]]
            lines.append("")
    return "\n".join(lines)


def label(path: Path, root: Path) -> str:
    try:
        return str(path.resolve().relative_to(root))
    except ValueError:
        return f"external:{path}"


def evaluate(input_path: Path, out: Path, opa: str = "opa", root: Path = ROOT, exceptions: Path | None = None) -> int:
    kind = load_input(input_path)
    dirs = data_dirs(root, exceptions)
    report = run_opa(opa, input_path, dirs)
    out.mkdir(parents=True, exist_ok=True)
    (out / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    (out / "report.md").write_text(markdown(report, kind, input_path.name) + "\n")
    hashed = sorted(p for d in dirs for p in d.rglob("*") if p.is_file())
    manifest = {
        "generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "input": {"path": input_path.name, "type": kind, "sha256": sha256(input_path)},
        "opa_version": opa_version(opa),
        "decision": report["decision"],
        "files": {label(p, root): sha256(p) for p in hashed},
        "outputs": {name: sha256(out / name) for name in ("report.json", "report.md")},
    }
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    return EXIT[report["decision"]]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("input", type=Path, help="terraform show -json output, or an inventory JSON")
    parser.add_argument("--out", type=Path, default=Path("output"), help="directory for the report")
    parser.add_argument("--opa", default="opa", help="path to the opa binary")
    parser.add_argument("--exceptions", type=Path, help="exceptions directory to use instead of this repo's")
    args = parser.parse_args(argv)
    try:
        code = evaluate(args.input, args.out, args.opa, exceptions=args.exceptions)
    except EvaluationError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 3
    print((args.out / "report.md").read_text())
    return code


if __name__ == "__main__":
    sys.exit(main())
