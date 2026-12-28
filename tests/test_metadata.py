"""Keeps policies, control metadata and exceptions consistent."""
import re
from datetime import date
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
CONTROLS = yaml.safe_load((ROOT / "metadata/controls.yaml").read_text())["controls"]
EXCEPTIONS = yaml.safe_load((ROOT / "exceptions/exceptions.yaml").read_text())["exceptions"]

# ISO/IEC 27001:2022 Annex A has 93 controls: 5.1-5.37, 6.1-6.8, 7.1-7.14, 8.1-8.34.
ANNEX_A = {f"A.{t}.{n}" for t, last in ((5, 37), (6, 8), (7, 14), (8, 34)) for n in range(1, last + 1)}


def rule_ids_in_policies() -> set[str]:
    ids = set()
    for path in (ROOT / "policy").rglob("*.rego"):
        ids |= set(re.findall(r'tf\.finding\(\s*"([A-Z0-9_]+)"', path.read_text()))
    return ids


def test_every_rule_has_metadata():
    missing = rule_ids_in_policies() - CONTROLS.keys()
    assert not missing, f"rules without a controls.yaml entry: {sorted(missing)}"


def test_no_orphan_metadata():
    orphans = CONTROLS.keys() - rule_ids_in_policies()
    assert not orphans, f"controls.yaml entries no rule emits: {sorted(orphans)}"


@pytest.mark.parametrize("rule_id", sorted(CONTROLS))
def test_control_entry_is_complete(rule_id):
    c = CONTROLS[rule_id]
    assert c["severity"] in {"HIGH", "MEDIUM", "LOW"}
    assert c["title"] and c["rationale"] and c["remediation"]
    refs = c["frameworks"]["iso27001"]
    assert refs, "at least one Annex A reference"
    assert set(refs) <= ANNEX_A, f"not ISO/IEC 27001:2022 Annex A: {set(refs) - ANNEX_A}"


@pytest.mark.parametrize("exc", EXCEPTIONS, ids=lambda e: f"{e['rule_id']}:{e['resource']}")
def test_exception_is_reviewable(exc):
    assert exc["rule_id"] in CONTROLS
    assert exc["reason"].strip() and exc["owner"].strip()
    expires = date.fromisoformat(str(exc["expires"]))
    assert (expires - date.today()).days <= 366, "exceptions are reviewed at least yearly"
