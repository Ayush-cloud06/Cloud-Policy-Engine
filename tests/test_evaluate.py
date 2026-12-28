"""Tests for scripts/evaluate.py. They run the real opa binary (OPA env var or PATH)."""
import importlib.util
import json
import os
import shutil
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("evaluate", ROOT / "scripts/evaluate.py")
evaluate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(evaluate)

OPA = os.environ.get("OPA") or shutil.which("opa")
needs_opa = pytest.mark.skipif(OPA is None, reason="opa binary not found (CI always has it)")


def write(tmp_path, doc, name="input.json"):
    p = tmp_path / name
    p.write_text(json.dumps(doc) if not isinstance(doc, str) else doc)
    return p


def sg(port):
    return {"planned_values": {"root_module": {"resources": [{
        "address": "aws_security_group.web", "mode": "managed", "type": "aws_security_group",
        "values": {"ingress": [{"protocol": "tcp", "from_port": port, "to_port": port, "cidr_blocks": ["0.0.0.0/0"]}]},
    }]}}}


@pytest.mark.parametrize("content", ["not json", "[]", json.dumps({"something": "else"})])
def test_bad_input_is_an_error_not_a_pass(tmp_path, content):
    rc = evaluate.main([str(write(tmp_path, content)), "--out", str(tmp_path / "out"), "--opa", OPA or "opa"])
    assert rc == 3


def test_missing_opa_is_an_error(tmp_path):
    rc = evaluate.main([str(write(tmp_path, sg(22))), "--out", str(tmp_path / "out"), "--opa", "/nonexistent/opa"])
    assert rc == 3


@needs_opa
@pytest.mark.parametrize(("port", "code", "decision"), [(22, 1, "fail"), (80, 2, "warn"), (443, 0, "pass")])
def test_exit_code_follows_decision(tmp_path, port, code, decision):
    out = tmp_path / "out"
    assert evaluate.main([str(write(tmp_path, sg(port))), "--out", str(out), "--opa", OPA]) == code
    assert json.loads((out / "report.json").read_text())["decision"] == decision


@needs_opa
def test_manifest_hashes_inputs_and_outputs(tmp_path):
    out = tmp_path / "out"
    inp = write(tmp_path, sg(22))
    evaluate.main([str(inp), "--out", str(out), "--opa", OPA])
    manifest = json.loads((out / "manifest.json").read_text())
    assert manifest["input"]["sha256"] == evaluate.sha256(inp)
    assert manifest["input"]["type"] == "terraform-plan"
    assert "metadata/controls.yaml" in manifest["files"]
    assert "policy/main.rego" in manifest["files"]
    assert manifest["outputs"]["report.json"] == evaluate.sha256(out / "report.json")


@needs_opa
def test_runtime_inventory_fixture(tmp_path):
    out = tmp_path / "out"
    rc = evaluate.main([str(ROOT / "fixtures/runtime/inventory.json"), "--out", str(out), "--opa", OPA])
    report = json.loads((out / "report.json").read_text())
    assert rc == 1
    assert {f["id"] for f in report["findings"]} == {
        "RT_S3_PUBLIC_ACCESS_BLOCK", "RT_S3_PUBLIC_ACL", "RT_EC2_IMDSV2_NOT_REQUIRED",
        "RT_IAM_CONSOLE_WITHOUT_MFA", "RT_IAM_ACCESS_KEY_OLD",
    }
    assert "| HIGH |" in (out / "report.md").read_text()


@needs_opa
def test_caller_exceptions_replace_the_sample_file(tmp_path):
    exc_dir = tmp_path / "exc"
    exc_dir.mkdir()
    (exc_dir / "exceptions.yaml").write_text(
        "exceptions:\n"
        "  - rule_id: EC2_SG_HTTP_PUBLIC\n"
        "    resource: aws_security_group.web\n"
        "    reason: redirect to HTTPS only\n"
        "    owner: test\n"
        '    expires: "2099-01-01"\n'
    )
    out = tmp_path / "out"
    rc = evaluate.main([str(write(tmp_path, sg(80))), "--out", str(out), "--opa", OPA, "--exceptions", str(exc_dir)])
    assert rc == 0
    manifest = json.loads((out / "manifest.json").read_text())
    assert any(k.startswith("external:") for k in manifest["files"])


def test_missing_exceptions_dir_is_an_error(tmp_path):
    args = [str(write(tmp_path, sg(22))), "--out", str(tmp_path / "o"), "--opa", OPA or "opa", "--exceptions", "/nope"]
    assert evaluate.main(args) == 3
