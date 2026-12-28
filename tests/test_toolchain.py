"""CI must use exactly the versions pinned in toolchain.versions."""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def pins() -> dict[str, str]:
    lines = (ROOT / "toolchain.versions").read_text().splitlines()
    return dict(line.split("=", 1) for line in lines if line and not line.startswith("#"))


def test_workflow_env_matches_toolchain():
    workflow = (ROOT / ".github/workflows/ci.yml").read_text()
    for key, value in pins().items():
        assert re.search(rf'^\s+{key}: "{re.escape(value)}"$', workflow, re.M), f"{key} differs from toolchain.versions"


def test_third_party_actions_are_pinned_to_commits():
    for path in (ROOT / ".github").rglob("*.yml"):
        for ref in re.findall(r"uses:\s*([^\s#]+)", path.read_text()):
            if ref.startswith("./"):
                continue
            pinned = re.fullmatch(r"[\w.-]+/[\w.-]+@[0-9a-f]{40}", ref)
            assert pinned, f"{path.name}: {ref} is not pinned to a commit SHA"
