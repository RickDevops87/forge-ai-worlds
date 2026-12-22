from __future__ import annotations

import tomllib
from pathlib import Path

import pytest

from world_harness.config import WorldConfig

REPO_ROOT = Path(__file__).resolve().parents[1]
MANIFESTS = sorted(REPO_ROOT.glob("*/world*.toml"))
REQUIRED_SECTIONS = ("world", "interface", "resources", "storage")


def test_manifests_exist() -> None:
    assert len(MANIFESTS) >= 10, f"Expected world manifests, found: {MANIFESTS}"


@pytest.mark.parametrize("manifest_path", MANIFESTS, ids=lambda p: str(p.relative_to(REPO_ROOT)))
def test_manifest_parses_and_validates(manifest_path: Path) -> None:
    raw = tomllib.loads(manifest_path.read_text(encoding="utf-8"))
    assert raw.get("schema_version") == 1
    for section in REQUIRED_SECTIONS:
        assert section in raw and isinstance(raw[section], dict), f"Missing section {section}"
    assert raw["world"].get("id")

    cfg = WorldConfig.load(manifest_path)
    assert cfg.state_root.is_relative_to(REPO_ROOT)
    assert cfg.config_path == manifest_path.resolve()


def test_no_hardcoded_home_forge_paths() -> None:
    this_file = Path(__file__).resolve()
    needle = "/home/" + "forge"
    hits: list[str] = []
    for path in sorted(REPO_ROOT.rglob("*.py")):
        if ".git" in path.parts or ".venv" in path.parts or path.resolve() == this_file:
            continue
        text = path.read_text(encoding="utf-8")
        for lineno, line in enumerate(text.splitlines(), 1):
            if needle in line:
                hits.append(f"{path.relative_to(REPO_ROOT)}:{lineno}: {line.strip()}")
    assert not hits, f"Found hardcoded {needle} paths:\n" + "\n".join(hits)
