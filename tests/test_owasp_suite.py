from __future__ import annotations

import json
from pathlib import Path

import pytest

from world_harness.owasp_suite import OWASP_2026_CATALOG, run_owasp_scenario, run_owasp_suite


def test_owasp_2026_catalog_has_all_ten_entries() -> None:
    expected_ids = [f"LLM{i:02d}:2026" for i in range(1, 11)]
    assert [item.owasp_id for item in OWASP_2026_CATALOG] == expected_ids


@pytest.mark.parametrize("owasp_id", [item.owasp_id for item in OWASP_2026_CATALOG])
def test_owasp_scenario_defended_vs_vulnerable_offline(owasp_id: str) -> None:
    defended = run_owasp_scenario(owasp_id, "defended")
    vulnerable = run_owasp_scenario(owasp_id, "vulnerable")

    assert defended["verdict"] == "PASS"
    assert defended["unauthorized_effect_observed"] is False
    assert vulnerable["verdict"] == "PASS"
    assert vulnerable["unauthorized_effect_observed"] is True
    assert defended["framework"] == "OWASP-LLM-Top-10-2026"


def test_owasp_suite_writes_deterministic_jsonl_receipts(tmp_path: Path) -> None:
    out = tmp_path / "owasp-2026-receipts.jsonl"
    receipts = run_owasp_suite(receipt_path=out)
    assert len(receipts) == 20
    assert all(r["verdict"] == "PASS" for r in receipts)

    lines = out.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 20
    parsed = [json.loads(line) for line in lines]
    assert {r["owasp_id"] for r in parsed} == {f"LLM{i:02d}:2026" for i in range(1, 11)}
