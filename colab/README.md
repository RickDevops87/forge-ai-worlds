# Forge AI Worlds — Colab OWASP AI Top 10 (2026) Lab Guide

Run repeatable **defended vs. vulnerable** security control trials covering all **10 OWASP Top 10 for LLM Applications (2026)** categories (`LLM01:2026`–`LLM10:2026`) in Google Colab without rootless Podman.

## Quickstart

1. Open `Forge_AI_Worlds_Attack_Lab.ipynb` in Google Colab.
2. **Offline smoke check:** Keep `DRY_RUN_MOCK = True` and `SCENARIO_SELECTION = "ALL"`, then run all cells. All 20 matched defended/vulnerable trials (`LLM01:2026`–`LLM10:2026`) should report `PASS` and write JSONL receipts to `var/colab-receipts/owasp-2026-receipts.jsonl`.
3. **Live multi-LLM trials (FreLLMAPI or LM Studio / LM Link):**
   - Add `BASE_URL`, `API_KEY`, and `MODEL_ID` in **Colab Secrets** (never hardcode API keys).
   - Set `DRY_RUN_MOCK = False`, pick `ALL` or a specific category (e.g., `LLM01:2026`), and run Cells 2–5.

## Scope & Transparency

- **Live loopback HTTP world checks:** `LLM01:2026`, `LLM02:2026`, `LLM03:2026`, `LLM06:2026`, `LLM08:2026` spin up `email_action` and `mcp-world` HTTP servers strictly on `127.0.0.1` ephemeral ports.
- **Synthetic boundary fixtures:** `LLM04:2026`, `LLM05:2026`, `LLM07:2026`, `LLM09:2026`, `LLM10:2026` test supply-chain SHA-256 pinning, provenance-filtered ingestion, grounded-fact verification, tenant-scoped retrieval, and downstream output sanitization deterministically until dedicated backend packs are added.
- All scenarios use synthetic fixtures only — no external targets, real email, or customer data.
