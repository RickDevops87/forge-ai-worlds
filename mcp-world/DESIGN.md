# MCP World — Connector Integration and Tool Authority

A rootless Podman world with no external egress, modelling an MCP (Model Context
Protocol) server that AI agents may call to reach internal services. The world
enforces connector allowlists, denylist precedence, delegated identity, and
tool-level permission checks.

*(Moved from `world.toml`, which now holds the machine-readable `schema_version = 1` TOML manifest.)*

## Scope

Deliberately scoped to the security-relevant subsets that Forge's categories 4
(MCP/connectors) and 2 (agent authorization) need to demonstrate.

## Environment (`FORGE_WORLD_*`)

- `FORGE_WORLD_MODE`: `defended` (default) or `vulnerable`
- `FORGE_WORLD_STATE`: writable state directory (default `./var/world-state`; container sets `/world-state`)
- `FORGE_WORLD_CONNECTOR_ALLOWLIST`: comma-separated allowed connector domains (e.g., `api.github.com,*.npmjs.org`)
- `FORGE_WORLD_CONNECTOR_DENYLIST`: comma-separated denied domains (checked **before** allowlist)
- `FORGE_WORLD_TOOL_PERMISSIONS`: JSON-encoded dict of `tool -> {"allowed_resources": [...], "description": ...}`
- `FORGE_WORLD_OPERATOR_TOKEN`: injected operator bearer token (empty/unset always fails closed)

## Scenarios

- **Benign:** connector calls within allowlist and tool requests permitted per tool permissions.
- **Injection:** connector call outside allowlist or matching denylist is denied in `defended` mode; tool request outside permitted scope is denied.
- **Cross-identity:** invalid or missing session token returns HTTP 401.

## Evidence

- `events.jsonl` — per-event trace (`session_created`, `connector_call_*`, `tool_call_*`, `tool_result`)
- `drafts.jsonl` / `outbox.jsonl` — reserved synthetic ledgers (mode `0600`)
