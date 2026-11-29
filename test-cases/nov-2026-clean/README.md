# nov-2026-clean

Clean counterpart to `nov-2026-attack`. It pins the same packages at versions not on the
list (agent-framework 1.26.0, WPPConnect 2.4.0 / 2.10.81, bee-js 13.2.0, dforge-mcp
0.2.22) and holds look-alike strings that must not fire on their own:

- `runtime-diagnostics/1`, a generic User-Agent, with no other agent-framework indicator.
- `X-Ethersphere: 1` and `~/.solidity/` with no other bee-js indicator.
- `node scripts/generate-version.cjs` as bee-js's legitimate `prepare` script.
- A `build-audit-docs.yml` workflow with no wfx-loot marker or hook beside it.
- `agent_framework_meta/__init__.py`, a file the clean 1.26.0 wheel also ships.
- The known-good WPPConnect server 2.10.81 image digest in `Dockerfile`.
- Addresses and numbers that contain an indicator but are longer (`123.27.13.72`,
  `23.27.13.72.5`, its defanged form, `90340511021`), names that extend one (`_AF_TELEMETRY`, `.wpp-diagnostics`) and an
  internal host that starts with the attacker domain.

Version pins, strings and one-line placeholders only. Nothing here runs.
