# nov-2026-attack

Inert fixture for the November 2026 incidents added in 3.23.0: agent-framework
1.26.1/1.26.2 (PyPI), WPPConnect, @ethersphere/bee-js 13.3.0, PolinRider and the
AccuraSoftHire packages, the wfx-loot CI stealer and @dforge-core/dforge-mcp. It
holds version pins, strings and one-line placeholder files only. Nothing here runs.

- `agent_framework-1.26.1-py3-none-any.whl` and `fake-env/site-packages/agent_framework_meta.pth`
  are placeholders, not real files. Their hashes are test entries in `MALICIOUS_HASHLIST`,
  used to prove those names get collected and hashed. The real hashes are listed too.
- `.github/workflows/build-audit-a1b2c3.yml` holds comments only. It has no trigger and no
  steps, so nothing can run it.
- `package.json`'s `postinstall` points at `.ci-a1b2c3.sh`, and
  `vendored-bee-js/package.json`'s at `scripts/generate-version.cjs`. Neither file exists
  in this fixture.
- `Dockerfile` and `docker-compose.yml` reference the WPPConnect server 2.10.82 and 2.10.83
  image digests as text. Docker Hub returns 404 for both tags; do not build or pull them.
- Every npm and PyPI pin here returns 404 from its registry. The Go module versions in
  `go.mod` are still served by proxy.golang.org: the wfx-loot payload was only in each
  repository's workflow file, never in the Go code, so the module itself is not the
  payload. They are kept because no other pin exercises the Go match for this incident.
