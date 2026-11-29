# all-versions-attack

Inert fixture for the `name:*` entries in `compromised-packages.txt`: packages that are
malicious at every version. `package.json` declares `tailwind-lineclamp`,
`package-lock.json` locks `tailwind-clamps-line`, and `Cargo.lock` locks the crates
`arone` and `aronenao`. Each other format has its own subdirectory, so a finding names
the file it came from: `yarn/yarn.lock` (`tailwind-lines-clamps`), `pnpm/pnpm-lock.yaml`
(`tailwind-lineclamp`), `bun/bun.lock` (`tailwind-clamps-line`) and
`cargo-manifest/Cargo.toml` (`aronenao`).

`package-lock.json` also holds nested copies under `node_modules/fixture-parent/node_modules/`:
`tailwind-lines-clamps` (all versions) and `@ethersphere/bee-js@13.3.0` (an exact entry),
so a transitive copy is matched by its own name, not by its parent's path.

None of these versions exists on its registry: npm serves only its `0.0.1-security`
placeholder for the tailwind names and returns 404 for `@ethersphere/bee-js@13.3.0`, and
crates.io removed both crates. Version pins only; nothing here runs.
