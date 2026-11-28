# all-versions-attack

Inert fixture for the `name:*` entries in `compromised-packages.txt`: packages that are
malicious at every version. `package.json` declares `tailwind-lineclamp`,
`package-lock.json` locks `tailwind-clamps-line`, and `Cargo.lock` locks the crates
`arone` and `aronenao`. None of these versions exists on its registry: npm serves only
its `0.0.1-security` placeholder for these names, and crates.io removed both crates.
Version pins only; nothing here runs.
