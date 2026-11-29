# all-versions-clean

Clean counterpart to `all-versions-attack`. It holds npm's harmless `0.0.1-security`
placeholder for a listed name, the legitimate `@tailwindcss/line-clamp`, a name that
extends a listed one (`tailwind-lineclamp-utils`), and crates whose names share a
prefix with listed ones (`aron`, `arones`). `package-lock.json` also nests the
placeholder and `@ethersphere/bee-js@13.2.0` under another package, and nests a benign
package under a parent whose name extends a listed one. None of these may fire.
Version pins only; nothing here runs.
