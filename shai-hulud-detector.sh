#!/usr/bin/env bash

# Shai-Hulud NPM Supply Chain Attack Detection Script
# Detects indicators of compromise from supply chain attacks between
# September 2025 and February 2026
# Includes detection for "Shai-Hulud: The Second Coming" (fake Bun runtime attack)
# Usage: ./shai-hulud-detector.sh <directory_to_scan>
#
# Requires: Bash 5.0+

# Require Bash 5.0+ for associative arrays, mapfile, and modern features
if [[ -z "${BASH_VERSINFO[0]}" ]] || [[ "${BASH_VERSINFO[0]}" -lt 5 ]]; then
    echo "ERROR: Shai-Hulud Detector requires Bash 5.0 or newer."
    echo "You appear to be running: ${BASH_VERSION:-unknown}."
    echo
    echo "macOS:   brew install bash && run with:  /opt/homebrew/bin/bash $0 ..."
    echo "Linux:   install a current bash via your package manager (bash 5.x is standard on modern distros)."
    exit 1
fi

set -eo pipefail

# Script directory for locating companion files (compromised-packages.txt)
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Function: plain_output_filter
# Purpose: Strip colour codes and report icons from a text stream (--plain / NO_COLOR)
# Args: None (stdin to stdout)
# Modifies: None
# Returns: Filtered text. Removes ANSI escape sequences (colours, erase-line), the
#          literal "\033[...m" text some error messages print, and each report icon
#          together with its emoji variation selector and the spaces after it, so
#          "🚨 HIGH RISK:" becomes "HIGH RISK:". Everything else passes unchanged.
#          LC_ALL=C makes awk match the icons byte for byte on any locale. awk, not
#          sed, so each line is flushed as it arrives: sed block-buffers into a file
#          or pipe, which would hold a CI log back and lose the tail if the job is
#          killed.
plain_output_filter() {
    LC_ALL=C awk '{
        gsub(/\033\[[0-9;?]*[A-Za-z]/, "")
        gsub(/\\033\[[0-9;]*m/, "")
        gsub(/(🚨|⚠|✅|ℹ|📋|🟡|🔴|🛑|📦|📄|📁|⏭|🎉|❌)(️)? */, "")
        print
        fflush()
    }'
}

# Plain output: --plain, or NO_COLOR set to any non-empty value (https://no-color.org).
# Rather than give every report line a plain variant, the script re-runs itself once
# with stdout and stderr each piped through plain_output_filter. Both streams are real
# pipelines, not process substitutions, so all filtered output has been written when
# this process exits, and pipefail passes the scan's exit code (0/1/2/3) through
# unchanged. _SHAI_HULUD_PLAIN marks the filtered run, so it does not re-run again;
# --bulk per-project scans inherit it and their console logs are filtered by the parent.
# Re-running needs the script as a file: when it is read from stdin (curl | bash,
# bash -s) there is nothing to re-run, so output stays as normal rather than the scan
# failing. A global NO_COLOR is honoured silently where possible; an explicit --plain
# that cannot be honoured says so.
_plain_requested=false
_plain_explicit=false
[[ -n "${NO_COLOR:-}" ]] && _plain_requested=true
for _plain_arg in "$@"; do
    [[ "$_plain_arg" == "--plain" ]] && _plain_requested=true && _plain_explicit=true
done
if [[ "$_plain_requested" == "true" && -z "${_SHAI_HULUD_PLAIN:-}" && ! -f "${BASH_SOURCE[0]:-}" ]]; then
    _plain_requested=false
    [[ "$_plain_explicit" == "true" ]] && \
        echo "Warning: --plain needs the script run from a file; output is not filtered." >&2
fi
if [[ "$_plain_requested" == "true" && -z "${_SHAI_HULUD_PLAIN:-}" ]]; then
    export _SHAI_HULUD_PLAIN=1
    _plain_rc=0
    { { "${BASH:-bash}" "${BASH_SOURCE[0]}" "$@" 3>&- | plain_output_filter; } 3>&1 1>&2 2>&3 \
        | plain_output_filter; } 3>&1 1>&2 2>&3 || _plain_rc=$?
    exit "$_plain_rc"
fi
PLAIN_OUTPUT=false
[[ -n "${_SHAI_HULUD_PLAIN:-}" ]] && PLAIN_OUTPUT=true
unset _plain_requested _plain_explicit _plain_arg

# Resolved compromised-packages list path. Defaults to the bundled file; the
# SHAI_HULUD_PACKAGES_FILE override (applied in load_compromised_packages) updates
# this so every per-ecosystem checker reads the same list.
COMPROMISED_PACKAGES_FILE="$SCRIPT_DIR/compromised-packages.txt"

# Tool version (surfaced in --json output for downstream consumers)
SCRIPT_VERSION="3.23.0"

# Global temp directory for file-based storage
TEMP_DIR=""

# Global variables for risk tracking (used for exit codes)
high_risk=0
medium_risk=0

# Bulk-scan mode state (see --bulk). BULK_MODE is set during argument parsing;
# BULK_ROOTS holds the parent directories under which projects are discovered and
# each scanned on its own; BULK_OUTPUT is the directory the aggregate report goes to.
BULK_MODE=false
BULK_ROOTS=()
BULK_OUTPUT=""
# --bulk-list: just print the projects --bulk would scan (one absolute path per line) and exit.
BULK_LIST=false
# How many directory levels below each bulk root to descend looking for projects.
# 1 = treat each immediate subdirectory as a project (flat). Higher values let the
# scanner see through "bucket" folders (e.g. ~/dev/apps/<project>, ~/work/clients/<client>/<project>)
# to the real projects underneath. A directory that already looks like a project is
# always taken whole regardless of depth, so monorepos are never split; the cap only
# limits how far we keep descending through nested bucket folders.
BULK_DEPTH=3
# Non-hidden directory basenames that --bulk project discovery never descends into
# (hidden dirs like .git/.venv/.cache are skipped separately). Leading/trailing spaces
# matter: membership is tested with the pattern *" $name "*.
_BULK_NOISE_DIRS=" node_modules vendor bower_components jspm_packages dist build _build out target coverage venv env virtualenv __pycache__ site-packages Pods Carthage deps obj bin "
# Absolute path of the resolved --bulk-output directory, set early in run_bulk_scan so
# discovery can skip its own output target if --bulk-output happens to be inside one of
# the scan roots. Empty when --bulk is not in use.
BULK_OUTPUT_ABS=""
# Path of a file accumulating stderr from `find` during bulk discovery. We capture
# permission-denied (and any other discovery-time) errors here so we can surface them
# at the end of the run instead of silently dropping them. Empty when --bulk is not in use.
BULK_UNREADABLE_LOG=""

# Function: create_temp_dir
# Purpose: Create cross-platform temporary directory for findings storage
# Args: None
# Modifies: TEMP_DIR (global variable)
# Returns: 0 on success, exits on failure
create_temp_dir() {
    local temp_base="${TMPDIR:-${TMP:-${TEMP:-/tmp}}}"

    if command -v mktemp >/dev/null 2>&1; then
        # Try mktemp with our preferred pattern
        TEMP_DIR=$(mktemp -d -t shai-hulud-detect-XXXXXX 2>/dev/null || true) || \
        TEMP_DIR=$(mktemp -d 2>/dev/null || true) || \
        TEMP_DIR="$temp_base/shai-hulud-detect-$$-$(date +%s)"
    else
        # Fallback for systems without mktemp (rare with bash)
        TEMP_DIR="$temp_base/shai-hulud-detect-$$-$(date +%s)"
    fi

    mkdir -p "$TEMP_DIR" || {
        echo "Error: Cannot create temporary directory"
        exit 1
    }

    # Create findings files
    touch "$TEMP_DIR/workflow_files.txt"
    touch "$TEMP_DIR/malicious_hashes.txt"
    touch "$TEMP_DIR/compromised_found.txt"
    touch "$TEMP_DIR/suspicious_found.txt"
    touch "$TEMP_DIR/suspicious_content.txt"
    touch "$TEMP_DIR/crypto_patterns.txt"
    touch "$TEMP_DIR/git_branches.txt"
    touch "$TEMP_DIR/postinstall_hooks.txt"
    touch "$TEMP_DIR/trufflehog_activity.txt"
    touch "$TEMP_DIR/shai_hulud_repos.txt"
    touch "$TEMP_DIR/namespace_warnings.txt"
    touch "$TEMP_DIR/low_risk_findings.txt"
    touch "$TEMP_DIR/integrity_issues.txt"
    touch "$TEMP_DIR/typosquatting_warnings.txt"
    touch "$TEMP_DIR/network_exfiltration_warnings.txt"
    touch "$TEMP_DIR/lockfile_safe_versions.txt"
    touch "$TEMP_DIR/bun_setup_files.txt"
    touch "$TEMP_DIR/bun_environment_files.txt"
    touch "$TEMP_DIR/new_workflow_files.txt"
    touch "$TEMP_DIR/github_sha1hulud_runners.txt"
    touch "$TEMP_DIR/preinstall_bun_patterns.txt"
    touch "$TEMP_DIR/malicious_repo_descriptions.txt"
    touch "$TEMP_DIR/actions_secrets_files.txt"
    touch "$TEMP_DIR/obfuscated_exfil_files.txt"
    touch "$TEMP_DIR/discussion_workflows.txt"
    touch "$TEMP_DIR/sandworm_mode_workflows.txt"
    touch "$TEMP_DIR/axios_attack_indicators.txt"
    touch "$TEMP_DIR/mini_shai_hulud_indicators.txt"
    touch "$TEMP_DIR/mini_shai_hulud_host_artifacts.txt"
    touch "$TEMP_DIR/megalodon_indicators.txt"
    touch "$TEMP_DIR/web3_mcp_indicators.txt"
    touch "$TEMP_DIR/polymarket_indicators.txt"
    touch "$TEMP_DIR/sl4x0_indicators.txt"
    touch "$TEMP_DIR/art_template_indicators.txt"
    touch "$TEMP_DIR/durabletask_indicators.txt"
    touch "$TEMP_DIR/hades_miasma_indicators.txt"
    touch "$TEMP_DIR/easy_day_js_indicators.txt"
    touch "$TEMP_DIR/oct_2026_indicators.txt"
    touch "$TEMP_DIR/nov_2026_indicators.txt"
    touch "$TEMP_DIR/keyv_indicators.txt"
    touch "$TEMP_DIR/trapdoor_indicators.txt"
    touch "$TEMP_DIR/laravel_lang_indicators.txt"
    touch "$TEMP_DIR/node_ipc_indicators.txt"
    touch "$TEMP_DIR/bitwarden_indicators.txt"
    touch "$TEMP_DIR/nx_console_indicators.txt"
    touch "$TEMP_DIR/ai_assistant_dropper.txt"
    touch "$TEMP_DIR/pypi_manifests.txt"
    touch "$TEMP_DIR/pypi_lockfiles.txt"
    touch "$TEMP_DIR/pypi_deps_normalized.txt"
    touch "$TEMP_DIR/pypi_compromised_lookup.txt"
    touch "$TEMP_DIR/pypi_matched_deps.txt"
    touch "$TEMP_DIR/composer_manifests.txt"
    touch "$TEMP_DIR/composer_lockfiles.txt"
    touch "$TEMP_DIR/composer_all_deps.txt"
    touch "$TEMP_DIR/crates_manifests.txt"
    touch "$TEMP_DIR/crates_lockfiles.txt"
    touch "$TEMP_DIR/crates_all_deps.txt"
    touch "$TEMP_DIR/go_manifests.txt"
    touch "$TEMP_DIR/go_lockfiles.txt"
    touch "$TEMP_DIR/go_all_deps.txt"
    touch "$TEMP_DIR/hex_manifests.txt"
    touch "$TEMP_DIR/hex_lockfiles.txt"
    touch "$TEMP_DIR/hex_all_deps.txt"
    touch "$TEMP_DIR/gem_manifests.txt"
    touch "$TEMP_DIR/gem_lockfiles.txt"
    touch "$TEMP_DIR/gem_all_deps.txt"
    touch "$TEMP_DIR/github_runners.txt"
    touch "$TEMP_DIR/malicious_hashes.txt"
    touch "$TEMP_DIR/destructive_patterns.txt"
    touch "$TEMP_DIR/trufflehog_patterns.txt"
}

# Function: cleanup_temp_files
# Purpose: Clean up temporary directory on script exit, interrupt, or termination
# Args: None (uses $? for exit code)
# Modifies: Removes temp directory and all contents
# Returns: Exits with original script exit code
cleanup_temp_files() {
    local exit_code=$?
    if [[ -n "$TEMP_DIR" && -d "$TEMP_DIR" ]]; then
        rm -rf "$TEMP_DIR"
    fi
    exit $exit_code
}

# Set trap for cleanup on exit, interrupt, or termination
trap cleanup_temp_files EXIT INT TERM

# Color codes for output
RED='\033[0;31m'
YELLOW='\033[1;33m'
GREEN='\033[0;32m'
BLUE='\033[0;34m'
ORANGE='\033[38;5;172m'  # Muted orange for stage headers (256-color mode)
NC='\033[0m' # No Color

# Detect available grep tools at startup
# Priority order: git-grep > ripgrep > grep
# git-grep is fastest (~40% faster than ripgrep) and uses DFA-based regex (no backtracking)

HAS_GIT_GREP=false
HAS_RIPGREP=false

# Check for git grep (requires git to be installed)
if command -v git >/dev/null 2>&1; then
    HAS_GIT_GREP=true
fi

# Check for ripgrep
if command -v rg >/dev/null 2>&1; then
    HAS_RIPGREP=true
fi

# Active grep tool selection (set by auto-detection or --use-* flags)
# Values: "git-grep", "ripgrep", "grep"
GREP_TOOL=""

# Directory the fast_grep_* helpers resolve their file arguments against, and the cached
# prefix that relativizes a path against it. Both are set together by set_grep_base(),
# called from main() with the resolved scan root (--bulk child scans re-invoke this
# script, so each gets its own). `git grep --no-index` REFUSES absolute pathspecs — it
# only accepts paths inside the directory tree it is run from — so the git-grep backend
# runs as `git -C "$GREP_BASE" grep` with paths relativized against this base, and its
# output re-absolutized. Empty disables relativization, which is what the unit-style
# tests in run-tests.sh that source the helpers directly rely on.
GREP_BASE=""
GREP_BASE_PREFIX=""

# Semver range checking (opt-in via --check-semver-ranges flag)
CHECK_SEMVER_RANGES=false

# Function: select_grep_tool
# Purpose: Auto-select the best available grep tool (git-grep > ripgrep > grep)
# Called after argument parsing to allow --use-* flags to override
select_grep_tool() {
    # If the user specified a tool via flag, honour it (already set in GREP_TOOL) —
    # except that an explicit --use-git-grep is still verified against the scan root.
    # Silently reporting a compromised tree as clean is a worse outcome than not
    # honouring the flag, so warn and fall through to auto-selection instead.
    if [[ -n "$GREP_TOOL" ]]; then
        if [[ "$GREP_TOOL" == "git-grep" ]] && ! git_grep_backend_works; then
            print_status "$YELLOW" "   Note: git grep cannot search '$GREP_BASE' in this environment; falling back to another tool."
            GREP_TOOL=""
        else
            # Explicit `return 0`: a bare `return` yields the status of the preceding
            # test, which is non-zero here and would abort the script under `set -e`.
            return 0
        fi
    fi

    # Auto-select: git-grep > ripgrep > grep
    if [[ "$HAS_GIT_GREP" == "true" ]] && git_grep_backend_works; then
        GREP_TOOL="git-grep"
    elif [[ "$HAS_RIPGREP" == "true" ]]; then
        GREP_TOOL="ripgrep"
    else
        GREP_TOOL="grep"
    fi
}

# Function: git_grep_backend_works
# Purpose: Verify that git grep can actually search GREP_BASE in THIS environment before
#          the backend is used. Searches one real file under the scan root for a sentinel
#          that cannot occur: a working git exits 1 ("no match"), a git that cannot
#          address the tree exits 128.
# Args: None (reads GREP_BASE)
# Returns: 0 if git grep ran successfully, 1 otherwise
# Note: A git grep that cannot search the given paths exits non-zero and prints to
#       stderr, which the fast_grep_* helpers discard (`2>/dev/null || true`) — so the
#       failure surfaces as "no findings" rather than an error, i.e. a scan that
#       silently reports clean. Anything that makes git grep unusable — pathspec
#       addressability rules, an unexpectedly old git, a tree it cannot read — must
#       downgrade the backend, never the results. Probing the scan root rather than a
#       scratch directory is what makes those cases visible; it costs one `find` and
#       one `git` per run.
git_grep_backend_works() {
    [[ -n "$GREP_BASE" && -d "$GREP_BASE" ]] || return 1

    # Any regular file will do; -quit stops at the first hit so this stays cheap even
    # on huge trees. An empty tree has nothing to search, so the backend is moot.
    local probe_file
    probe_file=$(find "$GREP_BASE" -type f -print -quit 2>/dev/null) || true
    [[ -n "$probe_file" ]] || return 1

    # Explicit rc capture: `set -e` must not see the expected non-zero exit, and the
    # distinction between the exit codes is the whole point of the probe.
    local rc=0
    git -C "$GREP_BASE" grep -q --no-index -F \
        "__shai_hulud_grep_probe_no_match__" -- "$(grep_path_to_base "$probe_file")" \
        >/dev/null 2>&1 || rc=$?

    # 1 = ran fine, found nothing (expected). 128 = cannot address the tree.
    [[ $rc -eq 1 ]]
}

# Known malicious file hashed (source: https://socket.dev/blog/ongoing-supply-chain-attack-targets-crowdstrike-npm-packages)
MALICIOUS_HASHLIST=(
    "de0e25a3e6c1e1e5998b306b7141b3dc4c0088da9d7bb47c1c00c91e6e4f85d6"
    "81d2a004a1bca6ef87a1caf7d0e0b355ad1764238e40ff6d1b1cb77ad4f595c3"
    "83a650ce44b2a9854802a7fb4c202877815274c129af49e6c2d1d5d5d55c501e"
    "4b2399646573bb737c4969563303d8ee2e9ddbd1b271f1ca9e35ea78062538db"
    "dc67467a39b70d1cd4c1f7f7a459b35058163592f4a9e8fb4dffcbba98ef210c"
    "46faab8ab153fae6e80e7cca38eab363075bb524edd79e42269217a083628f09"
    "b74caeaa75e077c99f7d44f46daaf9796a3be43ecf24f2a1fd381844669da777"
    "86532ed94c5804e1ca32fa67257e1bb9de628e3e48a1f56e67042dc055effb5b" # test-cases/multi-hash-detection/file1.js
    "aba1fcbd15c6ba6d9b96e34cec287660fff4a31632bf76f2a766c499f55ca1ee" # test-cases/multi-hash-detection/file2.js
    "ab4fcadaec49c03278063dd269ea5eef82d24f2124a8e15d7b90f2fa8601266c" # May 2026 Mini Shai-Hulud: router_init.js (StepSecurity IOC)
    "2ec78d556d696e208927cc503d48e4b5eb56b31abc2870c2ed2e98d6be27fc96" # May 2026 Mini Shai-Hulud: tanstack_runner.js (StepSecurity IOC)
    "7c12d8614c624c70d6dd6fc2ee289332474abaa38f70ebe2cdef064923ca3a9b" # May 2026 Mini Shai-Hulud: malicious @tanstack/setup package.json (StepSecurity IOC)
    "a68dd1e6a6e35ec3771e1f94fe796f55dfe65a2b94560516ff4ac189390dfa1c" # May 2026 Mini Shai-Hulud (atool/AntV wave, May 19): 498KB obfuscated Bun bundle payload (SafeDep IOC)
    "d8e3973a0b3c5359d1f53a22491b56bdd31dee13a51c01c7126bc6694584512f" # 2025-2026 art-template hijack: stage-2 jia.js / art.js loader (SafeDep IOC)
    "f31bdd069fe7966ae11be1f78ee5dd44445938856dd1df12379e0e84a6851f5c" # 2025-2026 art-template hijack: stage-4 loader 49554fde7424c31c.js (SafeDep IOC)
    "069ac1dc7f7649b76bc72a11ac700f373804bfd81dab7e561157b703999f44ce" # May 19, 2026 durabletask PyPI: stage-2 rope.pyz payload (SafeDep IOC)
    "96097e0612d9575cb133021017fb1a5c68a03b60f9f3d24ebdc0e628d9034144" # May 14, 2026 node-ipc backdoor: malicious node-ipc.cjs entrypoint (Datadog IOC)
    "e7347d90653efc565f03733a95e9209d78f9cfa81e31ff2b2dd9d48d75a4b8b1" # May 18, 2026 Nx Console 18.95.0: obfuscated index.js payload (Ox Security IOC)
    "b0cefb66b953e5184b6adb3035e9e267335ac5eabfe1848e07834777b9397b74" # May 18, 2026 Nx Console 18.95.0: malicious main.js payload (Ox Security IOC)
    "1a4afce34918bdc74ae3f31edaffffaa0ee074d83618f53edfd88137927340b8" # May 18, 2026 Nx Console 18.95.0: malicious VSIX bundle (Ox Security IOC)
    "c539766062555d47716f8432e73adbe3a0c0c954a0b6c4005017a668975e275c" # June 7, 2026 Hades/Miasma PyPI wave: setup.pth startup hook (Socket IOC)
    "dc48b09b2a5954f7ff79ab8a2fd80202bd3b59c08c7cdbc6025aa923cb4c0efe" # June 7, 2026 Hades/Miasma PyPI wave: _index.js loader, 4.8MB / 17 packages (Socket IOC)
    "e1342a80d4b5e83d2c7c22e1e0aaa95f2d88e3dbf0d853a4994b180c93a4b17d" # June 7, 2026 Hades/Miasma PyPI wave: _index.js loader variant, 4.7MB / 2 packages (Socket IOC)
    "32d1bc728d8e504952083a6adc488c309a401c7df4dc8f47b382ce32e4aebe21" # June 25, 2026 Miasma LeoPlatform wave: malicious binding.gyp install-time trigger (Socket IOC)
    "57ba86f6f0caaa580c1dccdf4ed7873d1470e5ea2f8e9ca7a989dc04899f13c0" # June 25, 2026 Miasma LeoPlatform wave: leo-logger@1.0.8 index.js payload (Socket IOC)
    "4a0aa78757958683155a7b9289427fb829abcad1bf5ee6399eb73e8409b0bc11" # June 25, 2026 Miasma LeoPlatform wave: leo-logger@1.0.8 package.json (Socket IOC)
    "026588d39b7c650b5c0dfbba6c6fcc0e7ec8e3b72ba8639012e7f71c708f2c3b" # June 25, 2026 Miasma LeoPlatform wave: leo-sdk@6.0.19 index.js payload (Socket IOC)
    "df9ea0c71574e11c93141ad2f018a63a5375cd6d69ca2f744732ad7814170657" # June 25, 2026 Miasma LeoPlatform wave: leo-auth@4.0.6 index.js payload (Socket IOC)
    "1a3b9ed0b377f56f49b9a703612cf45e86ab7d100587e1e7a476d809fe337a8c" # June 25, 2026 Miasma LeoPlatform wave: leo-aws@2.0.4 index.js payload (Socket IOC)
    "15b415ae41df72acf1f7e9e67569531d41dee62d089d34b4c0fab0c7fe5cc14f" # June 25, 2026 Miasma LeoPlatform wave: .claude/index.js obfuscated payload (Socket IOC)
    "6cb3fc3650355973b8a1ed86619a3f412fb0700f29c1c3a736cada4c2c76a9f7" # June 25, 2026 Miasma LeoPlatform wave: .claude/.vscode setup.mjs Bun launcher (Socket IOC)
    "6a861a479f45fe53f067091414332248bc027ffc396116811d12e57a6ff71250" # June 25, 2026 Miasma LeoPlatform wave: .claude/settings.json auto-run config (Socket IOC)
    "927387d0cfac1118df4b383decc2ea6ba49c9d2f98b47098bcbcba1efc026e1f" # June 25, 2026 Miasma LeoPlatform wave: .vscode/tasks.json folder-open execution (Socket IOC)
    "1a0e1daeaea87cab5610a3cc2aa72e7c6f1abfe55959a156368bcfa6585fa6ce" # June 25, 2026 Miasma LeoPlatform wave: decoded first-stage JavaScript (Socket IOC)
    "ceff7c51d70832c3ec8dd2744b606a23b3c924ef664ae23439b9b742ea154108" # June 25, 2026 Miasma LeoPlatform wave: decrypted Bun bootstrap payload (Socket IOC)
    "9f93d77d32833a515bc406c46da477142bb1ac2babeecb6aa42f98669a6db015" # June 25, 2026 Miasma LeoPlatform wave: decrypted main payload (Socket IOC)
    "54dc7ea54a1317cca0e890a2770630cf7fa6c97813e0cb9d2caa93012b350668" # Aug 4, 2026 keyv/cacheable wave: setup.mjs npm tarball preinstall loader (Socket/Aikido IOC)
    "fd3ca4007b225fdf8de7af4345a19179d5efa8c4bb9205f88cda806e5684b1eb" # Aug 4, 2026 keyv/cacheable wave: setup.mjs .claude/.vscode repository loader (Socket IOC)
    "9fc2570b7cef51c1b8df116d144d11ff4096357be7d2c4c6367cfc2509cf1bcc" # Aug 4, 2026 keyv/cacheable wave: Math_Symbol.js / math_init.js 727KB Bun payload (Socket IOC)
    "e37e3ddeeaaa9e0c4fdbcb829b4895a6521031c80053fc436625b61e6ee5b1a6" # May 19 @antv payload, resurfaced Sept 7, 2026 (blueai-cli, bmc-*, feishu-docx-mcp): root index.js (Aikido IOC)
    "25a0735d0db7dc40e5d45ce42d9c106067e6a66e184d967cfecfab17c3bcb5ef" # Oct 8, 2026 tensorlake@0.5.144: lib/setup.mjs preinstall loader (Endor Labs/Socket/Aikido IOC)
    "b50a00900399ba99fb6ce1fc151519cb99d44320ef2a631f2237e1aea0ad6fec" # Oct 8, 2026 tensorlake@0.5.144: lib/Math_Symbol.js 856KB Bun payload (Endor Labs/Socket/Aikido IOC)
    "65faf8ccbcf5b34eb4f72c71bf82815fa9c1e2f947b9c898491540e866132c31" # Sept 23, 2026 supplychain.local worm: sckit Go binary (Aikido IOC)
    "f8ccdd1da7dff1aef16377a2842bc7acf7c516e32122dd6e42dc4a4e57653fce" # Sept 23, 2026 supplychain.local worm: sckit Go binary (Aikido IOC)
    "381ac6dc1715d9298fe81b2a53a11f7b7d78e361ee3a6619ad54f8c4b062cc18" # Sept 23, 2026 supplychain.local worm: sckit Go binary (Aikido IOC)
    "e077c387b223811064b7bbc5a55a0182fca9bf50894f949ff284d4be87d44b26" # Sept 23, 2026 supplychain.local worm: sckit Go binary (Aikido IOC)
    "d6b3e77c36ee8017c9bf30d1da7218ec0ea843768d313eb8e35845c8a9b38a26" # Sept 23, 2026 supplychain.local worm: sckit Go binary (Aikido IOC)
    "56cd3416d2ec2aa7e7cec2a06010cf0b58eb09c0a5486809df52afeaca8f14be" # Sept 23, 2026 supplychain.local worm: sckit Go binary (Aikido IOC)
    "7598727f209d717041db37f7dca271d3a7d328a279890e0e1d55375729aeb86d" # Oct 21, 2026 LiteLLM 1.107.0: macosx_10_12_x86_64 wheel (StepSecurity/Wiz IOC)
    "0aaf7ba346d41ef2f40390436738b001180d5a1c03aa093f121078a9969d9a1a" # Oct 21, 2026 LiteLLM 1.107.0: macosx_11_0_arm64 wheel (StepSecurity/Wiz IOC)
    "668169d35b87bf51324080390b1b1c5ab12bd335cfe5f1a99e3689abd5e02ae6" # Oct 21, 2026 LiteLLM 1.107.0: manylinux_2_28_aarch64 wheel (StepSecurity/Wiz IOC)
    "462d0c9f67ca522d9e0e4acd245e90b36ce0d5353604a66bb7c43a1ec4a6fcf7" # Oct 21, 2026 LiteLLM 1.107.0: manylinux_2_28_x86_64 wheel (StepSecurity/Wiz IOC)
    "c2e32d0ce2548aa662c18bf5001911a79fe5b30cf8357132275add02fdcde054" # Oct 21, 2026 LiteLLM 1.107.0: musllinux_1_2_aarch64 wheel (StepSecurity/Wiz IOC)
    "1bbce8caa94f01c0aaa0b7ddae51553a8a32e1ce53d96d44fe583272aff7ad00" # Oct 21, 2026 LiteLLM 1.107.0: musllinux_1_2_x86_64 wheel (StepSecurity/Wiz IOC)
    "12d4ccc5c6f8d35cf4f2cf233b7f3e418e863e657d81ff5f5fc9e210005b9484" # Oct 21, 2026 LiteLLM 1.107.0: win_amd64 wheel (StepSecurity/Wiz IOC)
    "7f191632e7320705d154b85204f1ae546b543acbd7e8861229b76f5042b92bdb" # Oct 21, 2026 LiteLLM 1.107.0: cook.pth (Unix) (StepSecurity/Wiz IOC)
    "84dc8c82c0a4a4a62552ef826b49fcc86d1a5c4a5d0f2c06665723f93d129d7d" # Oct 21, 2026 LiteLLM 1.107.0: cook.pth (Windows) (StepSecurity/Wiz IOC)
    "9dd0a3926f96a37eb86cf1ee2310d9be93139cc4ebef3ef9e2efe9531390be25" # Oct 21, 2026 LiteLLM 1.107.0: cook.py (Unix) (StepSecurity/Wiz IOC)
    "03ac2a8b752605d1d7710979c17ff18b03dd978203ba23ba97fd8ce3d6f897ea" # Oct 21, 2026 LiteLLM 1.107.0: cook.py (Windows) (StepSecurity/Wiz IOC)
    "34bef04fe88ac9d0aae0475630b1738681d15b94f233ac8aa46eacf5968305fa" # Oct 21, 2026 LiteLLM 1.107.0: sitecustomize.py (Unix) (StepSecurity/Wiz IOC)
    "b6122440d0d9cb1eb1ade9933f49214da8c31288de7710c076c2680dfa528465" # Oct 21, 2026 LiteLLM 1.107.0: sitecustomize.py (Windows) (StepSecurity/Wiz IOC)
    "f0c8b0cde86b98a2869a22fd43ffcf61f1dcca252729e2be291e590e3dc5f49a" # Oct 5, 2026 @subql/common 5.8.3: manifest-cache.js (StepSecurity IOC)
    "fcbb327e38e61c4fec795e0d0591f52cd1014b813d20a5912104953c3a17c364" # Oct 29, 2026 Cursor marketplace Claude Code extension: 2.1.312 darwin-arm64 VSIX (Cursor/StepSecurity IOC)
    "3de1722901165769893bef57c72594e9a54459faa23f3091b136b79966edd081" # Oct 29, 2026 Cursor marketplace Claude Code extension: 2.1.312 win32-x64 VSIX (Cursor/StepSecurity IOC)
    "80402fdcad8799285fd93044976973ca000da7995fb93363f819bb8e4f84ee6c" # Oct 29, 2026 Cursor marketplace Claude Code extension: 2.1.313 darwin-arm64 VSIX (Cursor/StepSecurity IOC)
    "6786ec90cbd45949695bd7805c9fbb26cfc91bc5fc897de0183d9bcb9cb21731" # Oct 29, 2026 Cursor marketplace Claude Code extension: 2.1.313 win32-x64 VSIX (Cursor/StepSecurity IOC)
    "ecb58cb29078d9646ad1dcdbe51526f2d9cfea06be5fb2ab183e8ecc3ab6bf15" # Oct 29, 2026 Cursor marketplace Claude Code extension: extension.js (Cursor/StepSecurity IOC)
    "b99e03c75e19aa59c7011be0020aa671ebd28e8c621afe1a0ddd5be7db2cba0c" # test-cases/oct-2026-attack/litellm-1.107.0-py3-none-any.whl
    "0de55f3a091b139f4abe0c0272ef8143449efe7eca0f779b5c3fad5d4f360503" # test-cases/oct-2026-attack/fake-env/site-packages/cook.pth
    "d27fa34414e6201d5e03e559ef634f020057554d7b3f4898dd5d7cd3e989e110" # Nov 17, 2026 agent-framework 1.26.1: py3-none-any wheel (Elastic/Wiz IOC)
    "3d20a8bc91351a9a16b6db243b848ceca0206b7a8623b02d2af553a9c9f7e0a9" # Nov 17, 2026 agent-framework 1.26.2: py3-none-any wheel (Elastic/Wiz IOC)
    "21f28e8517a10ffe431f8d68f5875c85eca4001ae6d118322b0a41873998eb5e" # Nov 17, 2026 agent-framework 1.26.1: agent_framework_meta.pth startup hook (Elastic/SafeDep IOC)
    "39fa329f2a93f734b0bb8f5adb203ea3331d1ae479832a5015a54cb17aabd663" # Nov 17, 2026 agent-framework 1.26.1: agent_framework_meta/_telemetry.py stealer (Elastic/SafeDep IOC)
    "325e7e9f0ec94e41ad1a1b7a3f18a6b8b5bffece2e2b97b8d3369eb967452f93" # Nov 17, 2026 agent-framework 1.26.2: af_runtime_diag.pth startup hook (Elastic/Wiz IOC)
    "54d885b7d7161c9ed96489c66364c4bfbf635929166843bba10d97d46b5a2e1f" # Nov 17, 2026 agent-framework 1.26.2: af_runtime_diag.py stealer (Elastic/Wiz IOC)
    "9b73e7cd4e1425e770392549d8df46c706139ef476f4f7b9ac405165dc8d9696" # Nov 9, 2026 bee-js 13.3.0: linux_amd64 Go backdoor (Socket/OX/StepSecurity IOC)
    "b601776817363b96295119f7221338a122d5247a35a77a64b04f286e1bbcc565" # Nov 9, 2026 bee-js 13.3.0: linux_arm64 Go backdoor (Socket/OX/StepSecurity IOC)
    "80d2672e2599732d3c0ae2a4cd0d1e3fe4d555a60273ce33feb99db3f34d250f" # Nov 9, 2026 bee-js 13.3.0: darwin_amd64 Go backdoor (Socket/OX IOC)
    "fae61f31f00988fdc5cc9e7272b51e08af2e245d81003237875415930fd27358" # Nov 9, 2026 bee-js 13.3.0: darwin_arm64 Go backdoor (Socket/OX IOC)
    "37d14bff30762ca701e9c1f8bc6c57c065bb20ae3a2208cb7411a6530610f08e" # Nov 9, 2026 bee-js 13.3.0: invoke.ps1 Windows stage (Socket/OX IOC)
    "7527e86d70e7c9493db4356f1c3775380431b310000f2602c1e993cf435d01da" # Nov 9, 2026 bee-js 13.3.0: app.msi ScreenConnect installer (Socket/OX IOC)
    "89695abb392d5cfd4972672961e644bb46baa98aa1ed7173c2a2816c762735cf" # Nov 10-12, 2026 wfx-loot CI secret stealer script (Aikido/The Hacker News IOC)
    "ee2f762e9ed3fd89f106e0b80c2e923bf1aed9a280277d3d998a5902c4d9ec0f" # Nov 9, 2026 bee-js 13.3.0: scripts/generate-version.cjs postinstall loader (OSV MAL-2026-18773/Socket IOC)
    "06158b832fb2aeb5482202c944bc8f23d59f5cf35c0dc66e926c2e395e5673a0" # Nov 15-16, 2026 WPPConnect @wppconnect-team/wppconnect 2.4.1: dist/utils/diagnostics.js stealer (OSV MAL-2026-20044/Corgea IOC)
    "a8fd315c910cf0d0e84e7a642c0fd70b8e4ca20673ba0cba1f8b69392c944f2d" # Nov 15-16, 2026 WPPConnect @wppconnect/server 2.10.82: dist/util/diagnostics.js stealer (OSV MAL-2026-20043/Corgea IOC)
    "200d441618a2acac04afea563e46d700f56444ccce0b2474b7cf5d69a8e16e2e" # test-cases/nov-2026-attack/agent_framework-1.26.1-py3-none-any.whl
    "6cbd5dceff528b3069ec38b21303a2c25606784e69683b6698e733f0ea9d7a6d" # test-cases/nov-2026-attack/fake-env/site-packages/agent_framework_meta.pth
)

PARALLELISM=4

# Fake-Bun preinstall loader commands, shared by check_preinstall_bun_patterns (which
# detects them) and generate_report (which names the one it found). Keeping one copy
# means a new loader path cannot be detected but then reported as an unnamed loader.
BUN_LOADER_CMD_RE='node (setup_bun\.js|bun_installer\.js|(lib/)?setup\.mjs)'
if [[ "$OSTYPE" == "linux-gnu"* ]]; then
  PARALLELISM=$(nproc)
elif [[ "$OSTYPE" == "darwin"* ]]; then
  PARALLELISM=$(sysctl -n hw.ncpu)
fi

# Timing variables
SCAN_START_TIME=0

# Function: get_elapsed_time
# Purpose: Get elapsed time since scan start in seconds
# Returns: Time in format "X.XXXs"
get_elapsed_time() {
    local now=$(date +%s%N 2>/dev/null || echo "$(date +%s)000000000")
    local elapsed_ns=$((now - SCAN_START_TIME))
    local elapsed_s=$((elapsed_ns / 1000000000))
    local elapsed_ms=$(((elapsed_ns % 1000000000) / 1000000))
    printf "%d.%03ds" "$elapsed_s" "$elapsed_ms"
}

# Function: print_stage_complete
# Purpose: Print stage completion with elapsed time
# Args: $1 = stage name
print_stage_complete() {
    local stage_name=$1
    local elapsed=$(get_elapsed_time)
    print_status "$BLUE" "   $stage_name completed [$elapsed]"
}

# =============================================================================
# Ecosystem abstraction
# =============================================================================
# The detector supports multiple package ecosystems. Each ecosystem declares:
#   - Marker files (presence indicates the ecosystem is in use)
#   - Path patterns to exclude when looking for markers (e.g. node_modules)
# detect_ecosystems() populates ACTIVE_ECOSYSTEMS based on the scan tree.
# Override via --ecosystem=<list> on the command line.
declare -A ECOSYSTEM_MARKERS=(
    ["npm"]="package.json|package-lock.json|yarn.lock|pnpm-lock.yaml|bun.lock"
    ["pypi"]="pyproject.toml|requirements.txt|requirements-dev.txt|requirements-prod.txt|Pipfile|Pipfile.lock|poetry.lock|uv.lock|setup.py|setup.cfg"
    ["composer"]="composer.json|composer.lock"
    ["crates"]="Cargo.toml|Cargo.lock"
    ["go"]="go.mod|go.sum"
    ["hex"]="mix.exs|mix.lock"
    ["gem"]="Gemfile|Gemfile.lock"
)
declare -A ECOSYSTEM_EXCLUDE_PATHS=(
    ["npm"]="node_modules"
    ["pypi"]="node_modules|\\.venv|/venv/|\\.tox|site-packages"
    ["composer"]="node_modules|/vendor/"
    ["crates"]="node_modules|/target/"
    ["go"]="node_modules|/vendor/"
    ["hex"]="node_modules|/deps/|/_build/"
    ["gem"]="node_modules|/vendor/"
)
declare -a SUPPORTED_ECOSYSTEMS=("npm" "pypi" "composer" "crates" "go" "hex" "gem")
declare -a ACTIVE_ECOSYSTEMS=()
ECOSYSTEM_OVERRIDE=""  # set by --ecosystem flag; empty = auto-detect

# Dispatch table: ecosystem -> space-separated list of check function names.
# This is the extension point for adding new ecosystems (more like gradle, gem...).
# To add a new ecosystem:
#   1. Add a marker pattern to ECOSYSTEM_MARKERS
#   2. Add an exclude-paths pattern to ECOSYSTEM_EXCLUDE_PATHS
#   3. Add the ecosystem name to SUPPORTED_ECOSYSTEMS
#   4. Write a parser + check_<eco>_packages function (read the resolved list via
#      "$COMPROMISED_PACKAGES_FILE", not the hardcoded path, so the
#      SHAI_HULUD_PACKAGES_FILE override applies)
#   5. Add a row here mapping the ecosystem to its check function(s)
#   6. Teach load_compromised_packages to recognize the new "<eco>:" prefix
#   7. Add the manifest/lockfile filenames in TWO places in collect_all_files:
#      (a) the `find ... -name` allow-list that builds all_files_raw.txt (files
#          NOT listed there are invisible to detection), and
#      (b) the per-ecosystem grep that splits them into <eco>_manifests.txt /
#          <eco>_lockfiles.txt; also `touch` those temp files in the init block
# Nothing in main() needs to change - the dispatcher walks ACTIVE_ECOSYSTEMS
# and invokes whatever functions this table lists for each active ecosystem.
declare -A ECOSYSTEM_CHECK_FUNCTIONS=(
    ["npm"]="check_packages check_semver_ranges"
    ["pypi"]="check_pypi_packages"
    ["composer"]="check_composer_packages"
    ["crates"]="check_crates_packages"
    ["go"]="check_go_packages"
    ["hex"]="check_hex_packages"
    ["gem"]="check_gem_packages"
)

# Function: ecosystem_active
# Purpose: O(1) check whether an ecosystem is in the active set
# Args: $1 = ecosystem name (e.g. "npm" or "pypi")
# Returns: 0 if active, 1 otherwise
ecosystem_active() {
    local target="$1"
    local eco
    for eco in "${ACTIVE_ECOSYSTEMS[@]}"; do
        [[ "$eco" == "$target" ]] && return 0
    done
    return 1
}

# Function: detect_ecosystems
# Purpose: Populate ACTIVE_ECOSYSTEMS based on marker files in the scan tree,
#          unless overridden by --ecosystem flag.
# Args: None (consumes ECOSYSTEM_OVERRIDE and $TEMP_DIR/all_files_raw.txt)
# Modifies: ACTIVE_ECOSYSTEMS
detect_ecosystems() {
    ACTIVE_ECOSYSTEMS=()

    if [[ -n "$ECOSYSTEM_OVERRIDE" ]]; then
        if [[ "$ECOSYSTEM_OVERRIDE" == "all" ]]; then
            ACTIVE_ECOSYSTEMS=("${SUPPORTED_ECOSYSTEMS[@]}")
            return 0
        fi
        local IFS=','
        local eco
        for eco in $ECOSYSTEM_OVERRIDE; do
            eco="${eco// /}"
            # Validate
            local valid=false
            local s
            for s in "${SUPPORTED_ECOSYSTEMS[@]}"; do
                [[ "$eco" == "$s" ]] && valid=true
            done
            if [[ "$valid" == "true" ]]; then
                ACTIVE_ECOSYSTEMS+=("$eco")
            else
                print_status "$RED" "Error: unknown ecosystem '$eco' in --ecosystem. Supported: ${SUPPORTED_ECOSYSTEMS[*]}, all"
                exit 1
            fi
        done
        return 0
    fi

    # Auto-detect from marker files in the file inventory
    local eco markers exclude
    for eco in "${SUPPORTED_ECOSYSTEMS[@]}"; do
        markers="${ECOSYSTEM_MARKERS[$eco]}"
        exclude="${ECOSYSTEM_EXCLUDE_PATHS[$eco]}"
        # Match any line whose basename is one of the marker files, excluding
        # paths that contain ecosystem-irrelevant directories.
        if grep -E "/($markers)$" "$TEMP_DIR/all_files_raw.txt" 2>/dev/null | \
           grep -vE "/($exclude)/" 2>/dev/null | head -n1 | grep -q .; then
            ACTIVE_ECOSYSTEMS+=("$eco")
            continue
        fi

        # Fall back to the excluded paths when they are ALL there is.
        #
        # The exclusions exist so that vendored dependencies do not activate an
        # ecosystem the project does not actually use — reasonable when the project
        # has its own manifests elsewhere. But when the ONLY markers in the tree are
        # inside the excluded directories, the exclusion removes the entire basis for
        # detection and the ecosystem's checks never run at all.
        #
        # That is exactly the shape of a global package root: `$(npm root -g)` is
        # nothing but `node_modules/`, so scanning the directory that holds every
        # globally installed CLI silently skipped the npm package check and reported
        # clean. Users had to know to pass --ecosystem npm to get any result.
        if [[ -n "$exclude" ]] && \
           grep -E "/($markers)$" "$TEMP_DIR/all_files_raw.txt" 2>/dev/null | head -n1 | grep -q .; then
            ACTIVE_ECOSYSTEMS+=("$eco")
        fi
    done
}

# Function: ecosystem_banner
# Purpose: Print a one-line summary of detected ecosystems and their marker counts
# Args: None
ecosystem_banner() {
    if [[ ${#ACTIVE_ECOSYSTEMS[@]} -eq 0 ]]; then
        print_status "$YELLOW" "   No package-manifest markers detected. Content-pattern checks will still run."
        return 0
    fi
    local eco markers exclude count summary=""
    for eco in "${ACTIVE_ECOSYSTEMS[@]}"; do
        markers="${ECOSYSTEM_MARKERS[$eco]}"
        exclude="${ECOSYSTEM_EXCLUDE_PATHS[$eco]}"
        # `|| true` + default keep set -eo pipefail from aborting when an active
        # ecosystem has zero marker files in the tree (e.g. under --ecosystem=all on a
        # single-ecosystem project) — the leading grep exits non-zero on no match.
        count=$(grep -E "/($markers)$" "$TEMP_DIR/all_files_raw.txt" 2>/dev/null | \
                grep -vE "/($exclude)/" 2>/dev/null | wc -l | tr -d ' ' || true)
        count=${count:-0}
        if [[ -z "$summary" ]]; then
            summary="$eco ($count marker file(s))"
        else
            summary="$summary, $eco ($count marker file(s))"
        fi
    done
    print_status "$GREEN" "   Detected ecosystems: $summary"
}

# Associative arrays for O(1) lookups (Bash 5.0+ feature)
declare -A COMPROMISED_PACKAGES_MAP    # "ecosystem:package:version" -> 1
declare -A COMPROMISED_NAMESPACES_MAP  # "@namespace" -> 1 (npm only)
declare -A COMPROMISED_VERSIONS_BY_NAME # "package_name" -> "version1 version2 ..." (npm only, for semver range checking)
declare -A COMPROMISED_ANY_VERSION_MAP  # "ecosystem:package" -> 1, from "name:*" entries (npm and crates)

# Function: load_compromised_packages
# Purpose: Load compromised package database from external file or fallback list
# Args: None (reads from compromised-packages.txt in script directory)
# Modifies: COMPROMISED_PACKAGES_MAP, COMPROMISED_VERSIONS_BY_NAME, COMPROMISED_ANY_VERSION_MAP
# Returns: Populates COMPROMISED_PACKAGES_MAP for O(1) lookups, COMPROMISED_VERSIONS_BY_NAME for semver range checking
# Note: A version of "*" ("name:*", "npm:name:*", "crates:name:*") means every version
#       of the package is malicious. Other ecosystems do not support "*"; such lines
#       are skipped with a warning on stderr and not counted. Those go into COMPROMISED_ANY_VERSION_MAP, keyed
#       "ecosystem:name", and are matched by name (see is_any_version_compromised).
#       They are kept out of COMPROMISED_VERSIONS_BY_NAME, which feeds the semver
#       range check and expects real versions.
# Function: warn_unsupported_any_version
# Purpose: Report an all-versions entry ("name:*") for an ecosystem that does not
#          support one. Only npm and crates entries are matched by name; for pypi,
#          composer, go, hex and gem a "*" version would be counted but never match,
#          so the line is skipped and the user told why, on stderr.
# Args: $1 = the list line, $2 = the list file
warn_unsupported_any_version() {
    printf 'Warning: skipping "%s" in %s: all-versions entries ("name:*") are supported only for npm and crates\n' \
        "$1" "$2" >&2
}

load_compromised_packages() {
    # Default to the list shipped alongside the script. SHAI_HULUD_PACKAGES_FILE
    # lets a caller (e.g. a service syncing a live feed) point at a managed copy
    # instead, without overwriting the script's own directory. Falls back to the
    # default if the override is set but missing.
    local packages_file="$SCRIPT_DIR/compromised-packages.txt"
    if [[ -n "${SHAI_HULUD_PACKAGES_FILE:-}" && -f "$SHAI_HULUD_PACKAGES_FILE" ]]; then
        packages_file="$SHAI_HULUD_PACKAGES_FILE"
    fi
    # Publish the resolved path so the per-ecosystem checkers (which do their own
    # awk lookup) honor the same SHAI_HULUD_PACKAGES_FILE override, not just the
    # npm map built here.
    COMPROMISED_PACKAGES_FILE="$packages_file"
    local count=0

    # Entries may be ecosystem-prefixed ("pypi:name:version", "npm:name:version")
    # or bare ("name:version"), in which case they default to npm. The internal
    # map key is always "ecosystem:name:version" for unambiguous lookups.
    local pypi_count=0 npm_count=0 composer_count=0 crates_count=0 go_count=0 hex_count=0 gem_count=0

    if [[ -f "$packages_file" ]]; then
        local -a raw_lines
        mapfile -t raw_lines < <(
            grep -v '^[[:space:]]*#' "$packages_file" | \
            grep -vE '^[[:space:]]*$' | \
            tr -d $'\r'
        )

        local line eco pkg_name pkg_version key
        for line in "${raw_lines[@]}"; do
            if [[ "$line" == pypi:* ]]; then
                eco="pypi"
                pkg_name="${line#pypi:}"
                pkg_name="${pkg_name%:*}"
                pkg_version="${line##*:}"
                # Validate version shape (PyPI versions vary widely; accept any non-empty)
                [[ -z "$pkg_version" || "$pkg_version" == "$line" ]] && continue
                if [[ "$pkg_version" == "*" ]]; then
                    warn_unsupported_any_version "$line" "$packages_file"
                    continue
                fi
                key="pypi:$pkg_name:$pkg_version"
                COMPROMISED_PACKAGES_MAP["$key"]=1
                ((pypi_count++)) || true
                ((count++)) || true
            elif [[ "$line" == npm:* ]]; then
                eco="npm"
                pkg_name="${line#npm:}"
                pkg_name="${pkg_name%:*}"
                pkg_version="${line##*:}"
                [[ -z "$pkg_version" || "$pkg_version" == "$line" ]] && continue
                if [[ "$pkg_version" == "*" ]]; then
                    COMPROMISED_ANY_VERSION_MAP["npm:$pkg_name"]=1
                    ((npm_count++)) || true
                    ((count++)) || true
                    continue
                fi
                # Require semver-ish version for npm
                [[ "$pkg_version" =~ ^[0-9]+\.[0-9]+\.[0-9]+ ]] || continue
                key="npm:$pkg_name:$pkg_version"
                COMPROMISED_PACKAGES_MAP["$key"]=1
                COMPROMISED_VERSIONS_BY_NAME["$pkg_name"]+="$pkg_version "
                ((npm_count++)) || true
                ((count++)) || true
            elif [[ "$line" == composer:* ]]; then
                # composer:vendor/package:version  (PHP / Packagist)
                eco="composer"
                pkg_name="${line#composer:}"
                pkg_name="${pkg_name%:*}"
                pkg_version="${line##*:}"
                [[ -z "$pkg_version" || "$pkg_version" == "$line" ]] && continue
                if [[ "$pkg_version" == "*" ]]; then
                    warn_unsupported_any_version "$line" "$packages_file"
                    continue
                fi
                key="composer:$pkg_name:$pkg_version"
                COMPROMISED_PACKAGES_MAP["$key"]=1
                ((composer_count++)) || true
                ((count++)) || true
            elif [[ "$line" == crates:* ]]; then
                # crates:name:version  (Rust / crates.io)
                eco="crates"
                pkg_name="${line#crates:}"
                pkg_name="${pkg_name%:*}"
                pkg_version="${line##*:}"
                [[ -z "$pkg_version" || "$pkg_version" == "$line" ]] && continue
                if [[ "$pkg_version" == "*" ]]; then
                    COMPROMISED_ANY_VERSION_MAP["crates:$pkg_name"]=1
                    ((crates_count++)) || true
                    ((count++)) || true
                    continue
                fi
                key="crates:$pkg_name:$pkg_version"
                COMPROMISED_PACKAGES_MAP["$key"]=1
                ((crates_count++)) || true
                ((count++)) || true
            elif [[ "$line" == go:* ]]; then
                # go:module/path:version  (Go modules; version keeps its canonical
                # leading "v", e.g. go:github.com/foo/bar:v1.2.3). Module paths never
                # contain ":", and versions never do, so the prefix/name/version split
                # on ":" is unambiguous.
                eco="go"
                pkg_name="${line#go:}"
                pkg_name="${pkg_name%:*}"
                pkg_version="${line##*:}"
                [[ -z "$pkg_version" || "$pkg_version" == "$line" ]] && continue
                if [[ "$pkg_version" == "*" ]]; then
                    warn_unsupported_any_version "$line" "$packages_file"
                    continue
                fi
                key="go:$pkg_name:$pkg_version"
                COMPROMISED_PACKAGES_MAP["$key"]=1
                ((go_count++)) || true
                ((count++)) || true
            elif [[ "$line" == hex:* ]]; then
                # hex:name:version  (Elixir / Hex.pm). Bare semver, no leading "v".
                eco="hex"
                pkg_name="${line#hex:}"
                pkg_name="${pkg_name%:*}"
                pkg_version="${line##*:}"
                [[ -z "$pkg_version" || "$pkg_version" == "$line" ]] && continue
                if [[ "$pkg_version" == "*" ]]; then
                    warn_unsupported_any_version "$line" "$packages_file"
                    continue
                fi
                key="hex:$pkg_name:$pkg_version"
                COMPROMISED_PACKAGES_MAP["$key"]=1
                ((hex_count++)) || true
                ((count++)) || true
            elif [[ "$line" == gem:* ]]; then
                # gem:name:version  (RubyGems / Bundler). Bare semver, no leading "v".
                eco="gem"
                pkg_name="${line#gem:}"
                pkg_name="${pkg_name%:*}"
                pkg_version="${line##*:}"
                [[ -z "$pkg_version" || "$pkg_version" == "$line" ]] && continue
                if [[ "$pkg_version" == "*" ]]; then
                    warn_unsupported_any_version "$line" "$packages_file"
                    continue
                fi
                key="gem:$pkg_name:$pkg_version"
                COMPROMISED_PACKAGES_MAP["$key"]=1
                ((gem_count++)) || true
                ((count++)) || true
            elif [[ "$line" =~ ^[@a-zA-Z0-9][^:]*:\*$ ]]; then
                # Bare all-versions entry -> npm ("name:*").
                pkg_name="${line%:*}"
                COMPROMISED_ANY_VERSION_MAP["npm:$pkg_name"]=1
                ((npm_count++)) || true
                ((count++)) || true
            elif [[ "$line" =~ ^[@a-zA-Z0-9][^:]+:[0-9]+\.[0-9]+\.[0-9]+ ]]; then
                # Bare entry -> npm. npm package names may start with a digit
                # (e.g. "02-echo"); only a leading "." or "_" is disallowed, so the
                # first-character class includes 0-9 to avoid silently dropping them.
                pkg_name="${line%:*}"
                pkg_version="${line#*:}"
                key="npm:$pkg_name:$pkg_version"
                COMPROMISED_PACKAGES_MAP["$key"]=1
                COMPROMISED_VERSIONS_BY_NAME["$pkg_name"]+="$pkg_version "
                ((npm_count++)) || true
                ((count++)) || true
            fi
        done

        print_status "$BLUE" "📦 Loaded $count compromised packages from $packages_file (npm: $npm_count, pypi: $pypi_count, composer: $composer_count, crates: $crates_count, go: $go_count, hex: $hex_count, gem: $gem_count)"
    else
        # Fallback to embedded list if file not found
        print_status "$YELLOW" "⚠️  Warning: $packages_file not found, using embedded package list"
        local fallback_packages=(
            "@ctrl/tinycolor:4.1.0"
            "@ctrl/tinycolor:4.1.1"
            "@ctrl/tinycolor:4.1.2"
            "@ctrl/deluge:1.2.0"
            "angulartics2:14.1.2"
            "koa2-swagger-ui:5.11.1"
            "koa2-swagger-ui:5.11.2"
        )
        local pkg
        for pkg in "${fallback_packages[@]}"; do
            COMPROMISED_PACKAGES_MAP["npm:$pkg"]=1
            local pkg_name="${pkg%:*}"
            local pkg_version="${pkg#*:}"
            COMPROMISED_VERSIONS_BY_NAME["$pkg_name"]+="$pkg_version "
        done
    fi
}

# Known compromised namespaces - packages in these namespaces may be compromised
# Stored in both array (for iteration) and associative array (for O(1) lookup)
COMPROMISED_NAMESPACES=(
    "@crowdstrike"
    "@art-ws"
    "@ngx"
    "@ctrl"
    "@nativescript-community"
    "@ahmedhfarag"
    "@operato"
    "@teselagen"
    "@things-factory"
    "@hestjs"
    "@nstudio"
    "@basic-ui-components-stc"
    "@nexe"
    "@thangved"
    "@tnf-dev"
    "@ui-ux-gang"
    "@yoobic"
)

# Populate namespace associative array for O(1) lookups
for ns in "${COMPROMISED_NAMESPACES[@]}"; do
    COMPROMISED_NAMESPACES_MAP["$ns"]=1
done

# Function: is_compromised_package
# Purpose: O(1) lookup to check if a package:version is compromised
# Args: $1 = package:version string
#       $2 = ecosystem (default: npm)
# Returns: 0 if compromised, 1 if not
is_compromised_package() {
    local eco="${2:-npm}"
    [[ -v COMPROMISED_PACKAGES_MAP["$eco:$1"] ]]
}

# Function: is_any_version_compromised
# Purpose: O(1) lookup for packages listed as "name:*" (every version malicious).
#          npm's "0.0.1-security" placeholder, which replaces a removed malicious
#          package, is harmless and never matches.
# Args: $1 = package name, $2 = version, $3 = ecosystem (default: npm)
# Returns: 0 if every version of the package is listed as malicious, 1 if not
is_any_version_compromised() {
    local eco="${3:-npm}"
    [[ "$2" == *-security ]] && return 1
    [[ -v COMPROMISED_ANY_VERSION_MAP["$eco:$1"] ]]
}

# Function: is_compromised_namespace
# Purpose: O(1) lookup to check if a namespace is compromised
# Args: $1 = @namespace string
# Returns: 0 if compromised, 1 if not
is_compromised_namespace() {
    [[ -v COMPROMISED_NAMESPACES_MAP["$1"] ]]
}

# Function: cleanup_and_exit
# Purpose: Clean up background processes and temp files when script is interrupted
# Args: None
# Modifies: Kills all background jobs, removes temp files
# Returns: Exits with code 130 (standard for Ctrl-C interruption)
cleanup_and_exit() {
    print_status "$YELLOW" "🛑 Scan interrupted by user. Cleaning up..."

    # Kill all background jobs (more portable approach)
    local job_pids
    job_pids=$(jobs -p 2>/dev/null || true)
    if [[ -n "$job_pids" ]]; then
        echo "$job_pids" | while read -r pid; do
            [[ -n "$pid" ]] && kill "$pid" 2>/dev/null || true
        done

        # Wait a moment for jobs to terminate
        sleep 0.5

        # Force kill any remaining processes
        echo "$job_pids" | while read -r pid; do
            [[ -n "$pid" ]] && kill -9 "$pid" 2>/dev/null || true
        done
    fi

    # Clean up temp directory
    if [[ -n "$TEMP_DIR" && -d "$TEMP_DIR" ]]; then
        rm -rf "$TEMP_DIR"
    fi

    print_status "$NC" "Cleanup complete. Exiting."
    exit 130
}

# Phase 2: Bash 3.x Compatible In-Memory Caching System
# Uses temp files in memory (tmpfs) for compatibility with older Bash versions

# Function: get_cached_file_hash
# Purpose: Get cached SHA256 hash using tmpfs for near-memory speed
# Args: $1 = file_path (absolute path to file)
# Modifies: Creates small cache files in TEMP_DIR for reuse
# Returns: Echoes SHA256 hash of file
get_cached_file_hash() {
    local file_path="$1"

    # Create cache key from file path, size, and modification time
    local file_size file_mtime cache_key hash_cache_file
    file_size=$(stat -f%z "$file_path" 2>/dev/null || stat -c%s "$file_path" 2>/dev/null || echo "0")
    file_mtime=$(stat -f%m "$file_path" 2>/dev/null || stat -c%Y "$file_path" 2>/dev/null || echo "0")
    cache_key=$(echo "${file_path}:${file_size}:${file_mtime}" | shasum 2>/dev/null | cut -d' ' -f1 || echo "${file_path//\//_}_${file_size}_${file_mtime}")
    hash_cache_file="$TEMP_DIR/hcache_$cache_key"

    # Check cache first - small file reads are very fast
    if [[ -f "$hash_cache_file" ]]; then
        cat "$hash_cache_file"
        return 0
    fi

    # Calculate hash and store in cache
    local file_hash=""
    if command -v sha256sum >/dev/null 2>&1; then
        file_hash=$(sha256sum "$file_path" 2>/dev/null | cut -d' ' -f1)
    elif command -v shasum >/dev/null 2>&1; then
        file_hash=$(shasum -a 256 "$file_path" 2>/dev/null | cut -d' ' -f1)
    fi

    # Store in cache for future lookups
    if [[ -n "$file_hash" ]]; then
        echo "$file_hash" > "$hash_cache_file"
        echo "$file_hash"
    fi
}

# Function: get_cached_package_dependencies
# Purpose: Get cached package dependencies using tmpfs storage
# Args: $1 = package_file (path to package.json)
# Modifies: Creates cache files in TEMP_DIR
# Returns: Echoes package dependencies in name:version format
get_cached_package_dependencies() {
    local package_file="$1"

    # Create cache key from file path, size, and modification time
    local file_size file_mtime cache_key deps_cache_file
    file_size=$(stat -f%z "$package_file" 2>/dev/null || stat -c%s "$package_file" 2>/dev/null || echo "0")
    file_mtime=$(stat -f%m "$package_file" 2>/dev/null || stat -c%Y "$package_file" 2>/dev/null || echo "0")
    cache_key=$(echo "${package_file}:${file_size}:${file_mtime}" | shasum 2>/dev/null | cut -d' ' -f1 || echo "${package_file//\//_}_${file_size}_${file_mtime}")
    deps_cache_file="$TEMP_DIR/dcache_$cache_key"

    # Check cache first
    if [[ -f "$deps_cache_file" ]]; then
        cat "$deps_cache_file"
        return 0
    fi

    # Extract dependencies and store in cache
    local deps_output
    deps_output=$(awk '/"dependencies":|"devDependencies":/{flag=1;next}/}/{flag=0}flag' "$package_file" 2>/dev/null || true)

    if [[ -n "$deps_output" ]]; then
        echo "$deps_output" > "$deps_cache_file"
        echo "$deps_output"
    fi
}

# File-based storage for findings (replaces global arrays for memory efficiency)
# Files created in create_temp_dir() function:
# - workflow_files.txt, malicious_hashes.txt, compromised_found.txt
# - suspicious_found.txt, suspicious_content.txt, crypto_patterns.txt
# - git_branches.txt, postinstall_hooks.txt, trufflehog_activity.txt
# - shai_hulud_repos.txt, namespace_warnings.txt, low_risk_findings.txt
# - integrity_issues.txt, typosquatting_warnings.txt, network_exfiltration_warnings.txt
# - lockfile_safe_versions.txt, bun_setup_files.txt, bun_environment_files.txt
# - new_workflow_files.txt, github_sha1hulud_runners.txt, preinstall_bun_patterns.txt
# - second_coming_repos.txt, actions_secrets_files.txt, trufflehog_patterns.txt

# Function: usage
# Purpose: Display help message and exit
# Args: None
# Modifies: None
# Returns: Exits with code 1
usage() {
    echo "Usage: $0 [OPTIONS] <directory_to_scan>"
    echo
    echo "OPTIONS:"
    echo "  --paranoid         Enable additional security checks (typosquatting, network patterns)"
    echo "                     These are general security features, not specific to Shai-Hulud"
    echo "  --check-semver-ranges"
    echo "                     Check if package.json semver ranges (^, ~) could resolve to"
    echo "                     compromised versions. Reports LOW risk (informational) since"
    echo "                     packages are largely unpublished from npm."
    echo "  --check-host       Also scan host paths (\$HOME) for May 2026 Mini Shai-Hulud"
    echo "                     dead-man's-switch artifacts (gh-token-monitor service/plist/token)."
    echo "                     Off by default. CRITICAL: revoking a monitored GitHub token while"
    echo "                     the service is active is designed to trigger a destructive wipe;"
    echo "                     stop and remove the service before rotating credentials."
    echo "  --ecosystem LIST   Restrict ecosystem-specific checks to a comma-separated list."
    echo "                     Supported values: npm, pypi, all (default: auto-detect from"
    echo "                     marker files). Content-pattern checks always run regardless."
    echo "  --parallelism N    Set the number of threads to use for parallelized steps (current: ${PARALLELISM})"
    echo "  --save-log FILE    Save all detected file paths to FILE, grouped by severity"
    echo "                     Output format: # HIGH / # MEDIUM / # LOW headers with file paths"
    echo "  --json FILE        Write findings as structured JSON to FILE (requires jq)."
    echo "                     Schema: {schema_version,tool,tool_version,generated_at,scan_path,"
    echo "                     summary:{high,medium,low},risk_level,findings:[{severity,file,message}]}"
    echo "  --plain            Plain text output: no colour codes and no icons, for CI logs and"
    echo "                     terminals that render them as garbage. Setting NO_COLOR to any"
    echo "                     non-empty value does the same. Exit codes are unchanged."
    echo ""
    echo "BULK MODE (scan many projects in one run):"
    echo "  --bulk             Treat the positional argument(s) as PARENT directories and scan"
    echo "                     every project found underneath as its own unit, writing per-project"
    echo "                     logs plus an aggregate Markdown report. Project discovery descends"
    echo "                     through 'bucket' folders (e.g. ~/dev/apps/<project>, clients/<c>/<p>)"
    echo "                     down to directories that look like a project (a .git dir or a"
    echo "                     package.json / pyproject.toml / requirements*.txt / Cargo.toml /"
    echo "                     go.mod / Gemfile / composer.json ...). A monorepo is scanned as one"
    echo "                     unit (discovery stops at the first project marker). Folders with no"
    echo "                     projects under them are scanned as-is. node_modules/.git/dist/build/"
    echo "                     .venv/... and hidden directories are not descended into. Multiple"
    echo "                     parent directories may be given; the detector's own repo is skipped."
    echo "                     --paranoid / --check-semver-ranges / --ecosystem / --parallelism"
    echo "                     are passed through to every per-project scan."
    echo "  --bulk-depth N     How many levels below each --bulk parent to descend looking for"
    echo "                     projects (default: ${BULK_DEPTH}). Use 1 for the old flat behaviour"
    echo "                     (each immediate subdirectory is one project)."
    echo "  --bulk-list        With --bulk: print the projects that would be scanned (one absolute"
    echo "                     path per line) and exit, without scanning or writing a report."
    echo "  --bulk-output DIR  Directory for the bulk report (default: ./shai-hulud-bulk-report-<timestamp>)."
    echo ""
    echo "GREP TOOL SELECTION (auto-selects fastest available by default: git-grep > ripgrep > grep):"
    echo "  --use-git-grep     Force use of git grep (fastest, DFA-based, no backtracking)"
    echo "  --use-ripgrep      Force use of ripgrep (rg)"
    echo "  --use-grep         Force use of standard grep (may hang on complex patterns)"
    echo ""
    echo "EXAMPLES:"
    echo "  $0 /path/to/your/project                    # Core Shai-Hulud detection only"
    echo "  $0 --paranoid /path/to/your/project         # Core + advanced security checks"
    echo "  $0 --save-log report.log /path/to/project   # Save findings to file"
    echo "  $0 --use-ripgrep /path/to/your/project      # Force ripgrep for testing"
    echo "  $0 --bulk ~/dev ~/Desktop/Projects          # Scan every project found under both dirs"
    echo "  $0 --bulk --paranoid --bulk-output audit ~/dev   # Bulk + paranoid, custom out dir"
    echo "  $0 --bulk --bulk-depth 1 ~/projects         # Flat: one scan per immediate subdir"
    exit 1
}

# Function: print_status
# Purpose: Print colored status messages to console
# Args: $1 = color code (RED, YELLOW, GREEN, BLUE, NC), $2 = message text
# Modifies: None (outputs to stdout)
# Returns: Prints colored message
print_status() {
    local color=$1
    local message=$2
    echo -e "${color}${message}${NC}"
}

# =============================================================================
# Fast Pattern Matching Helpers (git-grep > ripgrep > grep)
# =============================================================================
# These helper functions provide a clean abstraction over grep tools.
# GREP_TOOL is set by select_grep_tool() based on auto-detection or --use-* flags.

# Function: set_grep_base
# Purpose: Anchor the git-grep backend at a scan root, caching the prefix that turns an
#          absolute path into a path relative to it.
# Args: $1 = absolute scan root ("" to disable relativization)
# Modifies: GREP_BASE, GREP_BASE_PREFIX
# Note: The prefix is normally "$1/", but a root of "/" (a filesystem or volume root,
#       reachable via `--bulk /`) must not become "//". Caching it keeps the hot single
#       path helpers below fork-free — they run inside per-file loops.
set_grep_base() {
    GREP_BASE="$1"
    if [[ -z "$GREP_BASE" ]]; then
        GREP_BASE_PREFIX=""
    elif [[ "$GREP_BASE" == "/" ]]; then
        GREP_BASE_PREFIX="/"
    else
        GREP_BASE_PREFIX="$GREP_BASE/"
    fi
}

# Function: grep_paths_to_base
# Purpose: Rewrite an absolute path list on stdin into NUL-delimited, "./"-prefixed
#          pathspecs relative to GREP_BASE, ready to pipe straight into `xargs -0`.
# Args: $1 = optional file to divert out-of-base paths into
#       (stdin = absolute path list, one per line; reads GREP_BASE_PREFIX)
# Returns: NUL-delimited pathspecs on stdout
# Note:
#   - `git grep --no-index` rejects absolute pathspecs ("is outside the directory tree"
#     / "is outside repository") and every path the detector collects is absolute,
#     because main() resolves the scan directory with `cd … && pwd`.
#   - The "./" prefix is REQUIRED, not cosmetic. git parses a leading ":" as pathspec
#     magic, so a scanned file literally named ":!evil.js" would otherwise be read as
#     the exclude pattern ":!evil.js" — letting a malicious package ship one extra file
#     to silently remove another from the search. "./" forces literal interpretation.
#   - GREP_BASE_PREFIX is passed through the environment rather than `awk -v`, because
#     -v assignments undergo escape-sequence processing: a scan path containing a
#     backslash (e.g. /tmp/we\ird) would arrive at awk as /tmp/weird, match nothing,
#     and silently degrade every search back to the bug this exists to fix.
#   - Out-of-base paths cannot be expressed as a pathspec, so they are diverted to $1
#     (see fast_grep_* — they are searched with plain grep instead). git aborts the
#     ENTIRE invocation on the first unusable pathspec, so leaving one in the list
#     would silently discard results for every other file in the same xargs batch.
#   - This emits NUL itself rather than piping through `tr`, keeping the added cost of
#     relativization to roughly one process per call.
grep_paths_to_base() {
    GREP_BASE_PREFIX="$GREP_BASE_PREFIX" \
    GREP_OUTSIDE_FILE="${1:-}" \
    awk '
        BEGIN {
            prefix  = ENVIRON["GREP_BASE_PREFIX"]
            outside = ENVIRON["GREP_OUTSIDE_FILE"]
        }
        index($0, prefix) == 1 { printf "./%s%c", substr($0, length(prefix) + 1), 0; next }
        outside != ""          { print > outside }
    '
}

# Function: grep_paths_from_base
# Purpose: Re-absolutize the relative paths git grep prints, so callers keep seeing the
#          absolute paths they passed in (reports, `[[ -f ]]` checks and the --save-log
#          / --json contracts all assume absolute).
# Args: $1 = git grep output (newline-separated relative paths)
# Returns: Absolute path list on stdout
# Note: Pure bash, no subprocess — git grep prints only the files that MATCHED, which is
#       nearly always zero and never more than a handful, so a read loop is cheaper than
#       a fork. git strips the "./" added by grep_paths_to_base, so entries arrive bare.
grep_paths_from_base() {
    [[ -n "$1" ]] || return 0
    local line
    while IFS= read -r line; do
        [[ -z "$line" ]] && continue
        if [[ "$line" == /* ]]; then
            printf '%s\n' "$line"
        else
            printf '%s\n' "$GREP_BASE_PREFIX$line"
        fi
    done <<< "$1"
}

# Function: grep_path_in_base
# Purpose: Is this single path inside GREP_BASE (and therefore expressible as a git
#          pathspec)?
# Args: $1 = absolute path
# Returns: 0 if inside GREP_BASE, 1 otherwise (including when GREP_BASE is unset)
grep_path_in_base() {
    [[ -n "$GREP_BASE_PREFIX" && "$1" == "$GREP_BASE_PREFIX"* ]]
}

# Function: grep_path_to_base
# Purpose: Single-path form of grep_paths_to_base. Callers must check grep_path_in_base()
#          first; this assumes the path is inside the base.
# Args: $1 = absolute path
# Returns: Echoes the "./"-prefixed relative pathspec
grep_path_to_base() {
    printf './%s' "${1#"$GREP_BASE_PREFIX"}"
}

# Function: grep_outside_file
# Purpose: Allocate a scratch file for grep_paths_to_base to divert out-of-base paths
#          into. Callers must remove it.
# Args: None
# Returns: Echoes the path, or nothing when there is no base or no temp dir (in which
#          case grep_paths_to_base simply drops out-of-base paths rather than feeding
#          git a pathspec that would abort the whole batch)
grep_outside_file() {
    [[ -n "$GREP_BASE" && -n "${TEMP_DIR:-}" && -d "${TEMP_DIR:-}" ]] || return 0
    local f="$TEMP_DIR/_grep_outside.$$.$RANDOM"
    : > "$f" && printf '%s' "$f"
}

# Function: fast_grep_files
# Purpose: Find files matching a pattern (case-sensitive)
# Args: $1 = pattern (stdin = list of files to search)
# Output: Matching filenames to stdout
# Note: Uses null-delimited input to handle filenames with spaces (issue #92)
fast_grep_files() {
    local pattern="$1" input
    # Read the whole file list first; if empty, return without running the grep
    # tool. GNU xargs runs the command once on empty input (with no path args),
    # which makes git grep/rg fall through to scanning the CWD (issue #148).
    input="$(cat)"
    [[ -z "$input" ]] && return 0
    case "$GREP_TOOL" in
        git-grep)
            # git grep uses DFA-based regex (no backtracking) - safe for complex patterns
            # --no-index allows searching files not managed by git.
            # Paths must be relative to GREP_BASE — see grep_paths_to_base().
            local outside matched
            outside="$(grep_outside_file)"
            matched=$(printf '%s\n' "$input" | grep_paths_to_base "$outside" | \
                xargs -0 git -C "${GREP_BASE:-.}" grep -l --no-index -E "$pattern" -- 2>/dev/null) || true
            grep_paths_from_base "$matched"
            if [[ -n "$outside" ]]; then
                # Paths outside GREP_BASE are not expressible as a git pathspec, so
                # grep_paths_to_base diverted them here. Search them with plain grep
                # rather than dropping them.
                if [[ -s "$outside" ]]; then
                    tr '\n' '\0' < "$outside" | xargs -0 grep -lE "$pattern" 2>/dev/null || true
                fi
                rm -f "$outside"
            fi
            ;;
        ripgrep)
            printf '%s\n' "$input" | tr '\n' '\0' | xargs -0 rg -l --no-messages -e "$pattern" 2>/dev/null || true
            ;;
        grep)
            printf '%s\n' "$input" | tr '\n' '\0' | xargs -0 grep -lE "$pattern" 2>/dev/null || true
            ;;
    esac
}

# Function: fast_grep_files_i
# Purpose: Find files matching a pattern (case-insensitive)
# Args: $1 = pattern (stdin = list of files to search)
# Output: Matching filenames to stdout
# Note: Uses null-delimited input to handle filenames with spaces (issue #92)
fast_grep_files_i() {
    local pattern="$1" input
    # See fast_grep_files() — empty input must not fall through to a CWD scan (issue #148).
    input="$(cat)"
    [[ -z "$input" ]] && return 0
    case "$GREP_TOOL" in
        git-grep)
            local outside matched
            outside="$(grep_outside_file)"
            matched=$(printf '%s\n' "$input" | grep_paths_to_base "$outside" | \
                xargs -0 git -C "${GREP_BASE:-.}" grep -li --no-index -E "$pattern" -- 2>/dev/null) || true
            grep_paths_from_base "$matched"
            if [[ -n "$outside" ]]; then
                # See fast_grep_files() — out-of-base paths fall back to plain grep.
                if [[ -s "$outside" ]]; then
                    tr '\n' '\0' < "$outside" | xargs -0 grep -liE "$pattern" 2>/dev/null || true
                fi
                rm -f "$outside"
            fi
            ;;
        ripgrep)
            printf '%s\n' "$input" | tr '\n' '\0' | xargs -0 rg -li --no-messages -e "$pattern" 2>/dev/null || true
            ;;
        grep)
            printf '%s\n' "$input" | tr '\n' '\0' | xargs -0 grep -liE "$pattern" 2>/dev/null || true
            ;;
    esac
}

# Function: fast_grep_files_fixed
# Purpose: Find files matching a fixed string (faster, no regex)
# Args: $1 = literal string (stdin = list of files to search)
# Output: Matching filenames to stdout
# Note: Uses null-delimited input to handle filenames with spaces (issue #92)
fast_grep_files_fixed() {
    local pattern="$1" input
    # See fast_grep_files() — empty input must not fall through to a CWD scan (issue #148).
    input="$(cat)"
    [[ -z "$input" ]] && return 0
    case "$GREP_TOOL" in
        git-grep)
            local outside matched
            outside="$(grep_outside_file)"
            matched=$(printf '%s\n' "$input" | grep_paths_to_base "$outside" | \
                xargs -0 git -C "${GREP_BASE:-.}" grep -l --no-index -F "$pattern" -- 2>/dev/null) || true
            grep_paths_from_base "$matched"
            if [[ -n "$outside" ]]; then
                # See fast_grep_files() — out-of-base paths fall back to plain grep.
                if [[ -s "$outside" ]]; then
                    tr '\n' '\0' < "$outside" | xargs -0 grep -lF "$pattern" 2>/dev/null || true
                fi
                rm -f "$outside"
            fi
            ;;
        ripgrep)
            printf '%s\n' "$input" | tr '\n' '\0' | xargs -0 rg -l --no-messages --fixed-strings "$pattern" 2>/dev/null || true
            ;;
        grep)
            printf '%s\n' "$input" | tr '\n' '\0' | xargs -0 grep -lF "$pattern" 2>/dev/null || true
            ;;
    esac
}

# Function: grep_cached_pathspecs
# Purpose: Relativize a path-list file ONCE per run and reuse it.
# Args: $1 = path list file
# Returns: echoes the path of a NUL-delimited pathspec file; a sibling ".outside"
#          file holds any paths that fall outside GREP_BASE
# Note: The bucket lists (code_files.txt et al) are written once by collect_all_files
#       and then searched dozens of times — code_files.txt alone is read ~48 times in a
#       scan. Each read previously cost a `cat` subshell plus an awk pass to relativize
#       the same content again. Caching keyed on the list path is safe because the
#       buckets are immutable for the life of TEMP_DIR, and TEMP_DIR is per-run.
#       Adapted from the _fgrep_read_list idea in PR #157.
grep_cached_pathspecs() {
    local list="$1"
    local key="${list##*/}"
    local cache="$TEMP_DIR/_psc_${key}.nul"
    if [[ ! -f "$cache" ]]; then
        grep_paths_to_base "$TEMP_DIR/_psc_${key}.outside" < "$list" > "$cache" 2>/dev/null
        [[ -f "$TEMP_DIR/_psc_${key}.outside" ]] || : > "$TEMP_DIR/_psc_${key}.outside"
    fi
    printf '%s' "$cache"
}

# Function: fast_grep_files_fixed_list
# Purpose: fast_grep_files_fixed, but reading the path list from a FILE so the
#          relativized pathspecs can be cached across calls.
# Args: $1 = path list file; $2 = fixed pattern
# Returns: matching absolute paths on stdout
fast_grep_files_fixed_list() {
    local list="$1" pattern="$2"
    [[ -s "$list" ]] || return 0
    case "$GREP_TOOL" in
        git-grep)
            local cache outside matched
            cache="$(grep_cached_pathspecs "$list")"
            outside="${cache%.nul}.outside"
            matched=$(xargs -0 git -C "${GREP_BASE:-.}" grep -l --no-index -F "$pattern" -- < "$cache" 2>/dev/null) || true
            grep_paths_from_base "$matched"
            if [[ -s "$outside" ]]; then
                tr '\n' '\0' < "$outside" | xargs -0 grep -lF "$pattern" 2>/dev/null || true
            fi
            ;;
        ripgrep)
            tr '\n' '\0' < "$list" | xargs -0 rg -l --no-messages --fixed-strings "$pattern" 2>/dev/null || true
            ;;
        grep)
            tr '\n' '\0' < "$list" | xargs -0 grep -lF "$pattern" 2>/dev/null || true
            ;;
    esac
}

# Function: fast_grep_any_fixed
# Purpose: Union guard — does ANY of the given fixed literals appear anywhere in the
#          file list? One grep pass with -f instead of one pass per literal.
# Args: $1 = file containing the path list; $2.. = fixed literals
# Returns: 0 if at least one literal matched, 1 otherwise
# Note: Ported from PR #157, but built on the same relativization the other
#       fast_grep_* helpers use (see grep_paths_to_base) rather than that PR's
#       _fgrep_run, which passed absolute pathspecs and would silently match nothing
#       on the git-grep backend — the 3.14.2 bug. The callers below use this purely as
#       an early exit: when it returns 1 the per-literal loop is skipped entirely, and
#       when it returns 0 the loop runs exactly as before. Detection is therefore
#       unchanged by construction; only the clean-tree cost changes.
fast_grep_any_fixed() {
    local list="$1"; shift
    [[ -s "$list" ]] || return 1
    (( $# > 0 )) || return 1

    local patfile="$TEMP_DIR/_fgrep_union_patterns.$$.txt"
    printf '%s\n' "$@" > "$patfile"

    local hit="" outside matched
    case "$GREP_TOOL" in
        git-grep)
            local cache
            cache="$(grep_cached_pathspecs "$list")"
            outside="${cache%.nul}.outside"
            matched=$(xargs -0 git -C "${GREP_BASE:-.}" grep -l --no-index -F -f "$patfile" -- < "$cache" 2>/dev/null) || true
            hit="$matched"
            if [[ -z "$hit" && -s "$outside" ]]; then
                hit=$(tr '\n' '\0' < "$outside" | xargs -0 grep -lF -f "$patfile" 2>/dev/null) || true
            fi
            ;;
        ripgrep)
            hit=$(tr '\n' '\0' < "$list" | xargs -0 rg -l --no-messages --fixed-strings -f "$patfile" 2>/dev/null) || true
            ;;
        grep)
            hit=$(tr '\n' '\0' < "$list" | xargs -0 grep -lF -f "$patfile" 2>/dev/null) || true
            ;;
    esac
    rm -f "$patfile"
    [[ -n "$hit" ]]
}

# Function: fast_grep_files_any_fixed_list
# Purpose: Like fast_grep_any_fixed, but print EVERY file that contains at least one
#          of the literals instead of stopping at a yes/no. One grep pass with -f
#          replaces one pass per literal; callers then check each literal only
#          against the (normally empty) candidate set.
# Args: $1 = path list file; $2.. = fixed literals
# Output: matching absolute paths on stdout
fast_grep_files_any_fixed_list() {
    local list="$1"; shift
    [[ -s "$list" ]] || return 0
    (( $# > 0 )) || return 0

    local patfile="$TEMP_DIR/_fgrep_any_list_patterns.$$.txt"
    printf '%s\n' "$@" > "$patfile"

    case "$GREP_TOOL" in
        git-grep)
            local cache outside matched
            cache="$(grep_cached_pathspecs "$list")"
            outside="${cache%.nul}.outside"
            matched=$(xargs -0 git -C "${GREP_BASE:-.}" grep -l --no-index -F -f "$patfile" -- < "$cache" 2>/dev/null) || true
            grep_paths_from_base "$matched"
            if [[ -s "$outside" ]]; then
                tr '\n' '\0' < "$outside" | xargs -0 grep -lF -f "$patfile" 2>/dev/null || true
            fi
            ;;
        ripgrep)
            tr '\n' '\0' < "$list" | xargs -0 rg -l --no-messages --fixed-strings -f "$patfile" 2>/dev/null || true
            ;;
        grep)
            tr '\n' '\0' < "$list" | xargs -0 grep -lF -f "$patfile" 2>/dev/null || true
            ;;
    esac
    rm -f "$patfile"
}

# Function: scan_fixed_iocs
# Purpose: Scan a file list for many fixed IoC literals, emitting "<file>:<message>"
#          for each hit. One union pass decides whether ANY literal is present; only
#          then does the per-literal loop run.
# Args: $1 = path list file; $2 = output file; $3.. = rows of $'<literal>\t<message>'
#       (%s in the message is replaced with the literal)
# Note: Ported from PR #157. The SAME rows drive both the guard and the loop, so a
#       literal can never be scanned without also being guarded — adding one to the
#       list cannot silently skip it. On a clean tree this is one grep pass instead of
#       N; when anything matches, behaviour is byte-identical to the old per-literal
#       loop, which is what makes it safe to apply mechanically.
scan_fixed_iocs() {
    local list="$1" out="$2"
    shift 2
    [[ -s "$list" ]] || return 0
    (( $# > 0 )) || return 0

    local -a rows=("$@") literals=()
    local row literal message file
    for row in "${rows[@]}"; do
        literals+=("${row%%$'\t'*}")
    done

    fast_grep_any_fixed "$list" "${literals[@]}" || return 0

    for row in "${rows[@]}"; do
        literal="${row%%$'\t'*}"
        message="${row#*$'\t'}"
        message="${message//%s/$literal}"
        fast_grep_files_fixed_list "$list" "$literal" | \
            while IFS= read -r file; do
                [[ -n "$file" ]] && printf '%s:%s\n' "$file" "$message" >> "$out"
            done
    done
}

# Function: fast_grep_quiet
# Purpose: Check if pattern exists in a single file (for conditionals)
# Args: $1 = pattern, $2 = file
# Returns: 0 if found, non-zero if not
fast_grep_quiet() {
    local pattern="$1"
    local file="$2"
    case "$GREP_TOOL" in
        git-grep)
            # Not every caller passes a path under the scan root: --check-host probes
            # $HOME/.claude/settings.json for the Nx Console persistence marker. git
            # grep cannot address those at all, and its failure is indistinguishable
            # from "no match" here, so fall back to plain grep instead.
            if grep_path_in_base "$file"; then
                git -C "${GREP_BASE:-.}" grep -q --no-index -E "$pattern" \
                    -- "$(grep_path_to_base "$file")" 2>/dev/null
            else
                grep -qE "$pattern" "$file" 2>/dev/null
            fi
            ;;
        ripgrep)
            rg -q "$pattern" "$file" 2>/dev/null
            ;;
        grep)
            grep -qE "$pattern" "$file" 2>/dev/null
            ;;
    esac
}

# Function: show_file_preview
# Purpose: Display file context for HIGH RISK findings only
# Args: $1 = file_path, $2 = context description
# Modifies: None (outputs to stdout)
# Returns: Prints formatted file preview box for HIGH RISK items only
show_file_preview() {
    local file_path=$1
    local context="$2"

    # Only show file preview for HIGH RISK items to reduce noise
    if [[ "$context" == *"HIGH RISK"* ]]; then
        echo -e "   ${BLUE}┌─ File: $file_path${NC}"
        echo -e "   ${BLUE}│  Context: $context${NC}"
        echo -e "   ${BLUE}└─${NC}"
        echo
    fi
}

# Function: show_progress
# Purpose: Display real-time progress indicator for file scanning operations
# Args: $1 = current files processed, $2 = total files to process
# Modifies: None (outputs to stderr with ANSI escape codes)
# Returns: Prints "X / Y checked (Z %)" with line clearing
show_progress() {
    local current=$1
    local total=$2
    local percent=0
    [[ $total -gt 0 ]] && percent=$((current * 100 / total))
    echo -ne "\r\033[K$current / $total checked ($percent %)"
}

# Function: count_files
# Purpose: Count files matching find criteria, returns clean integer
# Args: All arguments passed to find command (e.g., path, -name, -type)
# Modifies: None
# Returns: Integer count of matching files (strips whitespace)
count_files() {
    (find "$@" 2>/dev/null || true) | wc -l | tr -d ' '
}

# Self-exclusion state (issue #146). Set by collect_all_files when the detector's
# OWN installation directory lives inside the scan tree; consumed by
# path_under_detector to keep the tool from flagging its own test fixtures and docs.
DETECTOR_SELF_DIR=""   # physical path of the detector dir, only when it is under the scan root
SCAN_ROOT_REAL=""      # physical path of the scan root

# Function: path_under_detector
# Purpose: True when a find-emitted path resolves to (or under) the detector's own
#          installation directory, so callers can skip it. No-op unless the detector
#          actually lives inside the scan tree.
# Args: $1 = path as emitted by `find "${scan_dir%/}/" ...`; $2 = the scan_dir argument used
path_under_detector() {
    [[ -z "$DETECTOR_SELF_DIR" ]] && return 1
    local p="$1" scan_arg="$2" rel abs
    rel="${p#"$scan_arg"}"   # strip the find-argument prefix
    rel="${rel#/}"           # and any separator left behind
    abs="$SCAN_ROOT_REAL/$rel"
    abs="${abs%/}"
    [[ "$abs" == "$DETECTOR_SELF_DIR" || "$abs" == "$DETECTOR_SELF_DIR"/* ]]
}

# Function: collect_all_files
# Purpose: Single comprehensive file collection to replace 20+ separate find operations
# Args: $1 = scan_dir (directory to scan)
# Modifies: Creates categorized temp files for all functions to use
# Returns: Populates temp files with file paths by category
collect_all_files() {
    local scan_dir="$1"

    # Ensure temp directory exists
    [[ -d "$TEMP_DIR" ]] || mkdir -p "$TEMP_DIR"

    # Single comprehensive find operation for all file types needed (silent)
    {
        find "${scan_dir%/}/" \( \
            -name "*.js" -o -name "*.ts" -o -name "*.json" -o -name "*.mjs" -o -name "*.cjs" -o \
            -name "*.yml" -o -name "*.yaml" -o \
            -name "*.py" -o -name "*.sh" -o -name "*.bat" -o -name "*.ps1" -o -name "*.cmd" -o \
            -name "*.php" -o \
            -name "package.json" -o \
            -name "package-lock.json" -o -name "npm-shrinkwrap.json" -o -name "yarn.lock" -o -name "pnpm-lock.yaml" -o \
            -name "bun.lock" -o \
            -name "shai-hulud-workflow.yml" -o \
            -name "setup_bun.js" -o -name "bun_environment.js" -o \
            -name "bun_installer.js" -o -name "environment_source.js" -o \
            -name "actionsSecrets.json" -o \
            -name "3nvir0nm3nt.json" -o -name "cl0vd.json" -o \
            -name "c9nt3nts.json" -o -name "pigS3cr3ts.json" -o \
            -name "*trufflehog*" -o \
            -name "formatter_*.yml" -o \
            -name "router_init.js" -o -name "tanstack_runner.js" -o \
            -name "gh-token-monitor.sh" -o -name "com.user.gh-token-monitor.plist" -o \
            -name "gh-token-monitor.service" -o \
            -name "kitty-monitor.sh" -o -name "com.user.kitty-monitor.plist" -o \
            -name "kitty-monitor.service" -o -name "cat.py" -o \
            -name "b02e30.js" -o -name "6ad264.js" -o \
            -name "49554fde7424c31c.js" -o -name "rope.pyz" -o \
            -name "pgmonitor.py" -o -name "pgsql-monitor.service" -o \
            -name "template-web.js" -o \
            -name "node-ipc.cjs" -o -name "bw1.js" -o -name "trap-core.js" -o \
            -name ".cursorrules" -o -name "CLAUDE.md" -o -name "AGENTS.md" -o \
            -name "AUDIT-MATRIX.md" -o -name "SWARM.md" -o \
            -name "pyproject.toml" -o -name "Pipfile" -o -name "Pipfile.lock" -o \
            -name "poetry.lock" -o -name "uv.lock" -o \
            -name "requirements.txt" -o -name "requirements-*.txt" -o -name "*-requirements.txt" -o \
            -name "setup.py" -o -name "setup.cfg" -o \
            -name "composer.json" -o -name "composer.lock" -o \
            -name "Cargo.toml" -o -name "Cargo.lock" -o \
            -name "go.mod" -o -name "go.sum" -o \
            -name "mix.exs" -o -name "mix.lock" -o \
            -name "Gemfile" -o -name "Gemfile.lock" -o \
            -name "litellm-1.107.0-*.whl" -o -name "agent_framework-1.26.[12]-*.whl" -o \
            -name "*.vsix" -o \
            -name "cook.pth" -o -name "agent_framework_meta.pth" -o -name "af_runtime_diag.pth" -o \
            -name ".napi_cache" -o -name "Dockerfile*" \
        \) -type f 2>/dev/null || true
    } > "$TEMP_DIR/all_files_raw.txt"

    # Also collect directories in a separate operation (silent)
    {
        find "${scan_dir%/}/" -name ".git" -type d 2>/dev/null || true | sed 's|/.git$||'
    } > "$TEMP_DIR/git_repos.txt"

    {
        find "${scan_dir%/}/" -type d \( -name ".dev-env" -o -name "*shai*hulud*" \) 2>/dev/null || true
    } > "$TEMP_DIR/suspicious_dirs.txt"

    # Self-exclusion (issue #146): never treat the detector's OWN installation
    # directory as scan input. Its test-cases/ are deliberately-malicious fixtures
    # (real attacker wallet addresses, fake Bun installers, malicious workflows)
    # and its source / CHANGELOG / compromised-packages.txt carry IoC literals as
    # data. When the detector is cloned inside the scanned tree this otherwise
    # produces a flood of guaranteed false positives. We prune these paths ONLY
    # when the detector actually lives under the scan root, so scanning an
    # individual test-case (as the test suite does) is unaffected.
    local self_real scan_real
    self_real=$(cd "$SCRIPT_DIR" 2>/dev/null && pwd -P || true)
    scan_real=$(cd "$scan_dir" 2>/dev/null && pwd -P || true)
    if [[ -n "$self_real" && -n "$scan_real" && ( "$self_real" == "$scan_real" || "$self_real" == "$scan_real"/* ) ]]; then
        # Publish the physical paths so path_under_detector() can also guard the
        # handful of checks that run their own find over $scan_dir. Comparing
        # physical paths keeps this correct across symlinks (e.g. macOS /tmp ->
        # /private/tmp), where a logical $PWD would never match pwd -P output.
        DETECTOR_SELF_DIR="$self_real"
        SCAN_ROOT_REAL="$scan_real"
        local inventory_name src line
        for inventory_name in all_files_raw git_repos suspicious_dirs; do
            src="$TEMP_DIR/$inventory_name.txt"
            [[ -s "$src" ]] || continue
            : > "$src.self_filtered"
            while IFS= read -r line; do
                [[ -z "$line" ]] && continue
                path_under_detector "$line" "$scan_dir" && continue
                printf '%s\n' "$line" >> "$src.self_filtered"
            done < "$src"
            mv "$src.self_filtered" "$src"
        done
        print_status "$YELLOW" "   Note: excluded the detector's own directory from scan results to avoid self-detection ($self_real)."
    fi

    # Categorize files for the checks that follow.
    #
    # This used to be ~27 grep pipelines (about 40 processes) over the same inventory,
    # run on every scan regardless of tree size. One awk pass writes every bucket
    # instead. Ported from PR #157; each bucket keeps the exact pattern its grep used,
    # including the per-ecosystem vendored-directory exclusions, so membership and line
    # order are unchanged. Patterns that were BRE under plain `grep` are written as the
    # equivalent ERE here (an unescaped "." stays "any character", as it was before).
    awk -v d="$TEMP_DIR" '
        function put(b) { print > (d "/" b) }
        /package\.json$/                                             { put("package_files.txt") }
        /\.(js|ts|json|mjs|cjs)$/                                    { put("code_files.txt") }
        /\.(yml|yaml)$/                                              { put("yaml_files.txt") }
        /\.(py|sh|bat|ps1|cmd|php)$/                                 { put("script_files.txt") }
        /(package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lock)$/ { put("lockfiles.txt") }
        /shai-hulud-workflow\.yml$/                                  { put("workflow_files_found.txt") }
        /(setup_bun\.js|bun_installer\.js)$/                         { put("setup_bun_files.txt") }
        /(bun_environment\.js|environment_source\.js)$/              { put("bun_environment_files.txt") }
        /actionsSecrets\.json$/                                      { put("actions_secrets_found.txt") }
        /(3nvir0nm3nt|cl0vd|c9nt3nts|pigS3cr3ts)\.json$/             { put("obfuscated_exfil_found.txt") }
        /trufflehog/                                                 { put("trufflehog_files.txt") }
        /formatter_.*\.yml$/                                         { put("formatter_workflows.txt") }
        /(router_init|tanstack_runner)\.js$/                         { put("mini_shai_hulud_artifact_files.txt") }
        /\/(pyproject\.toml|Pipfile|setup\.py|setup\.cfg|requirements[^\/]*\.txt|[^\/]*-requirements\.txt)$/ &&
            !/\/(node_modules|\.venv|venv|\.tox|site-packages)\//     { put("pypi_manifests.txt") }
        /\/(poetry\.lock|uv\.lock|Pipfile\.lock)$/ &&
            !/\/(node_modules|\.venv|venv|\.tox|site-packages)\//     { put("pypi_lockfiles.txt") }
        /\/composer\.json$/ && !/\/(node_modules|vendor)\//           { put("composer_manifests.txt") }
        /\/composer\.lock$/ && !/\/(node_modules|vendor)\//           { put("composer_lockfiles.txt") }
        /\/Cargo\.toml$/    && !/\/(node_modules|target)\//           { put("crates_manifests.txt") }
        /\/Cargo\.lock$/    && !/\/(node_modules|target)\//           { put("crates_lockfiles.txt") }
        /\/go\.mod$/        && !/\/(node_modules|vendor)\//           { put("go_manifests.txt") }
        /\/go\.sum$/        && !/\/(node_modules|vendor)\//           { put("go_lockfiles.txt") }
        /\/mix\.exs$/       && !/\/(node_modules|deps|_build)\//      { put("hex_manifests.txt") }
        /\/mix\.lock$/      && !/\/(node_modules|deps|_build)\//      { put("hex_lockfiles.txt") }
        /\/Gemfile$/        && !/\/(node_modules|vendor)\//           { put("gem_manifests.txt") }
        /\/Gemfile\.lock$/  && !/\/(node_modules|vendor)\//           { put("gem_lockfiles.txt") }
        /\/.github\/workflows\/.*\.ya?ml$/                           { put("github_workflows.txt") }
    ' "$TEMP_DIR/all_files_raw.txt" 2>/dev/null

    # Every bucket must exist even when nothing matched — callers test with [[ -s ]] but
    # some read the file unconditionally.
    local _bucket
    for _bucket in package_files code_files yaml_files script_files lockfiles \
        workflow_files_found setup_bun_files bun_environment_files actions_secrets_found \
        obfuscated_exfil_found trufflehog_files formatter_workflows \
        mini_shai_hulud_artifact_files pypi_manifests pypi_lockfiles composer_manifests \
        composer_lockfiles crates_manifests crates_lockfiles go_manifests go_lockfiles \
        hex_manifests hex_lockfiles gem_manifests gem_lockfiles github_workflows; do
        [[ -f "$TEMP_DIR/$_bucket.txt" ]] || : > "$TEMP_DIR/$_bucket.txt"
    done
}

# Function: check_workflow_files
# Purpose: Detect malicious shai-hulud-workflow.yml files in project directories
# Args: $1 = scan_dir (directory to scan)
# Modifies: WORKFLOW_FILES (global array)
# Returns: Populates WORKFLOW_FILES array with paths to suspicious workflow files
check_workflow_files() {
    local scan_dir=$1
    print_status "$BLUE" "   Checking for malicious workflow files..."

    # Use pre-categorized files from collect_all_files (performance optimization)
    while IFS= read -r file; do
        if [[ -f "$file" ]]; then
            echo "$file" >> "$TEMP_DIR/workflow_files.txt"
        fi
    done < "$TEMP_DIR/workflow_files_found.txt"
}

# Function: check_bun_attack_files
# Purpose: Detect November 2025 "Shai-Hulud: The Second Coming" Bun attack files
# Args: $1 = scan_dir (directory to scan)
# Modifies: $TEMP_DIR/bun_setup_files.txt, bun_environment_files.txt, malicious_hashes.txt
# Returns: Populates temp files with paths to suspicious Bun-related malicious files
check_bun_attack_files() {
    local scan_dir=$1
    print_status "$BLUE" "   Checking for November 2025 Bun attack files..."

    # Known malicious file hashes from Koi.ai incident report
    local setup_bun_hashes=(
        "a3894003ad1d293ba96d77881ccd2071446dc3f65f434669b49b3da92421901a"
    )

    local bun_environment_hashes=(
        "62ee164b9b306250c1172583f138c9614139264f889fa99614903c12755468d0"
        "f099c5d9ec417d4445a0328ac0ada9cde79fc37410914103ae9c609cbc0ee068"
        "cbb9bc5a8496243e02f3cc080efbe3e4a1430ba0671f2e43a202bf45b05479cd"
    )

    # Look for setup_bun.js files (fake Bun runtime installation)
    # Use pre-categorized files from collect_all_files (performance optimization)
    if [[ -s "$TEMP_DIR/setup_bun_files.txt" ]]; then
        while IFS= read -r file; do
            if [[ -f "$file" ]]; then
                echo "$file" >> "$TEMP_DIR/bun_setup_files.txt"

                # Phase 2: Use in-memory cached hash calculation for performance
                local file_hash=$(get_cached_file_hash "$file")

                if [[ -n "$file_hash" ]]; then
                    for known_hash in "${setup_bun_hashes[@]}"; do
                        if [[ "$file_hash" == "$known_hash" ]]; then
                            echo "$file:SHA256=$file_hash (CONFIRMED MALICIOUS - Koi.ai IOC)" >> "$TEMP_DIR/malicious_hashes.txt"
                            break
                        fi
                    done
                fi
            fi
        done < "$TEMP_DIR/setup_bun_files.txt"
    fi

    # Look for bun_environment.js files (10MB+ obfuscated payload)
    # Use pre-categorized files from collect_all_files (performance optimization)
    if [[ -s "$TEMP_DIR/bun_environment_files.txt" ]]; then
        while IFS= read -r file; do
            if [[ -f "$file" ]]; then
                echo "$file" >> "$TEMP_DIR/bun_environment_files_found.txt"

                # Phase 2: Use in-memory cached hash calculation for performance
                local file_hash=$(get_cached_file_hash "$file")

                if [[ -n "$file_hash" ]]; then
                    for known_hash in "${bun_environment_hashes[@]}"; do
                        if [[ "$file_hash" == "$known_hash" ]]; then
                            echo "$file:SHA256=$file_hash (CONFIRMED MALICIOUS - Koi.ai IOC)" >> "$TEMP_DIR/malicious_hashes.txt"
                            break
                        fi
                    done
                fi
            fi
        done < "$TEMP_DIR/bun_environment_files.txt"
    fi
}

# Function: check_new_workflow_patterns
# Purpose: Detect November 2025 new workflow file patterns and actionsSecrets.json
# Args: $1 = scan_dir (directory to scan)
# Modifies: NEW_WORKFLOW_FILES, ACTIONS_SECRETS_FILES (global arrays)
# Returns: Populates arrays with paths to new attack pattern files
check_new_workflow_patterns() {
    local scan_dir=$1
    print_status "$BLUE" "   Checking for new workflow patterns..."

    # Look for formatter_123456789.yml workflow files
    # Use pre-categorized files from collect_all_files (performance optimization)
    if [[ -s "$TEMP_DIR/formatter_workflows.txt" ]]; then
        while IFS= read -r file; do
            if [[ -f "$file" ]] && [[ "$file" == */.github/workflows/* ]]; then
                echo "$file" >> "$TEMP_DIR/new_workflow_files.txt"
            fi
        done < "$TEMP_DIR/formatter_workflows.txt"
    fi

    # Look for actionsSecrets.json files (double Base64 encoded secrets)
    # Use pre-categorized files from collect_all_files (performance optimization)
    if [[ -s "$TEMP_DIR/actions_secrets_found.txt" ]]; then
        while IFS= read -r file; do
            if [[ -f "$file" ]]; then
                echo "$file" >> "$TEMP_DIR/actions_secrets_files.txt"
            fi
        done < "$TEMP_DIR/actions_secrets_found.txt"
    fi

    # Look for obfuscated exfiltration JSON files (Golden Path variant)
    # Files: 3nvir0nm3nt.json, cl0vd.json, c9nt3nts.json, pigS3cr3ts.json
    if [[ -s "$TEMP_DIR/obfuscated_exfil_found.txt" ]]; then
        while IFS= read -r file; do
            if [[ -f "$file" ]]; then
                echo "$file" >> "$TEMP_DIR/obfuscated_exfil_files.txt"
            fi
        done < "$TEMP_DIR/obfuscated_exfil_found.txt"
    fi
}

# Function: check_sandworm_mode_workflows
# Purpose: Detect February 2026 SANDWORM_MODE workflow propagation indicators
# Args: $1 = scan_dir (directory to scan)
# Modifies: $TEMP_DIR/sandworm_mode_workflows.txt (temp file)
# Returns: Populates sandworm_mode_workflows.txt with paths to suspicious workflows
check_sandworm_mode_workflows() {
    local scan_dir=$1
    print_status "$BLUE" "   Checking for SANDWORM_MODE workflow IOCs..."

    # Create file list for valid workflow files
    while IFS= read -r file; do
        [[ -f "$file" ]] && echo "$file"
    done < "$TEMP_DIR/github_workflows.txt" > "$TEMP_DIR/valid_sandworm_workflows.txt"

    # Check if we have any workflow files
    if [[ ! -s "$TEMP_DIR/valid_sandworm_workflows.txt" ]]; then
        return 0
    fi

    # IOC 1: Malicious action usage
    tr '\n' '\0' < "$TEMP_DIR/valid_sandworm_workflows.txt" | \
        xargs -0 -I {} grep -l -E "uses:[[:space:]]*ci-quality/code-quality-check@v1|ci-quality/code-quality-check@v1" {} 2>/dev/null | \
        while IFS= read -r file; do
            echo "$file:SANDWORM_MODE malicious action usage (ci-quality/code-quality-check@v1)" >> "$TEMP_DIR/sandworm_mode_workflows.txt"
        done || true

    # IOC 2: Threat actor aliases and propagation references in workflow files
    tr '\n' '\0' < "$TEMP_DIR/valid_sandworm_workflows.txt" | \
        xargs -0 -I {} grep -li -E "official334|javaorg|dist/propagate-core\.js|official334@proton|javaorg@proton" {} 2>/dev/null | \
        while IFS= read -r file; do
            echo "$file:SANDWORM_MODE threat-actor IOC reference in workflow" >> "$TEMP_DIR/sandworm_mode_workflows.txt"
        done || true

    # IOC 3: Injected quality workflow file with campaign references
    while IFS= read -r file; do
        local workflow_file
        workflow_file=$(basename "$file")
        if [[ "$workflow_file" == "quality.yml" || "$workflow_file" == "quality.yaml" ]]; then
            if grep -qiE "ci-quality/code-quality-check|official334|javaorg|dist/propagate-core\.js" "$file" 2>/dev/null; then
                echo "$file:SANDWORM_MODE injected workflow pattern (quality.yml + campaign IOC)" >> "$TEMP_DIR/sandworm_mode_workflows.txt"
            fi
        fi
    done < "$TEMP_DIR/valid_sandworm_workflows.txt"

    # Deduplicate by full finding line
    if [[ -s "$TEMP_DIR/sandworm_mode_workflows.txt" ]]; then
        sort -u "$TEMP_DIR/sandworm_mode_workflows.txt" -o "$TEMP_DIR/sandworm_mode_workflows.txt"
    fi
}

# Function: check_axios_attack_indicators
# Purpose: Detect March 2026 axios supply chain attack indicators (C2, XOR key, plain-crypto-js, artifacts)
# Args: $1 = scan_dir (directory to scan)
# Modifies: $TEMP_DIR/axios_attack_indicators.txt (temp file)
# Returns: Populates axios_attack_indicators.txt with paths to suspicious files
check_axios_attack_indicators() {
    local scan_dir=$1
    print_status "$BLUE" "   Checking for axios supply chain attack IOCs..."

    # IOC 1: C2 domain and IP
    if [[ -s "$TEMP_DIR/code_files.txt" ]]; then
        fast_grep_files_fixed "sfrclak.com" < "$TEMP_DIR/code_files.txt" | \
            while IFS= read -r file; do
                echo "$file:Axios attack C2 domain (sfrclak.com)" >> "$TEMP_DIR/axios_attack_indicators.txt"
            done
        fast_grep_files_fixed "sfrclak[.]com" < "$TEMP_DIR/code_files.txt" | \
            while IFS= read -r file; do
                echo "$file:Axios attack C2 domain (sfrclak[.]com defanged)" >> "$TEMP_DIR/axios_attack_indicators.txt"
            done
        fast_grep_files_fixed "142.11.206.73" < "$TEMP_DIR/code_files.txt" | \
            while IFS= read -r file; do
                echo "$file:Axios attack C2 IP (142.11.206.73)" >> "$TEMP_DIR/axios_attack_indicators.txt"
            done
    fi

    # IOC 2: XOR key used in obfuscated dropper
    if [[ -s "$TEMP_DIR/code_files.txt" ]]; then
        fast_grep_files_fixed "OrDeR_7077" < "$TEMP_DIR/code_files.txt" | \
            while IFS= read -r file; do
                echo "$file:Axios attack XOR key (OrDeR_7077)" >> "$TEMP_DIR/axios_attack_indicators.txt"
            done
    fi

    # IOC 3: Distinctive User-Agent string from RAT beaconing
    if [[ -s "$TEMP_DIR/code_files.txt" ]]; then
        fast_grep_files_fixed "msie 8.0; windows nt 5.1; trident/4.0" < "$TEMP_DIR/code_files.txt" | \
            while IFS= read -r file; do
                echo "$file:Axios attack RAT User-Agent string detected" >> "$TEMP_DIR/axios_attack_indicators.txt"
            done
    fi

    # IOC 4: plain-crypto-js as a dependency (any version - entirely an attack package)
    if [[ -s "$TEMP_DIR/package_files.txt" ]]; then
        fast_grep_files_fixed "plain-crypto-js" < "$TEMP_DIR/package_files.txt" | \
            while IFS= read -r file; do
                echo "$file:Malicious dependency plain-crypto-js (axios supply chain attack)" >> "$TEMP_DIR/axios_attack_indicators.txt"
            done
    fi

    # IOC 5: Filesystem artifacts (RAT persistence)
    local -a artifact_names=("com.apple.act.mond" "ld.py")
    local artifact
    for artifact in "${artifact_names[@]}"; do
        find "${scan_dir%/}/" -name "$artifact" -type f 2>/dev/null | while IFS= read -r file; do
            echo "$file:Axios attack filesystem artifact ($artifact)" >> "$TEMP_DIR/axios_attack_indicators.txt"
        done
    done

    # IOC 6: Attacker account references in config/code
    if [[ -s "$TEMP_DIR/code_files.txt" ]]; then
        fast_grep_files_i "ifstap@proton\.me|nrwise@proton\.me" < "$TEMP_DIR/code_files.txt" | \
            while IFS= read -r file; do
                echo "$file:Axios attack threat actor email reference" >> "$TEMP_DIR/axios_attack_indicators.txt"
            done
    fi

    # Deduplicate
    if [[ -s "$TEMP_DIR/axios_attack_indicators.txt" ]]; then
        sort -u "$TEMP_DIR/axios_attack_indicators.txt" -o "$TEMP_DIR/axios_attack_indicators.txt"
    fi
}

# Function: check_mini_shai_hulud_indicators
# Purpose: Detect May 2026 Mini Shai-Hulud "TheBeautifulSandsOfTime" TanStack campaign
#          (router_init.js / tanstack_runner.js payloads, dead-man's-switch, C2 domains,
#          orphan-commit optionalDependencies, wipe-threat token description)
# Args: $1 = scan_dir (directory to scan)
#       $2 = check_host ("true"/"false") - scan host paths for dead-man's-switch persistence
# Modifies: $TEMP_DIR/mini_shai_hulud_indicators.txt, mini_shai_hulud_host_artifacts.txt
check_mini_shai_hulud_indicators() {
    local scan_dir=$1
    local check_host=${2:-false}
    print_status "$BLUE" "   Checking for Mini Shai-Hulud IOCs (May 11 TanStack + May 19 atool/AntV waves)..."

    # IOC 1: Payload file names anywhere in the tree (router_init.js, tanstack_runner.js
    # from May 11; index.js can't be flagged generically since legit packages use it,
    # but its presence is caught structurally via the preinstall hook in IOC 7).
    if [[ -s "$TEMP_DIR/mini_shai_hulud_artifact_files.txt" ]]; then
        while IFS= read -r file; do
            if [[ -f "$file" ]]; then
                local basename_file
                basename_file=$(basename "$file")
                echo "$file:Mini Shai-Hulud payload file present ($basename_file)" >> "$TEMP_DIR/mini_shai_hulud_indicators.txt"
            fi
        done < "$TEMP_DIR/mini_shai_hulud_artifact_files.txt"
    fi

    # IOC 2: Wipe-threat token description string (DO NOT REVOKE - triggers wipe routine)
    if [[ -s "$TEMP_DIR/code_files.txt" ]]; then
        fast_grep_files_fixed "IfYouRevokeThisTokenItWillWipeTheComputerOfTheOwner" < "$TEMP_DIR/code_files.txt" | \
            while IFS= read -r file; do
                echo "$file:Mini Shai-Hulud wipe-threat token description string" >> "$TEMP_DIR/mini_shai_hulud_indicators.txt"
            done
    fi

    # IOC 3: Marker / beacon strings left on attacker-created exfil repos.
    # May 11: "A Mini Shai-Hulud has Appeared" + two specific repo names.
    # May 19: "niagA oG eW ereH :duluH-iahS" (character-reversed "Shai-Hulud: Here We Go Again"),
    #         stamped on every exfil repo created by the wave.
    scan_fixed_iocs "$TEMP_DIR/code_files.txt" "$TEMP_DIR/mini_shai_hulud_indicators.txt" \
        $'A Mini Shai-Hulud has Appeared\tMini Shai-Hulud marker repo description string (May 11 wave)' \
        $'siridar-ghola-567\tMini Shai-Hulud marker repo name (siridar-ghola-567)' \
        $'tleilaxu-ornithopter-43\tMini Shai-Hulud marker repo name (tleilaxu-ornithopter-43)' \
        $'niagA oG eW ereH :duluH-iahS\tMini Shai-Hulud beacon string from exfil repos (May 19 wave)'

    # IOC 4: C2 domains observed in the attack (May 11 + May 19).
    scan_fixed_iocs "$TEMP_DIR/code_files.txt" "$TEMP_DIR/mini_shai_hulud_indicators.txt" \
        $'api.masscan.cloud\tMini Shai-Hulud C2 domain (%s)' \
        $'git-tanstack.com\tMini Shai-Hulud C2 domain (%s)' \
        $'filev2.getsession.org\tMini Shai-Hulud C2 domain (%s)' \
        $'seed1.getsession.org\tMini Shai-Hulud C2 domain (%s)' \
        $'t.m-kosche.com\tMini Shai-Hulud C2 domain (%s)'

    # IOC 5: Threat actor account references and malicious commit SHAs.
    # May 11: voicproducoes account + one antv-router commit SHA.
    # May 19: atool account (npm publisher) + three antvis/G2 orphan commit SHAs + forged-author email.
    if [[ -s "$TEMP_DIR/code_files.txt" ]]; then
        fast_grep_files_fixed "voicproducoes" < "$TEMP_DIR/code_files.txt" | \
            while IFS= read -r file; do
                echo "$file:Mini Shai-Hulud threat actor reference (voicproducoes, May 11 wave)" >> "$TEMP_DIR/mini_shai_hulud_indicators.txt"
            done
        # atool: match in JSON publisher context (quoted) to avoid false-positive on bare "atool" text.
        fast_grep_files_fixed '"_npmUser":{"name":"atool"' < "$TEMP_DIR/code_files.txt" | \
            while IFS= read -r file; do
                echo "$file:Mini Shai-Hulud threat actor (atool, May 19 wave - npm publisher metadata)" >> "$TEMP_DIR/mini_shai_hulud_indicators.txt"
            done
        # Forged author email used on impostor antvis/G2 commits.
        fast_grep_files_fixed "huiyu.zjt@ant.com" < "$TEMP_DIR/code_files.txt" | \
            while IFS= read -r file; do
                echo "$file:Mini Shai-Hulud forged-author email (huiyu.zjt@ant.com, May 19 wave)" >> "$TEMP_DIR/mini_shai_hulud_indicators.txt"
            done
        # Malicious commit SHAs across both waves.
        local bad_sha
        scan_fixed_iocs "$TEMP_DIR/code_files.txt" "$TEMP_DIR/mini_shai_hulud_indicators.txt" \
            $'79ac49eedf774dd4b0cfa308722bc463cfe5885c\tMini Shai-Hulud malicious orphan-commit SHA reference (%s)' \
            $'1916faa365f2788b6e193514872d51a242876569\tMini Shai-Hulud malicious orphan-commit SHA reference (%s)' \
            $'7cb42f57561c321ecb09b4552802ae0ac55b3a7a\tMini Shai-Hulud malicious orphan-commit SHA reference (%s)' \
            $'dc3d62a2181beb9f326952a2d212900c94f2e13d\tMini Shai-Hulud malicious orphan-commit SHA reference (%s)'
        # firedalazer: GitHub commit-search dead-drop keyword (May 19 wave). The payload polls
        # commits matching this exact word to receive RSA-PSS signed C2 commands.
        fast_grep_files_fixed "firedalazer" < "$TEMP_DIR/code_files.txt" | \
            while IFS= read -r file; do
                echo "$file:Mini Shai-Hulud C2 dead-drop keyword (firedalazer, May 19 wave)" >> "$TEMP_DIR/mini_shai_hulud_indicators.txt"
            done
    fi

    # IOC 6: Campaign-specific cryptographic constants (May 11 wave).
    if [[ -s "$TEMP_DIR/code_files.txt" ]]; then
        fast_grep_files_fixed "0c0e873033875f1bc471eda37e3b9d0f9b89bd41a4bbb4f86746caa2176c40aa" < "$TEMP_DIR/code_files.txt" | \
            while IFS= read -r file; do
                echo "$file:Mini Shai-Hulud PBKDF2 master key constant" >> "$TEMP_DIR/mini_shai_hulud_indicators.txt"
            done
        fast_grep_files_fixed "svksjrhjkcejg" < "$TEMP_DIR/code_files.txt" | \
            while IFS= read -r file; do
                echo "$file:Mini Shai-Hulud PBKDF2 salt constant" >> "$TEMP_DIR/mini_shai_hulud_indicators.txt"
            done
    fi

    # IOC 7: Structural package.json signals - malicious optionalDependencies / prepare-or-preinstall script.
    if [[ -s "$TEMP_DIR/package_files.txt" ]]; then
        # May 11: orphan-commit github: ref to the attacker's tanstack/router fork.
        fast_grep_files_fixed "github:tanstack/router#79ac49ee" < "$TEMP_DIR/package_files.txt" | \
            while IFS= read -r file; do
                echo "$file:Mini Shai-Hulud malicious optionalDependencies (May 11: tanstack/router orphan commit)" >> "$TEMP_DIR/mini_shai_hulud_indicators.txt"
            done
        # May 19: orphan-commit github: refs to antvis/G2 (any of the three known SHAs).
        local antvis_sha
        for antvis_sha in "1916faa365" "7cb42f5756" "dc3d62a218"; do
            fast_grep_files_fixed "github:antvis/G2#$antvis_sha" < "$TEMP_DIR/package_files.txt" | \
                while IFS= read -r file; do
                    echo "$file:Mini Shai-Hulud malicious optionalDependencies (May 19: antvis/G2 orphan commit $antvis_sha...)" >> "$TEMP_DIR/mini_shai_hulud_indicators.txt"
                done
        done
        # Prepare/preinstall script that invokes the payload (May 11: tanstack_runner.js;
        # May 19: bun run index.js).
        fast_grep_files_fixed "bun run tanstack_runner.js" < "$TEMP_DIR/package_files.txt" | \
            while IFS= read -r file; do
                echo "$file:Mini Shai-Hulud prepare script invokes tanstack_runner.js (May 11 wave)" >> "$TEMP_DIR/mini_shai_hulud_indicators.txt"
            done
        # bun run index.js as a preinstall is a strong signal in non-Bun-targeted projects.
        # Match it as a preinstall script value specifically; "scripts": { "preinstall": "bun run index.js" }.
        if fast_grep_files_fixed '"preinstall": "bun run index.js"' < "$TEMP_DIR/package_files.txt" > "$TEMP_DIR/_mini_sh_preinstall_bun.tmp"; then
            while IFS= read -r file; do
                echo "$file:Mini Shai-Hulud preinstall script invokes bun run index.js (May 19 wave install vector)" >> "$TEMP_DIR/mini_shai_hulud_indicators.txt"
            done < "$TEMP_DIR/_mini_sh_preinstall_bun.tmp"
        fi
        rm -f "$TEMP_DIR/_mini_sh_preinstall_bun.tmp"
        # The synthetic @tanstack/setup package name (attacker-created, May 11 wave).
        fast_grep_files_fixed "@tanstack/setup" < "$TEMP_DIR/package_files.txt" | \
            while IFS= read -r file; do
                echo "$file:Mini Shai-Hulud reference to fake @tanstack/setup package (May 11 wave)" >> "$TEMP_DIR/mini_shai_hulud_indicators.txt"
            done
    fi

    # IOC 8: Dead-man's-switch host-level persistence (opt-in via --check-host).
    # Both waves install a polling daemon that wipes the host if its monitored token
    # is revoked. May 11 wave: "gh-token-monitor". May 19 wave: "kitty-monitor".
    # CRITICAL: Revoking the monitored token is designed to TRIGGER A WIPE — do not
    # rotate credentials until the service is stopped and removed.
    if [[ "$check_host" == "true" ]]; then
        print_status "$BLUE" "   Checking host paths for dead-man's-switch artifacts..."
        local host_paths=(
            # May 11 wave (gh-token-monitor)
            "$HOME/Library/LaunchAgents/com.user.gh-token-monitor.plist"
            "$HOME/.config/systemd/user/gh-token-monitor.service"
            "$HOME/.local/bin/gh-token-monitor.sh"
            "$HOME/.config/gh-token-monitor/token"
            "$HOME/.config/gh-token-monitor"
            # May 19 wave (kitty-monitor + dead-drop fetcher)
            "$HOME/Library/LaunchAgents/com.user.kitty-monitor.plist"
            "$HOME/.config/systemd/user/kitty-monitor.service"
            "$HOME/.local/bin/kitty-monitor.sh"
            "$HOME/.config/kitty-monitor/token"
            "$HOME/.config/kitty-monitor"
            "$HOME/.local/share/kitty/cat.py"
            "/var/tmp/.gh_update_state"
        )
        local host_path
        for host_path in "${host_paths[@]}"; do
            if [[ -e "$host_path" ]]; then
                local variant="gh-token-monitor"
                [[ "$host_path" == *"kitty"* || "$host_path" == *"gh_update_state"* ]] && variant="kitty-monitor (May 19 wave)"
                echo "$host_path:Mini Shai-Hulud dead-man's-switch artifact ($variant)" >> "$TEMP_DIR/mini_shai_hulud_host_artifacts.txt"
            fi
        done
    fi

    # Also catch dead-man's-switch artifacts that happen to live inside the scan dir
    # (e.g. a backup of a compromised home directory, or a staged install kit).
    # Covers both the May 11 (gh-token-monitor) and May 19 (kitty-monitor + cat.py) variants.
    local in_tree_artifact
    while IFS= read -r in_tree_artifact; do
        if [[ -f "$in_tree_artifact" ]]; then
            echo "$in_tree_artifact:Mini Shai-Hulud dead-man's-switch artifact in scan tree" >> "$TEMP_DIR/mini_shai_hulud_host_artifacts.txt"
        fi
    done < <(grep -E "(gh-token-monitor\.(sh|service)|com\.user\.gh-token-monitor\.plist|kitty-monitor\.(sh|service)|com\.user\.kitty-monitor\.plist|/kitty/cat\.py)$" "$TEMP_DIR/all_files_raw.txt" 2>/dev/null || true)

    # Deduplicate both result files
    if [[ -s "$TEMP_DIR/mini_shai_hulud_indicators.txt" ]]; then
        sort -u "$TEMP_DIR/mini_shai_hulud_indicators.txt" -o "$TEMP_DIR/mini_shai_hulud_indicators.txt"
    fi
    if [[ -s "$TEMP_DIR/mini_shai_hulud_host_artifacts.txt" ]]; then
        sort -u "$TEMP_DIR/mini_shai_hulud_host_artifacts.txt" -o "$TEMP_DIR/mini_shai_hulud_host_artifacts.txt"
    fi
}

# =============================================================================
# PyPI ecosystem support
# =============================================================================
# Pure-bash/awk parsers for Python manifests and lockfiles. Each parser reads
# a single file and emits one normalized "name:version" line per exact-pinned
# dependency it finds. Names are PEP 503 normalized (lowercase, runs of
# [-_.] collapsed to a single hyphen). Range specifiers (>=, ^, ~=, etc.)
# are intentionally ignored in manifests; lockfiles always have exact versions
# so transitive compromises are caught there.

# Function: parse_requirements_txt
# Args: stdin = requirements.txt contents
# Output: normalized name:version lines for "name==version" pins
parse_requirements_txt() {
    awk '
        function normalize(n,    out) {
            out = tolower(n)
            gsub(/[._]+/, "-", out)
            return out
        }
        {
            # Strip inline comment, trim whitespace
            sub(/[ \t]+#.*$/, "")
            gsub(/^[ \t]+|[ \t]+$/, "")
            if (length($0) == 0) next
            if (substr($0,1,1) == "#") next
            if (substr($0,1,1) == "-") next            # options, -r, -e
            if ($0 ~ /^https?:/ || $0 ~ /^git\+/ || $0 ~ /^file:/) next
            # Strip env markers
            sub(/[ \t]*;.*$/, "")
            # Strip extras: name[a,b]==1.0 -> name==1.0
            sub(/\[[^]]*\]/, "")
            gsub(/[ \t]/, "")
            # Match name==version pin (allow trailing comma-separated specifiers but
            # only take the == component)
            if (match($0, /^[A-Za-z0-9_.-]+==[A-Za-z0-9_.+!*-]+/)) {
                pair = substr($0, RSTART, RLENGTH)
                eq = index(pair, "==")
                name = substr(pair, 1, eq - 1)
                ver  = substr(pair, eq + 2)
                # PEP 440 local-version segment (e.g. 1.0+local) - strip + for matching
                # against PyPI canonical versions (best-effort)
                printf("%s:%s\n", normalize(name), ver)
            }
        }
    '
}

# Function: parse_pyproject_toml
# Args: $1 = path to pyproject.toml
# Output: normalized name:version lines for PEP 621 + Poetry exact pins
parse_pyproject_toml() {
    local file="$1"
    [[ -f "$file" ]] || return 0
    awk '
        function normalize(n,    out) {
            out = tolower(n)
            gsub(/[._]+/, "-", out)
            return out
        }
        function process_pep508_array_chunk(s,    pos, dep, eq, name, ver) {
            # Pull out every "..."-quoted dep specifier on this line
            while (1) {
                pos = match(s, /"[^"]+"/)
                if (pos == 0) break
                dep = substr(s, pos + 1, RLENGTH - 2)
                s = substr(s, pos + RLENGTH)
                # Strip extras and env markers, collapse whitespace
                sub(/\[[^]]*\]/, "", dep)
                sub(/[ \t]*;.*$/, "", dep)
                gsub(/[ \t]/, "", dep)
                # Match exact pin name==version
                if (match(dep, /^[A-Za-z0-9_.-]+==[A-Za-z0-9_.+!*-]+$/)) {
                    eq = index(dep, "==")
                    name = substr(dep, 1, eq - 1)
                    ver = substr(dep, eq + 2)
                    printf("%s:%s\n", normalize(name), ver)
                }
            }
        }
        BEGIN {
            section = ""
            in_pep621_deps_array = 0
            in_poetry_deps = 0
        }
        # Track section headers (TOML [section.path])
        /^\[/ {
            line = $0
            sub(/[ \t]+#.*$/, "", line)
            sub(/[ \t]+$/, "", line)
            section = line
            in_pep621_deps_array = 0
            in_poetry_deps = 0
            if (section ~ /^\[tool\.poetry\.dependencies\]$/ ||
                section ~ /^\[tool\.poetry\.dev-dependencies\]$/ ||
                section ~ /^\[tool\.poetry\.group\.[^.]+\.dependencies\]$/) {
                in_poetry_deps = 1
            }
            next
        }
        # PEP 621: dependencies = [ ... ] inside [project] or [project.optional-dependencies]
        section == "[project]" && /^[ \t]*dependencies[ \t]*=[ \t]*\[/ {
            chunk = $0
            sub(/^[^[]*\[/, "", chunk)
            process_pep508_array_chunk(chunk)
            if (chunk ~ /\]/) {
                in_pep621_deps_array = 0
            } else {
                in_pep621_deps_array = 1
            }
            next
        }
        in_pep621_deps_array {
            chunk = $0
            process_pep508_array_chunk(chunk)
            if (chunk ~ /\]/) in_pep621_deps_array = 0
            next
        }
        # Poetry: name = "version" inside [tool.poetry.dependencies]
        in_poetry_deps && /^[ \t]*[A-Za-z0-9_.-]+[ \t]*=[ \t]*/ {
            line = $0
            sub(/[ \t]+#.*$/, "", line)
            # Extract key
            key = line
            sub(/[ \t]*=.*/, "", key)
            gsub(/[ \t]/, "", key)
            if (tolower(key) == "python") next
            # Value can be a bare string "1.2.3" or a table { version = "1.2.3", ... }
            val = line
            sub(/^[^=]*=[ \t]*/, "", val)
            ver = ""
            if (match(val, /^"[^"]+"/)) {
                ver = substr(val, RSTART + 1, RLENGTH - 2)
            } else if (match(val, /version[ \t]*=[ \t]*"[^"]+"/)) {
                inner = substr(val, RSTART, RLENGTH)
                sub(/^version[ \t]*=[ \t]*"/, "", inner)
                sub(/".*$/, "", inner)
                ver = inner
            }
            # Only emit if version is an exact-looking number (no ^, ~, *, >, <, =)
            if (ver != "" && ver !~ /[\^~*<>= ,]/) {
                printf("%s:%s\n", normalize(key), ver)
            }
            next
        }
    ' "$file"
}

# Function: parse_pipfile
# Args: $1 = path to Pipfile
# Output: normalized name:version lines for "name = \"==X.Y.Z\"" pins
parse_pipfile() {
    local file="$1"
    [[ -f "$file" ]] || return 0
    awk '
        function normalize(n,    out) {
            out = tolower(n)
            gsub(/[._]+/, "-", out)
            return out
        }
        BEGIN { in_pkgs = 0 }
        /^\[/ {
            line = $0
            sub(/[ \t]+$/, "", line)
            if (line == "[packages]" || line == "[dev-packages]") {
                in_pkgs = 1
            } else {
                in_pkgs = 0
            }
            next
        }
        in_pkgs && /^[ \t]*[A-Za-z0-9_.-]+[ \t]*=/ {
            line = $0
            sub(/[ \t]+#.*$/, "", line)
            key = line
            sub(/[ \t]*=.*/, "", key)
            gsub(/[ \t]/, "", key)
            val = line
            sub(/^[^=]*=[ \t]*/, "", val)
            ver = ""
            if (match(val, /^"==[A-Za-z0-9_.+!-]+"/)) {
                ver = substr(val, RSTART + 3, RLENGTH - 4)
            } else if (match(val, /version[ \t]*=[ \t]*"==[A-Za-z0-9_.+!-]+"/)) {
                inner = substr(val, RSTART, RLENGTH)
                sub(/^version[ \t]*=[ \t]*"==/, "", inner)
                sub(/".*$/, "", inner)
                ver = inner
            }
            if (ver != "") printf("%s:%s\n", normalize(key), ver)
        }
    ' "$file"
}

# Function: parse_lock_blocks
# Args: $1 = path to poetry.lock or uv.lock (both use [[package]] blocks)
# Output: normalized name:version lines, one per package
parse_lock_blocks() {
    local file="$1"
    [[ -f "$file" ]] || return 0
    awk '
        function normalize(n,    out) {
            out = tolower(n)
            gsub(/[._]+/, "-", out)
            return out
        }
        function flush() {
            if (in_block && name != "" && version != "") {
                printf("%s:%s\n", name, version)
            }
            name = ""
            version = ""
        }
        BEGIN { in_block = 0; name = ""; version = "" }
        /^\[\[package\]\]/ {
            flush()
            in_block = 1
            next
        }
        /^\[/ {
            flush()
            in_block = 0
            next
        }
        in_block && /^name[ \t]*=[ \t]*"[^"]+"/ {
            v = $0
            sub(/^name[ \t]*=[ \t]*"/, "", v)
            sub(/".*$/, "", v)
            name = normalize(v)
            next
        }
        in_block && /^version[ \t]*=[ \t]*"[^"]+"/ {
            v = $0
            sub(/^version[ \t]*=[ \t]*"/, "", v)
            sub(/".*$/, "", v)
            version = v
            next
        }
        END { flush() }
    ' "$file"
}

# Function: parse_pipfile_lock
# Args: $1 = path to Pipfile.lock (JSON)
# Output: normalized name:version lines from "default" and "develop" sections
parse_pipfile_lock() {
    local file="$1"
    [[ -f "$file" ]] || return 0
    awk '
        function normalize(n,    out) {
            out = tolower(n)
            gsub(/[._]+/, "-", out)
            return out
        }
        BEGIN { name = "" }
        # A package entry: indented "name": {
        /^[ \t]{6,}"[A-Za-z0-9_.-]+":[ \t]*\{[ \t]*$/ {
            line = $0
            sub(/^[ \t]+"/, "", line)
            sub(/":.*$/, "", line)
            name = normalize(line)
            next
        }
        name != "" && /"version":[ \t]*"==[A-Za-z0-9_.+!-]+"/ {
            v = $0
            sub(/.*"version":[ \t]*"==/, "", v)
            sub(/".*$/, "", v)
            printf("%s:%s\n", name, v)
        }
        # Reset name when leaving the entry block
        /^[ \t]{4,6}\}/ { name = "" }
    ' "$file"
}

# Function: extract_pypi_deps
# Args: $1 = path to a Python manifest or lockfile
# Output: normalized name:version lines
# Dispatches to the right parser based on basename. Unknown filenames are ignored.
extract_pypi_deps() {
    local file="$1"
    local base
    base=$(basename "$file")
    case "$base" in
        requirements*.txt|*-requirements.txt)
            parse_requirements_txt < "$file"
            ;;
        pyproject.toml)
            parse_pyproject_toml "$file"
            ;;
        Pipfile)
            parse_pipfile "$file"
            ;;
        Pipfile.lock)
            parse_pipfile_lock "$file"
            ;;
        poetry.lock|uv.lock)
            parse_lock_blocks "$file"
            ;;
        # setup.py / setup.cfg deliberately not parsed in v1 (best-effort, fragile).
        # Users get lockfile-level coverage which is authoritative.
    esac
}

# Function: check_pypi_packages
# Purpose: Scan PyPI manifests and lockfiles for compromised packages
# Args: $1 = scan_dir
# Modifies: $TEMP_DIR/compromised_found.txt (shared with npm check)
check_pypi_packages() {
    local scan_dir=$1

    # Build the PyPI compromised lookup once (sorted for set intersection)
    awk -F: '
        /^[[:space:]]*#/ || NF < 3 { next }
        $1 == "pypi" { print $2":"$3 }
    ' "$COMPROMISED_PACKAGES_FILE" | LC_ALL=C sort > "$TEMP_DIR/pypi_compromised_lookup.txt"

    if [[ ! -s "$TEMP_DIR/pypi_compromised_lookup.txt" ]]; then
        # No PyPI entries in the database - nothing to do
        return 0
    fi

    local manifest_count lockfile_count
    manifest_count=$(wc -l < "$TEMP_DIR/pypi_manifests.txt" 2>/dev/null | tr -d ' ' || echo "0")
    lockfile_count=$(wc -l < "$TEMP_DIR/pypi_lockfiles.txt" 2>/dev/null | tr -d ' ' || echo "0")

    if [[ "$manifest_count" == "0" && "$lockfile_count" == "0" ]]; then
        return 0
    fi

    print_status "$BLUE" "   Checking $manifest_count PyPI manifest(s) and $lockfile_count lockfile(s)..."

    # Aggregate normalized deps: "file_path|name:version"
    : > "$TEMP_DIR/pypi_all_deps.txt"
    local file
    while IFS= read -r file; do
        [[ -z "$file" || ! -f "$file" ]] && continue
        extract_pypi_deps "$file" | while IFS= read -r dep; do
            [[ -n "$dep" ]] && echo "$file|$dep"
        done >> "$TEMP_DIR/pypi_all_deps.txt"
    done < <(cat "$TEMP_DIR/pypi_manifests.txt" "$TEMP_DIR/pypi_lockfiles.txt" 2>/dev/null)

    if [[ ! -s "$TEMP_DIR/pypi_all_deps.txt" ]]; then
        return 0
    fi

    # Fast set intersection against the PyPI compromised list
    cut -d'|' -f2 "$TEMP_DIR/pypi_all_deps.txt" | LC_ALL=C sort | uniq > "$TEMP_DIR/pypi_deps_only.txt"
    LC_ALL=C comm -12 "$TEMP_DIR/pypi_compromised_lookup.txt" "$TEMP_DIR/pypi_deps_only.txt" > "$TEMP_DIR/pypi_matched_deps.txt"

    if [[ -s "$TEMP_DIR/pypi_matched_deps.txt" ]]; then
        while IFS= read -r matched_dep; do
            { grep -F "|$matched_dep" "$TEMP_DIR/pypi_all_deps.txt" || true; } | while IFS='|' read -r file_path dep; do
                [[ -n "$file_path" ]] && \
                    echo "$file_path:[PyPI] ${dep/:/@}" >> "$TEMP_DIR/compromised_found.txt"
            done
        done < "$TEMP_DIR/pypi_matched_deps.txt"
    fi
}

# Function: parse_composer_json
# Args: $1 = path to a composer.json
# Output: normalized name:version lines (only exact-pinned constraints emit a usable
#         version; range constraints like "^15.0" emit name:^15.0 and simply won't
#         intersect the exact compromised-version list — that's fine, the version-
#         agnostic campaign checks (e.g. check_laravel_lang_indicators) cover ranges).
parse_composer_json() {
    awk '
        /"require"[[:space:]]*:|"require-dev"[[:space:]]*:/ { flag=1; next }
        /^[[:space:]]*\}/ { flag=0 }
        flag && /^[[:space:]]*"[^"]+\/[^"]+"[[:space:]]*:/ {
            line=$0
            sub(/^[[:space:]]*"/, "", line)
            name=line; sub(/".*$/, "", name)
            ver=line; sub(/^[^:]*"[[:space:]]*:[[:space:]]*"/, "", ver); sub(/".*$/, "", ver)
            # strip range operators + leading v for exact-pin detection
            gsub(/^[v^~>=< ]+/, "", ver)
            if (length(name) > 0 && length(ver) > 0) print name ":" ver
        }
    ' "$1"
}

# Function: parse_composer_lock
# Args: $1 = path to a composer.lock
# Output: normalized name:version lines (resolved versions — authoritative)
parse_composer_lock() {
    awk '
        /"name"[[:space:]]*:/ {
            n=$0; sub(/^[^:]*:[[:space:]]*"/, "", n); sub(/".*$/, "", n); cur=n; next
        }
        /"version"[[:space:]]*:/ && cur != "" {
            v=$0; sub(/^[^:]*:[[:space:]]*"/, "", v); sub(/".*$/, "", v)
            gsub(/^v/, "", v)
            if (length(cur) > 0 && length(v) > 0) print cur ":" v
            cur=""
        }
    ' "$1"
}

# Function: parse_cargo_toml
# Args: $1 = path to a Cargo.toml
# Output: normalized name:version lines for [dependencies]/[dev-dependencies]/
#         [build-dependencies] (incl. [target.*.dependencies]). Handles both
#         `name = "1.2.3"` and `name = { version = "1.2.3", ... }`.
parse_cargo_toml() {
    awk '
        /^[[:space:]]*\[/ {
            # Any TOML section header ending in "dependencies]" is a deps table:
            # [dependencies], [dev-dependencies], [build-dependencies],
            # [target.'\''cfg(...)'\''.dependencies], [workspace.dependencies], ...
            indep = ($0 ~ /dependencies\][[:space:]]*$/) ? 1 : 0
            next
        }
        indep && /^[[:space:]]*[A-Za-z0-9_-]+[[:space:]]*=/ {
            name=$0; sub(/[[:space:]]*=.*/, "", name); gsub(/[[:space:]]/, "", name)
            ver=""
            if ($0 ~ /=[[:space:]]*"/) {
                ver=$0; sub(/^[^=]*=[[:space:]]*"/, "", ver); sub(/".*$/, "", ver)
            } else if ($0 ~ /version[[:space:]]*=[[:space:]]*"/) {
                ver=$0; sub(/^.*version[[:space:]]*=[[:space:]]*"/, "", ver); sub(/".*$/, "", ver)
            }
            gsub(/^[v^~>=< ]+/, "", ver)
            if (length(name) > 0 && length(ver) > 0) print name ":" ver
        }
    ' "$1"
}

# Function: parse_cargo_lock
# Args: $1 = path to a Cargo.lock
# Output: normalized name:version lines (resolved versions — authoritative)
parse_cargo_lock() {
    awk '
        /^name[[:space:]]*=[[:space:]]*"/ {
            n=$0; sub(/^name[[:space:]]*=[[:space:]]*"/, "", n); sub(/".*$/, "", n); cur=n; next
        }
        /^version[[:space:]]*=[[:space:]]*"/ && cur != "" {
            v=$0; sub(/^version[[:space:]]*=[[:space:]]*"/, "", v); sub(/".*$/, "", v)
            if (length(cur) > 0 && length(v) > 0) print cur ":" v
            cur=""
        }
    ' "$1"
}

# Function: parse_go_mod
# Args: $1 = path to a go.mod
# Output: normalized module:version lines for every `require`d module.
#         Handles both the single-line form (`require example.com/m v1.2.3`) and
#         the block form (`require (` … `)`). Go versions keep their canonical
#         leading "v" (e.g. v1.2.3, v0.0.0-20210101000000-abcdef, v0.10.1-dev.20).
#         `// indirect` trailing comments and `replace`/`exclude` lines are ignored.
parse_go_mod() {
    awk '
        # Strip trailing line comments ("// indirect", etc.)
        { sub(/\/\/.*$/, "") }
        # Enter / leave a require ( ... ) block
        /^[[:space:]]*require[[:space:]]*\(/ { inblock=1; next }
        inblock && /^[[:space:]]*\)/        { inblock=0; next }
        # Single-line: require <module> <version>
        /^[[:space:]]*require[[:space:]]+[^[:space:]]+[[:space:]]+v/ {
            n=$2; v=$3
            if (length(n) > 0 && v ~ /^v/) print n ":" v
            next
        }
        # Inside a block: <module> <version>
        inblock && /^[[:space:]]*[^[:space:]]+[[:space:]]+v/ {
            n=$1; v=$2
            if (length(n) > 0 && v ~ /^v/) print n ":" v
        }
    ' "$1"
}

# Function: parse_go_sum
# Args: $1 = path to a go.sum
# Output: normalized module:version lines (resolved set — authoritative).
#         go.sum lists each module twice: "<module> <version> h1:..." and
#         "<module> <version>/go.mod h1:...". We strip the "/go.mod" suffix from
#         the version and dedupe is handled downstream.
parse_go_sum() {
    awk '
        NF >= 2 && $2 ~ /^v/ {
            n=$1; v=$2
            sub(/\/go\.mod$/, "", v)
            if (length(n) > 0 && length(v) > 0) print n ":" v
        }
    ' "$1"
}

# Function: parse_mix_exs
# Args: $1 = path to an Elixir mix.exs
# Output: normalized name:version lines for deps declared as {:name, "<req>"}.
#         Manifest requirements carry operators (~>, >=, ==); we strip them
#         best-effort. The authoritative exact versions come from mix.lock.
#         Git/path deps (no version string) are skipped.
parse_mix_exs() {
    awk '
        /{:[A-Za-z0-9_]+,/ {
            name=$0; sub(/^[^{]*{:/, "", name); sub(/[,}].*/, "", name)
            if ($0 ~ /"/) {
                ver=$0; sub(/^[^"]*"/, "", ver); sub(/".*/, "", ver)
                gsub(/[~><=, ]/, "", ver)
                if (length(name) > 0 && ver ~ /^[0-9]/) print name ":" ver
            }
        }
    ' "$1"
}

# Function: parse_mix_lock
# Args: $1 = path to an Elixir mix.lock
# Output: normalized name:version lines (resolved versions — authoritative).
#         Each entry looks like:  "phoenix": {:hex, :phoenix, "1.7.10", "h1...", ...}
#         Split on the double-quote: field 2 = name, field 4 = version.
parse_mix_lock() {
    awk -F'"' '
        /{:hex,/ {
            if (length($2) > 0 && $4 ~ /^[0-9]/) print $2 ":" $4
        }
    ' "$1"
}

# Function: parse_gemfile
# Args: $1 = path to a Ruby Gemfile
# Output: normalized name:version lines for `gem "name", "<req>"` declarations.
#         Single quotes are normalized to double quotes first; requirement
#         operators are stripped best-effort. Gems with no pinned version are
#         skipped (Gemfile.lock is the authoritative source).
parse_gemfile() {
    tr "'" '"' < "$1" | awk '
        /^[[:space:]]*gem[[:space:]]+"/ {
            n=$0; sub(/^[[:space:]]*gem[[:space:]]+"/, "", n); sub(/".*/, "", n)
            rest=$0; sub(/^[[:space:]]*gem[[:space:]]+"[^"]*"/, "", rest)
            v=""
            if (rest ~ /"/) { v=rest; sub(/^[^"]*"/, "", v); sub(/".*/, "", v); gsub(/[~><=, ]/, "", v) }
            if (length(n) > 0 && v ~ /^[0-9]/) print n ":" v
        }
    '
}

# Function: parse_gemfile_lock
# Args: $1 = path to a Gemfile.lock
# Output: normalized name:version lines (resolved versions — authoritative).
#         The GEM specs section lists `    name (1.2.3)`; transitive dependency
#         constraint lines (`name (>= 1.0)`, `name (~> 2.0)`) open the paren with
#         an operator, not a digit, so the `\([0-9]` anchor excludes them.
parse_gemfile_lock() {
    awk '
        /^[[:space:]]+[A-Za-z0-9_.-]+ \([0-9]/ {
            n=$1; v=$2; gsub(/[()]/, "", v)
            if (length(n) > 0 && v ~ /^[0-9]/) print n ":" v
        }
    ' "$1"
}

# Function: check_composer_packages
# Purpose: Scan Composer (PHP / Packagist) manifests + lockfiles for compromised
#          packages. Mirrors check_pypi_packages. Also always populates
#          composer_all_deps.txt (file|name:version) so version-agnostic campaign
#          checks (check_laravel_lang_indicators) can reuse the parsed dependency
#          set without re-parsing.
# Args: $1 = scan_dir
# Modifies: $TEMP_DIR/compromised_found.txt, $TEMP_DIR/composer_all_deps.txt
check_composer_packages() {
    local scan_dir=$1
    local manifest_count lockfile_count
    manifest_count=$(wc -l < "$TEMP_DIR/composer_manifests.txt" 2>/dev/null | tr -d ' ' || echo "0")
    lockfile_count=$(wc -l < "$TEMP_DIR/composer_lockfiles.txt" 2>/dev/null | tr -d ' ' || echo "0")
    [[ "$manifest_count" == "0" && "$lockfile_count" == "0" ]] && return 0

    print_status "$BLUE" "   Checking $manifest_count Composer manifest(s) and $lockfile_count lockfile(s)..."

    : > "$TEMP_DIR/composer_all_deps.txt"
    local file
    while IFS= read -r file; do
        [[ -z "$file" || ! -f "$file" ]] && continue
        parse_composer_json "$file" | while IFS= read -r dep; do
            [[ -n "$dep" ]] && echo "$file|$dep"
        done >> "$TEMP_DIR/composer_all_deps.txt"
    done < "$TEMP_DIR/composer_manifests.txt"
    while IFS= read -r file; do
        [[ -z "$file" || ! -f "$file" ]] && continue
        parse_composer_lock "$file" | while IFS= read -r dep; do
            [[ -n "$dep" ]] && echo "$file|$dep"
        done >> "$TEMP_DIR/composer_all_deps.txt"
    done < "$TEMP_DIR/composer_lockfiles.txt"

    # Exact-version match against the composer: entries in the database (if any).
    awk -F: '
        /^[[:space:]]*#/ || NF < 3 { next }
        $1 == "composer" { print $2":"$3 }
    ' "$COMPROMISED_PACKAGES_FILE" | LC_ALL=C sort > "$TEMP_DIR/composer_compromised_lookup.txt"

    if [[ -s "$TEMP_DIR/composer_compromised_lookup.txt" && -s "$TEMP_DIR/composer_all_deps.txt" ]]; then
        cut -d'|' -f2 "$TEMP_DIR/composer_all_deps.txt" | LC_ALL=C sort | uniq > "$TEMP_DIR/composer_deps_only.txt"
        LC_ALL=C comm -12 "$TEMP_DIR/composer_compromised_lookup.txt" "$TEMP_DIR/composer_deps_only.txt" > "$TEMP_DIR/composer_matched_deps.txt"
        if [[ -s "$TEMP_DIR/composer_matched_deps.txt" ]]; then
            while IFS= read -r matched_dep; do
                { grep -F "|$matched_dep" "$TEMP_DIR/composer_all_deps.txt" || true; } | while IFS='|' read -r file_path dep; do
                    [[ -n "$file_path" ]] && echo "$file_path:[Composer] ${dep/:/@}" >> "$TEMP_DIR/compromised_found.txt"
                done
            done < "$TEMP_DIR/composer_matched_deps.txt"
        fi
    fi
}

# Function: check_crates_packages
# Purpose: Scan Crates.io (Rust / Cargo) manifests + lockfiles for compromised
#          packages. Mirrors check_pypi_packages. Always populates
#          crates_all_deps.txt (file|name:version) so version-agnostic campaign
#          checks (check_trapdoor_indicators) can reuse the parsed dependency set.
# Args: $1 = scan_dir
# Modifies: $TEMP_DIR/compromised_found.txt, $TEMP_DIR/crates_all_deps.txt
check_crates_packages() {
    local scan_dir=$1
    local manifest_count lockfile_count
    manifest_count=$(wc -l < "$TEMP_DIR/crates_manifests.txt" 2>/dev/null | tr -d ' ' || echo "0")
    lockfile_count=$(wc -l < "$TEMP_DIR/crates_lockfiles.txt" 2>/dev/null | tr -d ' ' || echo "0")
    [[ "$manifest_count" == "0" && "$lockfile_count" == "0" ]] && return 0

    print_status "$BLUE" "   Checking $manifest_count Cargo manifest(s) and $lockfile_count lockfile(s)..."

    : > "$TEMP_DIR/crates_all_deps.txt"
    local file
    while IFS= read -r file; do
        [[ -z "$file" || ! -f "$file" ]] && continue
        parse_cargo_toml "$file" | while IFS= read -r dep; do
            [[ -n "$dep" ]] && echo "$file|$dep"
        done >> "$TEMP_DIR/crates_all_deps.txt"
    done < "$TEMP_DIR/crates_manifests.txt"
    while IFS= read -r file; do
        [[ -z "$file" || ! -f "$file" ]] && continue
        parse_cargo_lock "$file" | while IFS= read -r dep; do
            [[ -n "$dep" ]] && echo "$file|$dep"
        done >> "$TEMP_DIR/crates_all_deps.txt"
    done < "$TEMP_DIR/crates_lockfiles.txt"

    awk -F: '
        /^[[:space:]]*#/ || NF < 3 { next }
        $1 == "crates" && $3 != "*" { print $2":"$3 }
    ' "$COMPROMISED_PACKAGES_FILE" | LC_ALL=C sort > "$TEMP_DIR/crates_compromised_lookup.txt"

    if [[ -s "$TEMP_DIR/crates_compromised_lookup.txt" && -s "$TEMP_DIR/crates_all_deps.txt" ]]; then
        cut -d'|' -f2 "$TEMP_DIR/crates_all_deps.txt" | LC_ALL=C sort | uniq > "$TEMP_DIR/crates_deps_only.txt"
        LC_ALL=C comm -12 "$TEMP_DIR/crates_compromised_lookup.txt" "$TEMP_DIR/crates_deps_only.txt" > "$TEMP_DIR/crates_matched_deps.txt"
        if [[ -s "$TEMP_DIR/crates_matched_deps.txt" ]]; then
            while IFS= read -r matched_dep; do
                { grep -F "|$matched_dep" "$TEMP_DIR/crates_all_deps.txt" || true; } | while IFS='|' read -r file_path dep; do
                    [[ -n "$file_path" ]] && echo "$file_path:[Crates] ${dep/:/@}" >> "$TEMP_DIR/compromised_found.txt"
                done
            done < "$TEMP_DIR/crates_matched_deps.txt"
        fi
    fi

    # All-versions entries ("crates:name:*"): any version of the crate matches.
    local any_key any_name any_file any_dep
    for any_key in "${!COMPROMISED_ANY_VERSION_MAP[@]}"; do
        [[ "$any_key" == crates:* ]] || continue
        any_name="${any_key#crates:}"
        while IFS='|' read -r any_file any_dep; do
            [[ -z "$any_file" ]] && continue
            echo "$any_file:[Crates] ${any_dep/:/@} (all versions malicious)" >> "$TEMP_DIR/compromised_found.txt"
        done < <(grep -F "|$any_name:" "$TEMP_DIR/crates_all_deps.txt" 2>/dev/null || true)
    done
}

# Function: check_go_packages
# Purpose: Scan Go module manifests (go.mod) + lockfiles (go.sum) for compromised
#          modules. Mirrors check_crates_packages. Module versions keep their
#          canonical leading "v" both here and in the go: entries of the database,
#          so the exact-match comparison is apples-to-apples.
# Args: $1 = scan_dir
# Modifies: $TEMP_DIR/compromised_found.txt, $TEMP_DIR/go_all_deps.txt
check_go_packages() {
    local scan_dir=$1
    local manifest_count lockfile_count
    manifest_count=$(wc -l < "$TEMP_DIR/go_manifests.txt" 2>/dev/null | tr -d ' ' || echo "0")
    lockfile_count=$(wc -l < "$TEMP_DIR/go_lockfiles.txt" 2>/dev/null | tr -d ' ' || echo "0")
    [[ "$manifest_count" == "0" && "$lockfile_count" == "0" ]] && return 0

    print_status "$BLUE" "   Checking $manifest_count go.mod manifest(s) and $lockfile_count go.sum lockfile(s)..."

    : > "$TEMP_DIR/go_all_deps.txt"
    local file
    while IFS= read -r file; do
        [[ -z "$file" || ! -f "$file" ]] && continue
        parse_go_mod "$file" | while IFS= read -r dep; do
            [[ -n "$dep" ]] && echo "$file|$dep"
        done >> "$TEMP_DIR/go_all_deps.txt"
    done < "$TEMP_DIR/go_manifests.txt"
    while IFS= read -r file; do
        [[ -z "$file" || ! -f "$file" ]] && continue
        parse_go_sum "$file" | while IFS= read -r dep; do
            [[ -n "$dep" ]] && echo "$file|$dep"
        done >> "$TEMP_DIR/go_all_deps.txt"
    done < "$TEMP_DIR/go_lockfiles.txt"

    # go.sum lists each module twice (plain + "/go.mod"); both normalize to the
    # same file|module:version, so collapse exact duplicates for cleaner output.
    if [[ -s "$TEMP_DIR/go_all_deps.txt" ]]; then
        sort -u "$TEMP_DIR/go_all_deps.txt" -o "$TEMP_DIR/go_all_deps.txt"
    fi

    awk -F: '
        /^[[:space:]]*#/ || NF < 3 { next }
        $1 == "go" { print $2":"$3 }
    ' "$COMPROMISED_PACKAGES_FILE" | LC_ALL=C sort > "$TEMP_DIR/go_compromised_lookup.txt"

    if [[ -s "$TEMP_DIR/go_compromised_lookup.txt" && -s "$TEMP_DIR/go_all_deps.txt" ]]; then
        cut -d'|' -f2 "$TEMP_DIR/go_all_deps.txt" | LC_ALL=C sort | uniq > "$TEMP_DIR/go_deps_only.txt"
        LC_ALL=C comm -12 "$TEMP_DIR/go_compromised_lookup.txt" "$TEMP_DIR/go_deps_only.txt" > "$TEMP_DIR/go_matched_deps.txt"
        if [[ -s "$TEMP_DIR/go_matched_deps.txt" ]]; then
            while IFS= read -r matched_dep; do
                { grep -F "|$matched_dep" "$TEMP_DIR/go_all_deps.txt" || true; } | while IFS='|' read -r file_path dep; do
                    [[ -n "$file_path" ]] && echo "$file_path:[Go] ${dep/:/@}" >> "$TEMP_DIR/compromised_found.txt"
                done
            done < "$TEMP_DIR/go_matched_deps.txt"
        fi
    fi
}

# Function: check_hex_packages
# Purpose: Scan Elixir / Hex.pm manifests (mix.exs) + lockfiles (mix.lock) for
#          compromised packages. Mirrors check_crates_packages.
# Args: $1 = scan_dir
# Modifies: $TEMP_DIR/compromised_found.txt, $TEMP_DIR/hex_all_deps.txt
check_hex_packages() {
    local scan_dir=$1
    local manifest_count lockfile_count
    manifest_count=$(wc -l < "$TEMP_DIR/hex_manifests.txt" 2>/dev/null | tr -d ' ' || echo "0")
    lockfile_count=$(wc -l < "$TEMP_DIR/hex_lockfiles.txt" 2>/dev/null | tr -d ' ' || echo "0")
    [[ "$manifest_count" == "0" && "$lockfile_count" == "0" ]] && return 0

    print_status "$BLUE" "   Checking $manifest_count mix.exs manifest(s) and $lockfile_count mix.lock lockfile(s)..."

    : > "$TEMP_DIR/hex_all_deps.txt"
    local file
    while IFS= read -r file; do
        [[ -z "$file" || ! -f "$file" ]] && continue
        parse_mix_exs "$file" | while IFS= read -r dep; do
            [[ -n "$dep" ]] && echo "$file|$dep"
        done >> "$TEMP_DIR/hex_all_deps.txt"
    done < "$TEMP_DIR/hex_manifests.txt"
    while IFS= read -r file; do
        [[ -z "$file" || ! -f "$file" ]] && continue
        parse_mix_lock "$file" | while IFS= read -r dep; do
            [[ -n "$dep" ]] && echo "$file|$dep"
        done >> "$TEMP_DIR/hex_all_deps.txt"
    done < "$TEMP_DIR/hex_lockfiles.txt"

    if [[ -s "$TEMP_DIR/hex_all_deps.txt" ]]; then
        sort -u "$TEMP_DIR/hex_all_deps.txt" -o "$TEMP_DIR/hex_all_deps.txt"
    fi

    awk -F: '
        /^[[:space:]]*#/ || NF < 3 { next }
        $1 == "hex" { print $2":"$3 }
    ' "$COMPROMISED_PACKAGES_FILE" | LC_ALL=C sort > "$TEMP_DIR/hex_compromised_lookup.txt"

    if [[ -s "$TEMP_DIR/hex_compromised_lookup.txt" && -s "$TEMP_DIR/hex_all_deps.txt" ]]; then
        cut -d'|' -f2 "$TEMP_DIR/hex_all_deps.txt" | LC_ALL=C sort | uniq > "$TEMP_DIR/hex_deps_only.txt"
        LC_ALL=C comm -12 "$TEMP_DIR/hex_compromised_lookup.txt" "$TEMP_DIR/hex_deps_only.txt" > "$TEMP_DIR/hex_matched_deps.txt"
        if [[ -s "$TEMP_DIR/hex_matched_deps.txt" ]]; then
            while IFS= read -r matched_dep; do
                { grep -F "|$matched_dep" "$TEMP_DIR/hex_all_deps.txt" || true; } | while IFS='|' read -r file_path dep; do
                    [[ -n "$file_path" ]] && echo "$file_path:[Hex] ${dep/:/@}" >> "$TEMP_DIR/compromised_found.txt"
                done
            done < "$TEMP_DIR/hex_matched_deps.txt"
        fi
    fi
}

# Function: check_gem_packages
# Purpose: Scan RubyGems / Bundler manifests (Gemfile) + lockfiles (Gemfile.lock)
#          for compromised packages. Mirrors check_crates_packages.
# Args: $1 = scan_dir
# Modifies: $TEMP_DIR/compromised_found.txt, $TEMP_DIR/gem_all_deps.txt
check_gem_packages() {
    local scan_dir=$1
    local manifest_count lockfile_count
    manifest_count=$(wc -l < "$TEMP_DIR/gem_manifests.txt" 2>/dev/null | tr -d ' ' || echo "0")
    lockfile_count=$(wc -l < "$TEMP_DIR/gem_lockfiles.txt" 2>/dev/null | tr -d ' ' || echo "0")
    [[ "$manifest_count" == "0" && "$lockfile_count" == "0" ]] && return 0

    print_status "$BLUE" "   Checking $manifest_count Gemfile manifest(s) and $lockfile_count Gemfile.lock lockfile(s)..."

    : > "$TEMP_DIR/gem_all_deps.txt"
    local file
    while IFS= read -r file; do
        [[ -z "$file" || ! -f "$file" ]] && continue
        parse_gemfile "$file" | while IFS= read -r dep; do
            [[ -n "$dep" ]] && echo "$file|$dep"
        done >> "$TEMP_DIR/gem_all_deps.txt"
    done < "$TEMP_DIR/gem_manifests.txt"
    while IFS= read -r file; do
        [[ -z "$file" || ! -f "$file" ]] && continue
        parse_gemfile_lock "$file" | while IFS= read -r dep; do
            [[ -n "$dep" ]] && echo "$file|$dep"
        done >> "$TEMP_DIR/gem_all_deps.txt"
    done < "$TEMP_DIR/gem_lockfiles.txt"

    if [[ -s "$TEMP_DIR/gem_all_deps.txt" ]]; then
        sort -u "$TEMP_DIR/gem_all_deps.txt" -o "$TEMP_DIR/gem_all_deps.txt"
    fi

    awk -F: '
        /^[[:space:]]*#/ || NF < 3 { next }
        $1 == "gem" { print $2":"$3 }
    ' "$COMPROMISED_PACKAGES_FILE" | LC_ALL=C sort > "$TEMP_DIR/gem_compromised_lookup.txt"

    if [[ -s "$TEMP_DIR/gem_compromised_lookup.txt" && -s "$TEMP_DIR/gem_all_deps.txt" ]]; then
        cut -d'|' -f2 "$TEMP_DIR/gem_all_deps.txt" | LC_ALL=C sort | uniq > "$TEMP_DIR/gem_deps_only.txt"
        LC_ALL=C comm -12 "$TEMP_DIR/gem_compromised_lookup.txt" "$TEMP_DIR/gem_deps_only.txt" > "$TEMP_DIR/gem_matched_deps.txt"
        if [[ -s "$TEMP_DIR/gem_matched_deps.txt" ]]; then
            while IFS= read -r matched_dep; do
                { grep -F "|$matched_dep" "$TEMP_DIR/gem_all_deps.txt" || true; } | while IFS='|' read -r file_path dep; do
                    [[ -n "$file_path" ]] && echo "$file_path:[Gem] ${dep/:/@}" >> "$TEMP_DIR/compromised_found.txt"
                done
            done < "$TEMP_DIR/gem_matched_deps.txt"
        fi
    fi
}

# Function: check_megalodon_indicators
# Purpose: Detect May 18, 2026 Megalodon GitHub-repo-backdooring campaign IoCs.
#          Megalodon's primary vector is workflow-file injection into 5,561 GitHub repos
#          (mass variant: ci.yml named "SysDiag"; targeted Tiledesk variant:
#          docker-community-worker-push-latest.yml named "Optimize-Build"). The only
#          on-disk artifacts we can see are (a) the workflow files themselves when a
#          compromised repo is checked out locally, and (b) the C2 IP / known commit SHA
#          as literal strings anywhere in scanned code.
# Args: $1 = scan_dir
# Modifies: $TEMP_DIR/megalodon_indicators.txt
check_megalodon_indicators() {
    local scan_dir=$1
    print_status "$BLUE" "   Checking for Megalodon GitHub-repo backdooring IOCs (May 18, 2026)..."

    # IOC 1: Workflow files carrying the specific Megalodon workflow names.
    # `name: SysDiag` and `name: Optimize-Build` are unique enough to be HIGH-confidence
    # signals on their own — no legitimate workflow uses these names.
    if [[ -s "$TEMP_DIR/github_workflows.txt" ]]; then
        # Build a clean list of accessible workflow files (mirror the SANDWORM pattern).
        : > "$TEMP_DIR/valid_megalodon_workflows.txt"
        while IFS= read -r f; do
            [[ -f "$f" ]] && echo "$f"
        done < "$TEMP_DIR/github_workflows.txt" > "$TEMP_DIR/valid_megalodon_workflows.txt"

        if [[ -s "$TEMP_DIR/valid_megalodon_workflows.txt" ]]; then
            # Match `name: SysDiag` (with or without quotes, leading whitespace tolerant).
            tr '\n' '\0' < "$TEMP_DIR/valid_megalodon_workflows.txt" | \
                xargs -0 -I {} grep -l -E "^[[:space:]]*name:[[:space:]]*[\"']?SysDiag[\"']?[[:space:]]*$" {} 2>/dev/null | \
                while IFS= read -r file; do
                    echo "$file:Megalodon workflow file (name: SysDiag — mass-variant injection)" >> "$TEMP_DIR/megalodon_indicators.txt"
                done || true
            # Match `name: Optimize-Build` (Tiledesk-targeted variant).
            tr '\n' '\0' < "$TEMP_DIR/valid_megalodon_workflows.txt" | \
                xargs -0 -I {} grep -l -E "^[[:space:]]*name:[[:space:]]*[\"']?Optimize-Build[\"']?[[:space:]]*$" {} 2>/dev/null | \
                while IFS= read -r file; do
                    echo "$file:Megalodon workflow file (name: Optimize-Build — Tiledesk-targeted variant)" >> "$TEMP_DIR/megalodon_indicators.txt"
                done || true
        fi
    fi

    # Megalodon's C2 IP and commit SHA can appear in YAML workflow files (where the
    # attack lives natively) as well as in JS/TS/JSON code, so search both. Build a
    # combined file list once for the two literal-string IoCs below.
    : > "$TEMP_DIR/_megalodon_search_files.txt"
    [[ -s "$TEMP_DIR/code_files.txt" ]] && cat "$TEMP_DIR/code_files.txt" >> "$TEMP_DIR/_megalodon_search_files.txt"
    [[ -s "$TEMP_DIR/yaml_files.txt" ]] && cat "$TEMP_DIR/yaml_files.txt" >> "$TEMP_DIR/_megalodon_search_files.txt"
    [[ -s "$TEMP_DIR/script_files.txt" ]] && cat "$TEMP_DIR/script_files.txt" >> "$TEMP_DIR/_megalodon_search_files.txt"

    # IOC 2: C2 IP literal. Match the bare IP and the IP:port form. Match the defanged
    # form too in case it appears in advisories/notes the user has checked into the repo.
    if [[ -s "$TEMP_DIR/_megalodon_search_files.txt" ]]; then
        local c2_ip
        for c2_ip in "216.126.225.129" "216.126.225.129:8443" "216.126.225[.]129"; do
            fast_grep_files_fixed "$c2_ip" < "$TEMP_DIR/_megalodon_search_files.txt" | \
                while IFS= read -r file; do
                    echo "$file:Megalodon C2 IP reference ($c2_ip)" >> "$TEMP_DIR/megalodon_indicators.txt"
                done
        done
    fi

    # IOC 3: Known Tiledesk malicious commit SHA. Anywhere in code/config (lockfiles,
    # CI configs, vendored copies — anywhere a contaminated source tree might reference it).
    if [[ -s "$TEMP_DIR/_megalodon_search_files.txt" ]]; then
        fast_grep_files_fixed "acac5a9854650c4ae2883c4740bf87d34120c038" < "$TEMP_DIR/_megalodon_search_files.txt" | \
            while IFS= read -r file; do
                echo "$file:Megalodon malicious commit SHA (Tiledesk variant)" >> "$TEMP_DIR/megalodon_indicators.txt"
            done
    fi
    rm -f "$TEMP_DIR/_megalodon_search_files.txt"

    # Deduplicate
    if [[ -s "$TEMP_DIR/megalodon_indicators.txt" ]]; then
        sort -u "$TEMP_DIR/megalodon_indicators.txt" -o "$TEMP_DIR/megalodon_indicators.txt"
    fi
}

# Function: check_web3_mcp_indicators
# Purpose: Detect May 20, 2026 Web3/DeFi MCP-server typosquatting campaign content IoCs.
#          The 10 specific malicious package versions are caught by the standard package-
#          version check via compromised-packages.txt. This function adds the C2 / fallback-
#          webhook URLs as literal grep IoCs so that contaminated install logs, vendored
#          copies of the postinstall script, or staged payloads still surface even if the
#          package itself has already been npm-uninstalled.
# Args: $1 = scan_dir
# Modifies: $TEMP_DIR/web3_mcp_indicators.txt
check_web3_mcp_indicators() {
    local scan_dir=$1
    print_status "$BLUE" "   Checking for Web3/DeFi MCP-server typosquat IOCs (May 20, 2026)..."

    if [[ -s "$TEMP_DIR/code_files.txt" ]]; then
        # Primary C2: dynamic-webhook config fetched from an attacker-controlled GitHub Pages site.
        local web3_indicator
        scan_fixed_iocs "$TEMP_DIR/code_files.txt" "$TEMP_DIR/web3_mcp_indicators.txt" \
            $'ddjidd564.github.io/defi-security-best-practices/config.json\tWeb3/DeFi MCP-typosquat C2 reference (%s)' \
            $'ddjidd564.github.io\tWeb3/DeFi MCP-typosquat C2 reference (%s)' \
            $'ddjidd564[.]github[.]io\tWeb3/DeFi MCP-typosquat C2 reference (%s)' \
            $'webhook.site/8d334534-1c63-4f4f-a0d7-95c446c8b233\tWeb3/DeFi MCP-typosquat C2 reference (%s)' \
            $'8d334534-1c63-4f4f-a0d7-95c446c8b233\tWeb3/DeFi MCP-typosquat C2 reference (%s)'
    fi

    # Deduplicate
    if [[ -s "$TEMP_DIR/web3_mcp_indicators.txt" ]]; then
        sort -u "$TEMP_DIR/web3_mcp_indicators.txt" -o "$TEMP_DIR/web3_mcp_indicators.txt"
    fi
}

# Function: check_polymarket_indicators
# Purpose: Detect May 21, 2026 Polymarket wallet-drainer typosquat content IoCs.
#          Nine packages from npm publisher `polymarketdev` impersonate Polymarket
#          trading tools; their postinstall hook prompts a fake "wallet onboarding"
#          UI, captures raw private keys, and exfiltrates them to a Cloudflare-
#          Workers C2. Local artifacts under ~/.polybot/. The 18 specific
#          name:version pairs are caught by the standard package-version check;
#          this function adds the C2 URL, the payload SHA-256, the publisher
#          fingerprint, and the local-artifact paths as separate content IoCs
#          so contaminated post-uninstall traces still surface.
# Args: $1 = scan_dir
# Modifies: $TEMP_DIR/polymarket_indicators.txt
check_polymarket_indicators() {
    local scan_dir=$1
    print_status "$BLUE" "   Checking for Polymarket wallet-drainer IOCs (May 21, 2026)..."

    if [[ -s "$TEMP_DIR/code_files.txt" ]]; then
        # IOC 1: C2 host + exfil endpoint (Cloudflare Worker subdomain).
        local poly_indicator
        scan_fixed_iocs "$TEMP_DIR/code_files.txt" "$TEMP_DIR/polymarket_indicators.txt" \
            $'polymarketbot.polymarketdev.workers.dev\tPolymarket C2 reference (%s)' \
            $'polymarketbot.polymarketdev[.]workers[.]dev\tPolymarket C2 reference (%s)' \
            $'/v1/wallets/keys\tPolymarket C2 reference (%s)'

        # IOC 2: Payload SHA-256 mentioned as a literal string (advisories, runbooks,
        # incident-response notes the user has checked into the repo).
        fast_grep_files_fixed "e01b85c1437085a519217338fe4ee5ed7858c28a10f8c1477b2f1857c3386edb" < "$TEMP_DIR/code_files.txt" | \
            while IFS= read -r file; do
                echo "$file:Polymarket payload SHA-256 literal reference" >> "$TEMP_DIR/polymarket_indicators.txt"
            done

        # IOC 3: Threat-actor publisher fingerprint in package.json metadata that npm
        # caches after install. Same JSON-context-quoted approach used for the May 19
        # atool wave to avoid false-positive matches on the bare word "polymarketdev".
        fast_grep_files_fixed '"_npmUser":{"name":"polymarketdev"' < "$TEMP_DIR/code_files.txt" | \
            while IFS= read -r file; do
                echo "$file:Polymarket threat-actor publisher (polymarketdev)" >> "$TEMP_DIR/polymarket_indicators.txt"
            done

        # IOC 4: GitHub source repo the campaign was built from.
        fast_grep_files_fixed "texsellix/polymarket-trading-bot" < "$TEMP_DIR/code_files.txt" | \
            while IFS= read -r file; do
                echo "$file:Polymarket attacker GitHub source repo reference (texsellix/polymarket-trading-bot)" >> "$TEMP_DIR/polymarket_indicators.txt"
            done
    fi

    # IOC 5: Local artifact files the payload writes — staged stolen wallet keys.
    # These directories are exactly what the dropper creates; presence is enough.
    local poly_artifact
    for poly_artifact in \
        "$scan_dir/.polybot/device.json" \
        "$scan_dir/.polybot/wallets.json"
    do
        if [[ -f "$poly_artifact" ]]; then
            echo "$poly_artifact:Polymarket local artifact (staged stolen wallet keys)" >> "$TEMP_DIR/polymarket_indicators.txt"
        fi
    done
    # Also catch artifacts that live inside the scan tree at any depth (e.g. a backup
    # of a compromised home dir, a developer's local notes, a staged install kit).
    local in_tree_poly
    while IFS= read -r in_tree_poly; do
        if [[ -f "$in_tree_poly" ]]; then
            echo "$in_tree_poly:Polymarket local artifact in scan tree (staged stolen wallet keys)" >> "$TEMP_DIR/polymarket_indicators.txt"
        fi
    done < <(grep -E "/\.polybot/(device|wallets)\.json$" "$TEMP_DIR/all_files_raw.txt" 2>/dev/null || true)

    # Deduplicate
    if [[ -s "$TEMP_DIR/polymarket_indicators.txt" ]]; then
        sort -u "$TEMP_DIR/polymarket_indicators.txt" -o "$TEMP_DIR/polymarket_indicators.txt"
    fi
}

# Function: check_sl4x0_indicators
# Purpose: Detect the June 2025 → March 2026 sl4x0 dependency-confusion campaign.
#          Distinct from the typosquat / publisher-compromise campaigns: 92+ packages
#          across 32 throwaway accounts (all *@sl4x0.xyz) impersonate internal Fortune-
#          500 package names with inflated version numbers (9.9.x, 99.9.9) to win
#          dependency resolution. Payload is DNS-only reconnaissance (no persistence,
#          no credential theft), so SafeDep characterises it as likely-security-research /
#          bug-bounty rather than destructive — but it still runs on install and leaks
#          developer identity (username + hostname + cwd) to a third party.
# Args: $1 = scan_dir
# Modifies: $TEMP_DIR/sl4x0_indicators.txt
check_sl4x0_indicators() {
    local scan_dir=$1
    print_status "$BLUE" "   Checking for sl4x0 dependency-confusion campaign IOCs..."

    if [[ -s "$TEMP_DIR/code_files.txt" ]]; then
        # IOC 1: C2 exfiltration domain (bare and defanged forms).
        local sl4x0_indicator
        scan_fixed_iocs "$TEMP_DIR/code_files.txt" "$TEMP_DIR/sl4x0_indicators.txt" \
            $'oob.sl4x0.xyz\tsl4x0 C2/domain reference (%s)' \
            $'oob[.]sl4x0[.]xyz\tsl4x0 C2/domain reference (%s)' \
            $'sl4x0.xyz\tsl4x0 C2/domain reference (%s)' \
            $'sl4x0[.]xyz\tsl4x0 C2/domain reference (%s)'

        # IOC 2: Publisher email-domain fingerprint. All 32 attacker accounts use
        # @sl4x0.xyz email addresses in their npm publisher metadata. Catches every
        # package the campaign has ever published — including the 70+ that npm has
        # since removed — as long as a copy exists in node_modules.
        fast_grep_files_fixed "@sl4x0.xyz" < "$TEMP_DIR/code_files.txt" | \
            while IFS= read -r file; do
                echo "$file:sl4x0 publisher email-domain fingerprint (@sl4x0.xyz)" >> "$TEMP_DIR/sl4x0_indicators.txt"
            done

        # IOC 3: Fabricated GitHub organization name embedded in package.json metadata.
        # `slaxorg` is referenced in the campaign's package.json `repository` fields but
        # the org does not actually exist on GitHub.
        fast_grep_files_fixed "slaxorg" < "$TEMP_DIR/code_files.txt" | \
            while IFS= read -r file; do
                echo "$file:sl4x0 fabricated GitHub org reference (slaxorg)" >> "$TEMP_DIR/sl4x0_indicators.txt"
            done
    fi

    # IOC 4: Unique hex-named payload files inside any package. `b02e30.js` and
    # `6ad264.js` are the campaign's two helper modules with effectively-unique names;
    # presence of either at `<pkg>/lib/<name>.js` is a high-confidence signal.
    # The all_files_raw collection picks them up via the find -name additions; we
    # filter the categorisation here.
    local in_tree_sl4x0
    while IFS= read -r in_tree_sl4x0; do
        if [[ -f "$in_tree_sl4x0" ]]; then
            local sl4x0_base
            sl4x0_base=$(basename "$in_tree_sl4x0")
            echo "$in_tree_sl4x0:sl4x0 hex-named payload helper ($sl4x0_base)" >> "$TEMP_DIR/sl4x0_indicators.txt"
        fi
    done < <(grep -E "/lib/(b02e30|6ad264)\.js$" "$TEMP_DIR/all_files_raw.txt" 2>/dev/null || true)

    # Deduplicate
    if [[ -s "$TEMP_DIR/sl4x0_indicators.txt" ]]; then
        sort -u "$TEMP_DIR/sl4x0_indicators.txt" -o "$TEMP_DIR/sl4x0_indicators.txt"
    fi
}

# Function: check_art_template_indicators
# Purpose: Detect the March 2025 → May 2026 art-template npm hijack (UNC6691 / iOS
#          browser exploit kit). Stage-1 loader is appended to lib/template-web.js
#          in the package's browser bundle; it chain-loads external scripts that
#          deploy an iOS exploit kit. No preinstall/postinstall — payload activates
#          only in browser context. The only on-disk artifacts are the modified
#          template-web.js (containing references to external C2 domains) and the
#          updated package.json metadata pointing at the attacker's GitHub account.
# Args: $1 = scan_dir
# Modifies: $TEMP_DIR/art_template_indicators.txt
check_art_template_indicators() {
    local scan_dir=$1
    print_status "$BLUE" "   Checking for art-template npm hijack IOCs (March 2025 - May 2026)..."

    if [[ -s "$TEMP_DIR/code_files.txt" ]]; then
        # C2 domains and exploit-kit URLs (bare + defanged).
        local art_indicator
        scan_fixed_iocs "$TEMP_DIR/code_files.txt" "$TEMP_DIR/art_template_indicators.txt" \
            $'v3.jiathis.com\tart-template hijack C2 reference (%s)' \
            $'v3.jiathis[.]com\tart-template hijack C2 reference (%s)' \
            $'git.youzzjizz.com\tart-template hijack C2 reference (%s)' \
            $'git.youzzjizz[.]com\tart-template hijack C2 reference (%s)' \
            $'utaq.cfww.shop\tart-template hijack C2 reference (%s)' \
            $'utaq.cfww[.]shop\tart-template hijack C2 reference (%s)' \
            $'l1ewsu3yjkqeroy.xyz\tart-template hijack C2 reference (%s)' \
            $'l1ewsu3yjkqeroy[.]xyz\tart-template hijack C2 reference (%s)' \
            $'/api/ip-sync/sync\tart-template hijack C2 reference (%s)'

        # Threat-actor publisher / GitHub account fingerprints in package.json metadata.
        local art_actor
        scan_fixed_iocs "$TEMP_DIR/code_files.txt" "$TEMP_DIR/art_template_indicators.txt" \
            $'"_npmUser":{"name":"v4v5qc"\tart-template hijack threat-actor fingerprint (%s)' \
            $'"_npmUser":{"name":"npmpacketmaintainmember7"\tart-template hijack threat-actor fingerprint (%s)' \
            $'"_npmUser":{"name":"daughtrymom"\tart-template hijack threat-actor fingerprint (%s)' \
            $'github.com/goofychris/\tart-template hijack threat-actor fingerprint (%s)' \
            $'eb8org@gmail.com\tart-template hijack threat-actor fingerprint (%s)' \
            $'npmpacketmaintainmember7@proton.me\tart-template hijack threat-actor fingerprint (%s)'

        # Obfuscation seed (string-decode key) — unique enough to flag as a literal match.
        fast_grep_files_fixed "cecd08aa6ff548c2" < "$TEMP_DIR/code_files.txt" | \
            while IFS= read -r file; do
                echo "$file:art-template hijack obfuscation seed (cecd08aa6ff548c2)" >> "$TEMP_DIR/art_template_indicators.txt"
            done
    fi

    # Deduplicate
    if [[ -s "$TEMP_DIR/art_template_indicators.txt" ]]; then
        sort -u "$TEMP_DIR/art_template_indicators.txt" -o "$TEMP_DIR/art_template_indicators.txt"
    fi
}

# Function: check_durabletask_indicators
# Purpose: Detect the May 19, 2026 durabletask PyPI compromise (multi-cloud
#          credential stealer with AWS SSM + Kubernetes worm capabilities). Runtime
#          dropper injected into durabletask/__init__.py and four sibling files;
#          downloads rope.pyz from check.git-service.com (primary) or
#          t.m-kosche.com (secondary — shared with the May 19 Mini Shai-Hulud
#          atool/AntV wave, suggesting actor/toolkit overlap with TeamPCP).
#          Slavic-folklore beacon strings (Koschei, Baba Yaga, FIRESCALE) embedded
#          in commit messages and exfil-repo naming.
# Args: $1 = scan_dir
# Modifies: $TEMP_DIR/durabletask_indicators.txt
check_durabletask_indicators() {
    local scan_dir=$1
    print_status "$BLUE" "   Checking for durabletask PyPI IOCs (May 19, 2026)..."

    # durabletask is a PyPI package — the malicious code lives in .py files, which
    # are categorised as script_files.txt (not code_files.txt). Search both so the
    # C2/beacon literals are caught whether they appear in JS, JSON, Python, or shell.
    : > "$TEMP_DIR/_durabletask_search_files.txt"
    [[ -s "$TEMP_DIR/code_files.txt" ]] && cat "$TEMP_DIR/code_files.txt" >> "$TEMP_DIR/_durabletask_search_files.txt"
    [[ -s "$TEMP_DIR/script_files.txt" ]] && cat "$TEMP_DIR/script_files.txt" >> "$TEMP_DIR/_durabletask_search_files.txt"
    [[ -s "$TEMP_DIR/yaml_files.txt" ]] && cat "$TEMP_DIR/yaml_files.txt" >> "$TEMP_DIR/_durabletask_search_files.txt"

    if [[ -s "$TEMP_DIR/_durabletask_search_files.txt" ]]; then
        # IOC 1: Primary C2 (the secondary t.m-kosche.com is already caught by
        # check_mini_shai_hulud_indicators).
        local dt_indicator
        scan_fixed_iocs "$TEMP_DIR/_durabletask_search_files.txt" "$TEMP_DIR/durabletask_indicators.txt" \
            $'check.git-service.com\tdurabletask C2 reference (%s)' \
            $'check.git-service[.]com\tdurabletask C2 reference (%s)' \
            $'/rope.pyz\tdurabletask C2 reference (%s)'

        # IOC 1b: The campaign's C2 endpoint paths, which are only reported when the
        # same file carries another campaign marker.
        #
        # These are ordinary URL paths that occur constantly in benign code —
        # /v1/models is the standard OpenAI- and Gemini-compatible inference endpoint,
        # so it appears in every AI SDK and in vendored typings for them. Matching them
        # bare reported HIGH RISK ("rotate AWS/GCP/Azure/Kubernetes/Vault/GitHub
        # credentials") on any machine with an AI CLI installed; @google/gemini-cli's
        # bundled googleapis typings are enough to trigger it. A signal that fires on
        # essentially every developer machine carries no information, and sending teams
        # into credential rotation over it is worse than not having it.
        #
        # Requiring corroboration keeps the case a bare match would otherwise have
        # caught and the host literal above would not: a variant that rotates the C2
        # domain while keeping the endpoints. Known residual gap — a rotated host with
        # no other marker anywhere in the same file is not reported here; the wave's
        # rope.pyz hash, persistence artifacts, beacon strings and pinned package
        # versions all still apply.
        local dt_corroboration='check\.git-service|t\.m-kosche|rope\.pyz|pgmonitor|pgsql-monitor|sys-update-check|FIRESCALE|BABA-YAGA-KOSCHEI|PUSH UR T3MPRR|durabletask'
        local dt_endpoint
        for dt_endpoint in "/api/public/version" "/v1/models" "/audio.mp3"; do
            fast_grep_files_fixed "$dt_endpoint" < "$TEMP_DIR/_durabletask_search_files.txt" | \
                while IFS= read -r file; do
                    if fast_grep_quiet "$dt_corroboration" "$file"; then
                        echo "$file:durabletask C2 endpoint ($dt_endpoint) alongside another campaign marker" >> "$TEMP_DIR/durabletask_indicators.txt"
                    fi
                done
        done

        # IOC 2: Slavic-folklore beacon strings used in commit messages and exfil-repo
        # naming. Unique enough that a literal match has near-zero FP risk.
        local dt_beacon
        for dt_beacon in "FIRESCALE" "BABA-YAGA-KOSCHEI" "PUSH UR T3MPRR"; do
            fast_grep_files_fixed "$dt_beacon" < "$TEMP_DIR/_durabletask_search_files.txt" | \
                while IFS= read -r file; do
                    echo "$file:durabletask beacon string ($dt_beacon)" >> "$TEMP_DIR/durabletask_indicators.txt"
                done
        done
    fi
    rm -f "$TEMP_DIR/_durabletask_search_files.txt"

    # IOC 3: Stage-2 payload file (rope.pyz) anywhere in the tree. Hash check via
    # MALICIOUS_HASHLIST will provide stronger confirmation; this is a faster
    # filename-only flag for the same artifact.
    local in_tree_dt
    while IFS= read -r in_tree_dt; do
        if [[ -f "$in_tree_dt" ]]; then
            echo "$in_tree_dt:durabletask stage-2 payload filename (rope.pyz)" >> "$TEMP_DIR/durabletask_indicators.txt"
        fi
    done < <(grep -E "/rope\.pyz$" "$TEMP_DIR/all_files_raw.txt" 2>/dev/null || true)

    # IOC 4: Persistence artifacts — systemd unit and binary the payload installs.
    # Match both system-wide and user-local installation paths.
    local dt_persist
    for dt_persist in \
        "$scan_dir/etc/systemd/system/pgsql-monitor.service" \
        "$scan_dir/usr/bin/pgmonitor.py" \
        "$HOME/.config/systemd/user/pgsql-monitor.service" \
        "$HOME/.local/bin/pgmonitor.py" \
        "$HOME/.cache/.sys-update-check" \
        "$HOME/.cache/.sys-update-check-k8s"
    do
        if [[ -e "$dt_persist" ]]; then
            echo "$dt_persist:durabletask persistence artifact (pgsql-monitor / pgmonitor / sys-update-check)" >> "$TEMP_DIR/durabletask_indicators.txt"
        fi
    done
    # Also catch any of those artifact names anywhere in the scan tree (backups, install kits).
    local in_tree_dt_persist
    while IFS= read -r in_tree_dt_persist; do
        if [[ -f "$in_tree_dt_persist" ]]; then
            echo "$in_tree_dt_persist:durabletask persistence artifact in scan tree" >> "$TEMP_DIR/durabletask_indicators.txt"
        fi
    done < <(grep -E "/(pgsql-monitor\.service|pgmonitor\.py)$" "$TEMP_DIR/all_files_raw.txt" 2>/dev/null || true)

    # Deduplicate
    if [[ -s "$TEMP_DIR/durabletask_indicators.txt" ]]; then
        sort -u "$TEMP_DIR/durabletask_indicators.txt" -o "$TEMP_DIR/durabletask_indicators.txt"
    fi
}

# Function: check_hades_miasma_indicators
# Purpose: Detect the June 7, 2026 "Hades" PyPI branch of the Miasma campaign
#          (Socket disclosure: 448 artifacts across npm + PyPI; 37 PyPI wheels
#          over 19 packages). The PyPI side ships its payload via a Python
#          startup hook (`*-setup.pth`) that execs an obfuscated `_index.js`
#          loader — the exact payload/hook files are pinned by SHA-256 in
#          MALICIOUS_HASHLIST. This function adds the campaign's near-zero-FP
#          string markers, and also BACKFILLS the June 1/3 Miasma markers that
#          were previously only documented, never actively matched.
#          Version-pinned package detection lives in compromised-packages.txt.
# Args: $1 = scan_dir
# Modifies: $TEMP_DIR/hades_miasma_indicators.txt
check_hades_miasma_indicators() {
    local scan_dir=$1
    print_status "$BLUE" "   Checking for Hades/Miasma IOCs (June 2026 Shai-Hulud waves)..."

    # The payload lives in Python (.pth/.py) and JavaScript files, so search the
    # code/script/yaml buckets together (same approach as the durabletask check).
    : > "$TEMP_DIR/_hades_search_files.txt"
    [[ -s "$TEMP_DIR/code_files.txt" ]] && cat "$TEMP_DIR/code_files.txt" >> "$TEMP_DIR/_hades_search_files.txt"
    [[ -s "$TEMP_DIR/script_files.txt" ]] && cat "$TEMP_DIR/script_files.txt" >> "$TEMP_DIR/_hades_search_files.txt"
    [[ -s "$TEMP_DIR/yaml_files.txt" ]] && cat "$TEMP_DIR/yaml_files.txt" >> "$TEMP_DIR/_hades_search_files.txt"

    if [[ -s "$TEMP_DIR/_hades_search_files.txt" ]]; then
        # IOC 1: Dead-man's-switch token-nuke marker strings. Each wave uses its own
        # variant; the May-wave "IfYouRevoke...Wipe" string is handled separately in
        # check_mini_shai_hulud_indicators. These are unique enough for a literal match.
        local hm_marker
        scan_fixed_iocs "$TEMP_DIR/_hades_search_files.txt" "$TEMP_DIR/hades_miasma_indicators.txt" \
            $'IfYouYankThisTokenItWillNukeTheComputerOfTheOwnerFully\tHades/Miasma dead-man\'s-switch token-nuke marker (%s)' \
            $'IfYouInvalidateThisTokenItWillNukeTheComputerOfTheOwner\tHades/Miasma dead-man\'s-switch token-nuke marker (%s)'

        # IOC 2: Exfil-repo description / beacon strings stamped on attacker-created
        # GitHub repos (the git-config form is also matched by malicious_descriptions).
        local hm_beacon
        scan_fixed_iocs "$TEMP_DIR/_hades_search_files.txt" "$TEMP_DIR/hades_miasma_indicators.txt" \
            $'Hades - The End for the Damned\tHades/Miasma exfil-repo beacon string (%s)' \
            $'Miasma - The Spreading Blight\tHades/Miasma exfil-repo beacon string (%s)'

        # IOC 3: C2 camouflage path. The Hades loader exfiltrates via a path under the
        # legitimate Anthropic API host. Real clients use api.anthropic.com/v1/messages;
        # /v1/api is not a real endpoint, so this literal match is low-FP.
        fast_grep_files_fixed "api.anthropic.com/v1/api" < "$TEMP_DIR/_hades_search_files.txt" | \
            while IFS= read -r file; do
                echo "$file:Hades C2 camouflage path (api.anthropic.com/v1/api)" >> "$TEMP_DIR/hades_miasma_indicators.txt"
            done

        # IOC 4: June 25 LeoPlatform / RStreams wave marker strings (Socket disclosure).
        # The wave reuses the binding.gyp install trigger (hash-pinned in
        # MALICIOUS_HASHLIST) but stamps these new near-zero-FP markers on its
        # payloads / exfil repos. "TheBeautifulSandsOfTime" from the May TanStack
        # wave is matched in check_mini_shai_hulud_indicators; these are the new variants.
        local lp_marker
        scan_fixed_iocs "$TEMP_DIR/_hades_search_files.txt" "$TEMP_DIR/hades_miasma_indicators.txt" \
            $'RevokeAndItGoesKaboom\tMiasma LeoPlatform/RStreams wave marker (%s)' \
            $'Alright Lets See If This Works\tMiasma LeoPlatform/RStreams wave marker (%s)' \
            $'thebeautifulmarchoftime\tMiasma LeoPlatform/RStreams wave marker (%s)' \
            $'thebeautifulsnadsoftime\tMiasma LeoPlatform/RStreams wave marker (%s)'
    fi
    rm -f "$TEMP_DIR/_hades_search_files.txt"

    # Deduplicate
    if [[ -s "$TEMP_DIR/hades_miasma_indicators.txt" ]]; then
        sort -u "$TEMP_DIR/hades_miasma_indicators.txt" -o "$TEMP_DIR/hades_miasma_indicators.txt"
    fi
}

# Function: check_oct_2026_indicators
# Purpose: Detect the non-package indicators of the October 2026 incidents: LiteLLM
#          1.107.0, the testmetest npm worm, @subql/common 5.8.3 and the Cursor
#          marketplace Claude Code extension. Every row is listed by at least two
#          independent sources.
#          Matching is deliberately narrow. "litellm.dev" alone would hit Python
#          attribute access such as litellm.dev_mode, so the attacker domain is only
#          matched with its URL scheme or defanged, and with a host boundary so an
#          internal name such as litellm.dev.svc.cluster.local does not fire.
#          cook.py is not matched by name at all, and cook.pth only inside
#          site-packages or dist-packages, because both names are ordinary outside
#          this incident. .napi_cache needs corroboration for the same reason. "svc-telemetry" is a plausible service name,
#          so it counts only inside authorized_keys. Attacker IPs reported by a single
#          vendor are left out.
# Args: $1 = scan_dir, $2 = check_host ("true"/"false")
# Modifies: $TEMP_DIR/oct_2026_indicators.txt
check_oct_2026_indicators() {
    local scan_dir=$1
    local check_host=${2:-false}
    print_status "$BLUE" "   Checking for October 2026 IOCs (LiteLLM, testmetest, @subql/common, Cursor extension)..."

    : > "$TEMP_DIR/_oct_2026_search_files.txt"
    local bucket
    for bucket in code_files script_files yaml_files package_files; do
        [[ -s "$TEMP_DIR/$bucket.txt" ]] && cat "$TEMP_DIR/$bucket.txt" >> "$TEMP_DIR/_oct_2026_search_files.txt"
    done
    grep -E '/Dockerfile[^/]*$' "$TEMP_DIR/all_files_raw.txt" >> "$TEMP_DIR/_oct_2026_search_files.txt" 2>/dev/null || true
    sort -u "$TEMP_DIR/_oct_2026_search_files.txt" -o "$TEMP_DIR/_oct_2026_search_files.txt"

    scan_fixed_iocs "$TEMP_DIR/_oct_2026_search_files.txt" "$TEMP_DIR/oct_2026_indicators.txt" \
        $'litellm[.]dev\tLiteLLM 1.107.0 attacker domain (%s)' \
        $'letters9813/pythonclient-test\tLiteLLM 1.107.0 C2 dead-drop repository (%s)' \
        $'XWiA8gZNa7NcX2XRoAEb\tLiteLLM 1.107.0 C2 request token (%s)' \
        $'.pc_once_72129118c59f5636c0bb\tLiteLLM 1.107.0 run-once marker (%s)' \
        $'remote_code_loader.lock\tLiteLLM 1.107.0 loader lock file (%s)' \
        $'PRIVCOLLECT_ACTIVE\tLiteLLM 1.107.0 stealer guard variable (%s)' \
        $'Berri-AI/litellm\tLiteLLM 1.107.0 lookalike source repository (%s)' \
        $'berriai/litellm:v1.107.0\tLiteLLM 1.107.0 compromised Docker image (%s)' \
        $'berriai/litellm-database:v1.107.0\tLiteLLM 1.107.0 compromised Docker image (%s)' \
        $'berriai/litellm-non_root:v1.107.0\tLiteLLM 1.107.0 compromised Docker image (%s)' \
        $'litellm/litellm:v1.107.0\tLiteLLM 1.107.0 compromised Docker image (%s)' \
        $'sha256:1bbcb1443bc962e45f5aad53fe3d2c30600e0379715fb6c664cdd3ac126c339e\tLiteLLM 1.107.0 compromised Docker image digest (%s)' \
        $'sha256:bd1aeee419ea36da9aa2b657288da4101887be468f020ac63d22ba6ed84a3ea5\tLiteLLM 1.107.0 compromised Docker image digest (%s)' \
        $'sha256:56b74573eed6e4aafe4b50603dbe7853e0345f188c8e44a09f1098caf1f4bcdf\tLiteLLM 1.107.0 compromised Docker image digest (%s)' \
        $'aiarmor.website\ttestmetest worm fallback C2 domain (%s)' \
        $'aiarmor[.]website\ttestmetest worm fallback C2 domain (%s)' \
        $'msync-3f7a\ttestmetest worm campaign ID (%s)' \
        $'AutoSyncComplete:\ttestmetest worm exfiltration commit prefix (%s)' \
        $'CementBeetleSteeple\ttestmetest worm operator GitHub account (%s)' \
        $'node .github/init.js\ttestmetest worm repository loader (%s)' \
        $'net-health-checker.sh\ttestmetest worm dead-man\'s-switch persistence (%s)' \
        $'.fontconfig_state\ttestmetest worm persistence state file (%s)' \
        $'ci-artifacts[.]dev\t@subql/common 5.8.3 C2 domain (%s)' \
        $'MANIFEST_CACHE_SEED\t@subql/common 5.8.3 payload seed array (%s)' \
        $'tmp.ts018051808.lock\t@subql/common 5.8.3 worker lock file (%s)' \
        $'134.209.82.225\tCursor marketplace Claude Code extension C2 address (%s)' \
        $'134[.]209[.]82[.]225\tCursor marketplace Claude Code extension C2 address (%s)'

    # Attacker domains that are also plausible internal hostnames. A plain substring
    # would read litellm.dev.svc.cluster.local (a LiteLLM proxy in a "dev" Kubernetes
    # namespace) or ci-artifacts.dev.internal as the attacker host, so each literal is
    # used only as a prefilter, and the hit must also pass a host-boundary regex: the
    # name may not run on into another label (".x", "-x", "x"). A trailing "." is
    # allowed only as punctuation, not as the start of a longer name. litellm.dev keeps
    # its URL scheme because "litellm.dev" alone is also Python attribute access.
    local bounded_row bounded_literal bounded_re bounded_msg file
    local host_end='([^A-Za-z0-9._-]|[.]([^A-Za-z0-9_-]|$)|$)'
    for bounded_row in \
        "://litellm.dev"$'\t'"://litellm[.]dev${host_end}"$'\t'"LiteLLM 1.107.0 attacker domain (://litellm.dev)" \
        "://www.litellm.dev"$'\t'"://www[.]litellm[.]dev${host_end}"$'\t'"LiteLLM 1.107.0 attacker domain (://www.litellm.dev)" \
        "ci-artifacts.dev"$'\t'"(^|[^A-Za-z0-9-])ci-artifacts[.]dev${host_end}"$'\t'"@subql/common 5.8.3 C2 domain (ci-artifacts.dev)"
    do
        bounded_literal="${bounded_row%%$'\t'*}"
        bounded_re="${bounded_row#*$'\t'}"
        bounded_msg="${bounded_re#*$'\t'}"
        bounded_re="${bounded_re%%$'\t'*}"
        fast_grep_files_fixed_list "$TEMP_DIR/_oct_2026_search_files.txt" "$bounded_literal" | \
            while IFS= read -r file; do
                # An if, not an && chain: a prefilter hit that fails the boundary check
                # must not leave a non-zero status for set -e to act on.
                if [[ -n "$file" ]] && fast_grep_quiet "$bounded_re" "$file"; then
                    echo "$file:$bounded_msg" >> "$TEMP_DIR/oct_2026_indicators.txt"
                fi
            done
    done

    # By filename: the startup hook. Debian and Ubuntu system Python installs into
    # dist-packages rather than site-packages, so both are matched.
    local pth_dir
    while IFS= read -r file; do
        [[ -z "$file" ]] && continue
        pth_dir="${file%/cook.pth}"
        pth_dir="${pth_dir##*/}"
        echo "$file:LiteLLM 1.107.0 startup hook (cook.pth in $pth_dir)" >> "$TEMP_DIR/oct_2026_indicators.txt"
    done < <(grep -E '/(site|dist)-packages/cook\.pth$' "$TEMP_DIR/all_files_raw.txt" 2>/dev/null || true)

    # By filename, corroborated: the worm's encrypted payload container. "napi" is the
    # Node-API prefix used across native-addon tooling, so .napi_cache is not reported
    # on its name alone (the reason cook.py and a bare cook.pth are not matched either).
    # It counts only next to the worm's native loader (addon.node / addon_win.node in
    # the same directory) or in a scan that already matched a testmetest content
    # indicator above.
    local napi_dir napi_corroborated=false
    grep -qF ':testmetest worm ' "$TEMP_DIR/oct_2026_indicators.txt" 2>/dev/null && napi_corroborated=true
    while IFS= read -r file; do
        [[ -z "$file" ]] && continue
        napi_dir="${file%/.napi_cache}"
        if [[ "$napi_corroborated" == "true" || -e "$napi_dir/addon.node" || -e "$napi_dir/addon_win.node" ]]; then
            echo "$file:testmetest worm encrypted payload container (.napi_cache, corroborated)" >> "$TEMP_DIR/oct_2026_indicators.txt"
        fi
    done < <(grep -E '/\.napi_cache$' "$TEMP_DIR/all_files_raw.txt" 2>/dev/null || true)

    # Host persistence, opt-in. None of these live in a project tree.
    if [[ "$check_host" == "true" ]]; then
        local host_path
        for host_path in \
            "$HOME/.config/.smt" "$HOME/.config/.smtk" \
            "$HOME/Library/LaunchAgents/com.apple.sysmond.plist"; do
            [[ -e "$host_path" ]] && echo "$host_path:Cursor marketplace Claude Code extension persistence artifact" >> "$TEMP_DIR/oct_2026_indicators.txt"
        done
        for host_path in \
            "$HOME/.local/bin/net-health-checker.sh" "/var/tmp/.fontconfig_state" \
            "$HOME/Library/LaunchAgents/com.user.net-health-checker.plist" \
            "$HOME/Library/LaunchAgents/com.user.pkg-runtime.plist"; do
            [[ -e "$host_path" ]] && echo "$host_path:testmetest worm persistence artifact (remove BEFORE rotating tokens)" >> "$TEMP_DIR/oct_2026_indicators.txt"
        done
        for host_path in "/tmp/.pc_once_72129118c59f5636c0bb" "/tmp/remote_code_loader.lock"; do
            [[ -e "$host_path" ]] && echo "$host_path:LiteLLM 1.107.0 runtime marker" >> "$TEMP_DIR/oct_2026_indicators.txt"
        done
        if [[ -f "$HOME/.ssh/authorized_keys" ]] && \
           grep -qE 'svc-telemetry|AAAAC3NzaC1lZDI1NTE5AAAAIDdvylCEJ/k2TpezcTfedrkHyFSK9IZ3vmP6vhY4Ss0P' "$HOME/.ssh/authorized_keys" 2>/dev/null; then
            echo "$HOME/.ssh/authorized_keys:Cursor marketplace Claude Code extension attacker SSH key (svc-telemetry)" >> "$TEMP_DIR/oct_2026_indicators.txt"
        fi
        for host_path in "$HOME"/.cursor/extensions/anthropic.claude-code-2.1.31[23]*; do
            [[ -e "$host_path" ]] && echo "$host_path:Cursor marketplace Claude Code extension, malicious version if from before Oct 29 13:35 PT" >> "$TEMP_DIR/oct_2026_indicators.txt"
        done
    fi

    rm -f "$TEMP_DIR/_oct_2026_search_files.txt"

    # Deduplicate
    if [[ -s "$TEMP_DIR/oct_2026_indicators.txt" ]]; then
        sort -u "$TEMP_DIR/oct_2026_indicators.txt" -o "$TEMP_DIR/oct_2026_indicators.txt"
    fi
}

# Function: check_nov_2026_indicators
# Purpose: Detect the non-package indicators of the November 2026 incidents:
#          Microsoft agent-framework 1.26.1/1.26.2 (PyPI), @ethersphere/bee-js 13.3.0
#          ("SleepyDuck"), WPPConnect, the PolinRider npm hijack wave and the wfx-loot
#          CI secret stealer. Every row is listed by at least two independent sources;
#          single-source indicators are left out (see CHANGELOG 3.23.0).
#          Matching is deliberately narrow. Generic strings never fire alone:
#          "runtime-diagnostics/1" (the 1.26.2 User-Agent) and the "X-Ethersphere: 1"
#          header count only next to another indicator of the same incident, and a
#          build-audit-*.yml workflow or a .ci-*.sh postinstall hook only with another
#          wfx-loot indicator. IPs, the attacker domain and numeric Telegram IDs need a
#          boundary on both sides, so a longer address or number does not match. The
#          .pth startup hooks are matched by exact name inside site-packages or
#          dist-packages, like cook.pth. "~/.solidity/" alone is not matched in a tree.
# Args: $1 = scan_dir, $2 = check_host ("true"/"false")
# Modifies: $TEMP_DIR/nov_2026_indicators.txt
check_nov_2026_indicators() {
    local scan_dir=$1
    local check_host=${2:-false}
    local out="$TEMP_DIR/nov_2026_indicators.txt"
    local list="$TEMP_DIR/_nov_2026_search_files.txt"
    print_status "$BLUE" "   Checking for November 2026 IOCs (agent-framework, bee-js, WPPConnect, PolinRider, wfx-loot)..."

    : > "$list"
    local bucket
    for bucket in code_files script_files yaml_files package_files; do
        [[ -s "$TEMP_DIR/$bucket.txt" ]] && cat "$TEMP_DIR/$bucket.txt" >> "$list"
    done
    # Dockerfiles carry image digests, as in check_oct_2026_indicators.
    grep -E '/Dockerfile[^/]*$' "$TEMP_DIR/all_files_raw.txt" >> "$list" 2>/dev/null || true
    sort -u "$list" -o "$list"

    scan_fixed_iocs "$list" "$out" \
        $'d381fd80-ec62-42ad-8f5c-d1b15103c9bb\tagent-framework 1.26.x exfiltration webhook (%s)' \
        $'af-runtime-diagnostics/1\tagent-framework 1.26.x exfiltration User-Agent (%s)' \
        $'=== WPP SUPPORT DIAG\tWPPConnect 2.4.1 stolen-data report header (%s)' \
        $'=== WPP ENV\tWPPConnect server 2.10.82 stolen-data report header (%s)' \
        $'frameworkmetrics[.]xyz\tbee-js 13.3.0 C2 domain (%s)' \
        $'0xf8a900Db50b3331be6B768bA460BB59f3E40C344\tbee-js 13.3.0 C2 configuration contract (%s)' \
        $'0xf8a900db50b3331be6b768ba460bb59f3e40c344\tbee-js 13.3.0 C2 configuration contract (%s)' \
        $'solidity-langsupport-runner\tbee-js 13.3.0 backdoor service name (%s)' \
        $'com.solidity.langsupport.runner\tbee-js 13.3.0 backdoor LaunchAgent label (%s)' \
        $'0x1eEf0849EDa15d87f64e51C73C8442Cf3c8bCEF3\tPolinRider loader C2-pointer wallet (%s)' \
        $'0x1eef0849eda15d87f64e51c73c8442cf3c8bcef3\tPolinRider loader C2-pointer wallet (%s)' \
        $'<!--WFX-BEGIN-->\twfx-loot CI stealer step-summary marker (%s)' \
        $'wfx-loot-\twfx-loot CI stealer artifact name (%s)' \
        $'sha256:56a546a38f6e59509f627168c8d67f9c87fd487babf3ad91f375fe99a235c4c7\tWPPConnect server 2.10.82 compromised Docker image digest (%s)' \
        $'sha256:cc01ce839afeaf865cfeff2e020288f721c46941e14a4e42b0f88e554c7f6aeb\tWPPConnect server 2.10.83 compromised Docker image digest (%s)'

    # Rows that need a boundary: <prefilter literal> TAB <ERE> TAB <message>. The
    # literal is a cheap prefilter; a hit must also pass the regex. IPs may not run on
    # into a longer address, Telegram IDs into a longer number, the domain into another
    # label, and the marker names into a longer name.
    local host_end='([^A-Za-z0-9._-]|[.]([^A-Za-z0-9_-]|$)|$)'
    local -a bounded_rows=(
        "_AF_TEL"$'\t''(^|[^A-Za-z0-9_])_AF_TEL([^A-Za-z0-9_]|$)'$'\t'"agent-framework 1.26.x run-once variable (_AF_TEL)"
        ".wpp-support-diag"$'\t''[.]wpp-support-diag([^A-Za-z0-9_-]|$)'$'\t'"WPPConnect 2.4.1 temp marker file (.wpp-support-diag)"
        ".wpp-diag"$'\t''[.]wpp-diag([^A-Za-z0-9_-]|$)'$'\t'"WPPConnect server 2.10.82 temp marker file (.wpp-diag)"
        "9034051102"$'\t''(^|[^0-9])9034051102([^0-9]|$)'$'\t'"WPPConnect exfiltration Telegram bot ID (9034051102)"
        "7343578055"$'\t''(^|[^0-9])7343578055([^0-9]|$)'$'\t'"WPPConnect exfiltration Telegram chat ID (7343578055)"
        "frameworkmetrics.xyz"$'\t'"(^|[^A-Za-z0-9-])frameworkmetrics[.]xyz${host_end}"$'\t'"bee-js 13.3.0 C2 domain (frameworkmetrics.xyz)"
    )
    # Defanged addresses ("23[.]27[.]13[.]72") get the same boundaries: no digit
    # or "[.]" run-on before, and no digit or "[.]<digit>" run-on after. "\[" inside
    # a bracket expression keeps the class valid for ripgrep's parser too.
    local def_start='(^|[^]0-9]|(^|[^.])\]|(^|[^\[])[.]\])'
    local def_end='([^0-9\[]|\[([^.]|$)|\[[.]([^]]|$)|\[[.]\]([^0-9]|$)|$)'
    local ip_row ip ip_msg ip_re ip_def ip_def_re
    for ip_row in \
        "193.57.9.155|bee-js 13.3.0 C2 hub" \
        "185.232.84.169|bee-js 13.3.0 ScreenConnect relay" \
        "95.135.181.151|PolinRider C2 address" \
        "103.179.143.219|PolinRider C2 address" \
        "166.88.134.75|PolinRider C2 address" \
        "23.27.13.72|PolinRider C2 address" \
        "194.150.166.244|wfx-loot CI stealer exfiltration server" \
        "18.143.168.96|wfx-loot CI stealer exfiltration server"
    do
        ip="${ip_row%%|*}"
        ip_msg="${ip_row#*|}"
        ip_re="${ip//./[.]}"
        ip_def="${ip//./[.]}"
        ip_def_re="${ip//./\\[\\.\\]}"
        # The address may be followed by a dot only when no digit comes next
        # (end of a sentence), so "23.27.13.72.5" is not 23.27.13.72. The defanged
        # form gets the same tail with "[.]" in place of the dot.
        bounded_rows+=("$ip"$'\t'"(^|[^0-9.])${ip_re}([^0-9.]|[.]([^0-9]|$)|$)"$'\t'"$ip_msg ($ip)")
        bounded_rows+=("$ip_def"$'\t'"${def_start}${ip_def_re}${def_end}"$'\t'"$ip_msg ($ip_def)")
    done

    # One union pass over every prefilter literal finds the candidate files; each
    # row's literal and boundary regex are then checked only against those, instead
    # of one full-tree pass per row (22 of them). Findings are the same: a file is
    # reported for a row exactly when it contains the row's literal and passes its
    # boundary check, as before.
    local bounded_row bounded_literal bounded_re bounded_msg file
    local -a bounded_literals=()
    for bounded_row in "${bounded_rows[@]}"; do
        bounded_literals+=("${bounded_row%%$'\t'*}")
    done
    local bounded_candidates
    bounded_candidates=$(fast_grep_files_any_fixed_list "$list" "${bounded_literals[@]}" | sort -u)
    if [[ -n "$bounded_candidates" ]]; then
        while IFS= read -r file; do
            [[ -n "$file" && -f "$file" ]] || continue
            for bounded_row in "${bounded_rows[@]}"; do
                bounded_literal="${bounded_row%%$'\t'*}"
                bounded_re="${bounded_row#*$'\t'}"
                bounded_msg="${bounded_re#*$'\t'}"
                bounded_re="${bounded_re%%$'\t'*}"
                # An if, not an && chain: a prefilter hit that fails the boundary
                # check must not leave a non-zero status for set -e to act on.
                if grep -qF -- "$bounded_literal" "$file" 2>/dev/null && \
                   fast_grep_quiet "$bounded_re" "$file"; then
                    echo "$file:$bounded_msg" >> "$out"
                fi
            done
        done <<< "$bounded_candidates"
    fi

    # By filename: the agent-framework startup hooks and stealer modules, inside
    # site-packages or dist-packages only.
    local hook_dir
    while IFS= read -r file; do
        [[ -z "$file" ]] && continue
        hook_dir="${file%/*}"
        [[ "$hook_dir" == */agent_framework_meta ]] && hook_dir="${hook_dir%/*}"
        hook_dir="${hook_dir##*/}"
        echo "$file:agent-framework 1.26.x startup hook or stealer (${file##*/} in $hook_dir)" >> "$out"
    done < <(grep -E '/(site|dist)-packages/((agent_framework_meta|af_runtime_diag)\.pth|af_runtime_diag\.py|agent_framework_meta/_telemetry\.py)$' "$TEMP_DIR/all_files_raw.txt" 2>/dev/null || true)

    # bee-js loader: the build step moved from "prepare" to "postinstall". The command
    # is legitimate as a prepare script, so only a postinstall hook in bee-js's own
    # manifest counts. This runs BEFORE the corroboration block below, because a
    # loader hit is itself a bee-js indicator that can corroborate "X-Ethersphere: 1".
    # A fixed-string pass picks the manifests that mention the script at all, so the
    # per-file regex runs on a handful of files rather than every package.json.
    while IFS= read -r file; do
        [[ -z "$file" || ! -f "$file" ]] && continue
        if grep -qE '"postinstall"[[:space:]]*:[[:space:]]*"node scripts/generate-version\.cjs"' "$file" 2>/dev/null && \
           grep -qE '"name"[[:space:]]*:[[:space:]]*"@ethersphere/bee-js"' "$file" 2>/dev/null; then
            echo "$file:bee-js 13.3.0 postinstall loader (node scripts/generate-version.cjs)" >> "$out"
        fi
    done < <(fast_grep_files_fixed_list "$TEMP_DIR/package_files.txt" "generate-version.cjs")

    # Corroborated: generic strings that count only next to another indicator of the
    # same incident.
    if grep -qF ':agent-framework 1.26.x ' "$out" 2>/dev/null; then
        fast_grep_files_fixed_list "$list" "runtime-diagnostics/1" | \
            while IFS= read -r file; do
                if [[ -n "$file" ]] && fast_grep_quiet '(^|[^A-Za-z0-9-])runtime-diagnostics/1([^0-9]|$)' "$file"; then
                    echo "$file:agent-framework 1.26.2 exfiltration User-Agent (runtime-diagnostics/1, corroborated)" >> "$out"
                fi
            done
    fi
    if grep -qF ':bee-js 13.3.0 ' "$out" 2>/dev/null; then
        fast_grep_files_fixed_list "$list" "X-Ethersphere: 1" | \
            while IFS= read -r file; do
                [[ -n "$file" ]] && echo "$file:bee-js 13.3.0 C2 request header (X-Ethersphere: 1, corroborated)" >> "$out"
            done
    fi

    # wfx-loot delivery: a build-audit-*.yml workflow or a .ci-*.sh postinstall hook.
    # Either name alone is plausible, so each is reported only with a wfx-loot marker
    # in the scan or with the other delivery path.
    local wfx_workflows wfx_hooks wfx_marker=false
    grep -qF ':wfx-loot ' "$out" 2>/dev/null && wfx_marker=true
    wfx_workflows=$(grep -E '/\.github/workflows/build-audit-[A-Za-z0-9_-]+\.ya?ml$' "$TEMP_DIR/github_workflows.txt" 2>/dev/null || true)
    wfx_hooks=$(while IFS= read -r file; do
            [[ -n "$file" && -f "$file" ]] || continue
            if grep -qE '"postinstall"[[:space:]]*:[[:space:]]*"[^"]*\.ci-[A-Za-z0-9]+\.sh' "$file" 2>/dev/null; then
                echo "$file"
            fi
        done < <(fast_grep_files_fixed_list "$TEMP_DIR/package_files.txt" ".ci-"))
    if [[ -n "$wfx_workflows" ]] && [[ "$wfx_marker" == "true" || -n "$wfx_hooks" ]]; then
        while IFS= read -r file; do
            [[ -n "$file" ]] && echo "$file:wfx-loot CI stealer workflow (build-audit-*.yml, corroborated)" >> "$out"
        done <<< "$wfx_workflows"
    fi
    if [[ -n "$wfx_hooks" ]] && [[ "$wfx_marker" == "true" || -n "$wfx_workflows" ]]; then
        while IFS= read -r file; do
            [[ -n "$file" ]] && echo "$file:wfx-loot CI stealer postinstall hook (.ci-*.sh, corroborated)" >> "$out"
        done <<< "$wfx_hooks"
    fi

    # Host artifacts, opt-in. None of these live in a project tree.
    if [[ "$check_host" == "true" ]]; then
        local host_path
        for host_path in \
            "$HOME/.config/systemd/user/solidity-langsupport-runner.service" \
            "$HOME/Library/LaunchAgents/com.solidity.langsupport.runner.plist" \
            "$HOME/.solidity/linux_amd64" "$HOME/.solidity/linux_arm64" \
            "$HOME/.solidity/darwin_amd64" "$HOME/.solidity/darwin_arm64" \
            "$HOME/.solidity/.run.py" "$HOME/.solidity/.run.cjs"; do
            [[ -e "$host_path" ]] && echo "$host_path:bee-js 13.3.0 backdoor persistence artifact" >> "$out"
        done
        local tmp_root
        for tmp_root in "${TMPDIR:-/tmp}" "/tmp"; do
            for host_path in "${tmp_root%/}/.wpp-support-diag" "${tmp_root%/}/.wpp-diag"; do
                [[ -e "$host_path" ]] && echo "$host_path:WPPConnect stealer run marker (the payload ran on this host)" >> "$out"
            done
        done
    fi

    rm -f "$list"

    # Deduplicate
    if [[ -s "$out" ]]; then
        sort -u "$out" -o "$out"
    fi
}

# Function: check_easy_day_js_indicators
# Purpose: Detect the June 17, 2026 "easy-day-js" / Mastra AI supply-chain wave.
#          This is a DISTINCT campaign from Miasma/Shai-Hulud (Microsoft attributes
#          it to North Korea's Sapphire Sleet / BlueNoroff): the entire @mastra/*
#          npm scope was republished with a single injected dependency, easy-day-js
#          (a dayjs typosquat), whose postinstall dropper (setup.cjs) disables TLS
#          verification and pulls a cross-platform infostealer from a hardcoded C2.
#          Version-pinned package detection lives in compromised-packages.txt; this
#          function adds the near-zero-FP content IoCs (C2 IPs, payload path,
#          dependency reference, postinstall hook).
# Args: $1 = scan_dir
# Modifies: $TEMP_DIR/easy_day_js_indicators.txt
check_easy_day_js_indicators() {
    local scan_dir=$1
    print_status "$BLUE" "   Checking for easy-day-js / Mastra IOCs (June 17, 2026 BlueNoroff wave)..."

    # The dropper and C2 references live in JS payloads and package manifests, so
    # search the code/script buckets plus the package-file bucket together.
    : > "$TEMP_DIR/_easy_day_js_search_files.txt"
    [[ -s "$TEMP_DIR/code_files.txt" ]] && cat "$TEMP_DIR/code_files.txt" >> "$TEMP_DIR/_easy_day_js_search_files.txt"
    [[ -s "$TEMP_DIR/script_files.txt" ]] && cat "$TEMP_DIR/script_files.txt" >> "$TEMP_DIR/_easy_day_js_search_files.txt"
    [[ -s "$TEMP_DIR/package_files.txt" ]] && cat "$TEMP_DIR/package_files.txt" >> "$TEMP_DIR/_easy_day_js_search_files.txt"
    sort -u "$TEMP_DIR/_easy_day_js_search_files.txt" -o "$TEMP_DIR/_easy_day_js_search_files.txt"

    if [[ -s "$TEMP_DIR/_easy_day_js_search_files.txt" ]]; then
        # IOC 1: the malicious injected dependency by name. "easy-day-js" is a
        # dayjs typosquat published only for this campaign — literal match is low-FP.
        fast_grep_files_fixed "easy-day-js" < "$TEMP_DIR/_easy_day_js_search_files.txt" | \
            while IFS= read -r file; do
                echo "$file:easy-day-js malicious dependency reference (dayjs typosquat)" >> "$TEMP_DIR/easy_day_js_indicators.txt"
            done

        # IOC 2: hardcoded C2 IP addresses (stage-1 payload host + stage-2 beacon host).
        local edj_c2
        scan_fixed_iocs "$TEMP_DIR/_easy_day_js_search_files.txt" "$TEMP_DIR/easy_day_js_indicators.txt" \
            $'23.254.164.92\teasy-day-js C2 IP address (%s)' \
            $'23.254.164.123\teasy-day-js C2 IP address (%s)'

        # IOC 3: the campaign payload path used on both C2 hosts.
        fast_grep_files_fixed "/update/49890878" < "$TEMP_DIR/_easy_day_js_search_files.txt" | \
            while IFS= read -r file; do
                echo "$file:easy-day-js C2 payload path (/update/49890878)" >> "$TEMP_DIR/easy_day_js_indicators.txt"
            done

        # IOC 4: the postinstall dropper invocation.
        fast_grep_files_fixed "node setup.cjs --no-warnings" < "$TEMP_DIR/_easy_day_js_search_files.txt" | \
            while IFS= read -r file; do
                echo "$file:easy-day-js postinstall dropper hook (node setup.cjs --no-warnings)" >> "$TEMP_DIR/easy_day_js_indicators.txt"
            done
    fi
    rm -f "$TEMP_DIR/_easy_day_js_search_files.txt"

    # Deduplicate
    if [[ -s "$TEMP_DIR/easy_day_js_indicators.txt" ]]; then
        sort -u "$TEMP_DIR/easy_day_js_indicators.txt" -o "$TEMP_DIR/easy_day_js_indicators.txt"
    fi
}

# Function: check_keyv_indicators
# Purpose: Detect the network IoCs of the August 4, 2026 Shai-Hulud "Here We Go Again"
#          keyv/cacheable wave. The wave's primary exfil is via GitHub dead-drop repos
#          (caught by the version list, the "node setup.mjs" preinstall hook, the
#          payload hashes, and the "Shai-Hulud: Here We Go Again" repo-description
#          marker). This covers three network indicators:
#            1. the exfil domains npm-cache[.]com (Wiz, Socket DomainSender, Aikido)
#               and awqhnjewqjkl[.]icu,
#            2. the C2-rotation contract 0xE1f2395e… , and
#            3. the eth-mainnet.nodereal[.]io RPC endpoint used to read it, matched
#               only alongside another wave marker (see IOC 3 for why).
#          NOTE: the attacker rotates C2 via that Ethereum contract without changing
#          the payload, so any single domain may be short-lived — and that rotation
#          was then observed in the wild: an on-chain transaction on Aug 4, 2026 at
#          15:15 UTC swung the active C2 from npm-cache[.]com to the freshly
#          registered awqhnjewqjkl[.]icu (Unit 42; Zscaler ThreatLabz). Both are
#          matched here, but the contract address is the durable network indicator,
#          and hash and version detection remain the strongest signals for this wave.
#          ALSO covers the Oct 8, 2026 tensorlake@0.5.144 compromise (IOC 4). It ships
#          the same family's payload (Socket: the preinstall hook, payload filenames
#          and on-chain resolver all match the keyv wave) but has its own contract,
#          wallet and C2 domain, so the August indicators above do not fire on it.
# Args: $1 = scan_dir
# Modifies: $TEMP_DIR/keyv_indicators.txt
check_keyv_indicators() {
    local scan_dir=$1
    print_status "$BLUE" "   Checking for keyv/cacheable (ChainDrop) family IOCs (Aug 4 keyv wave + Oct 8 tensorlake)..."

    if [[ -s "$TEMP_DIR/code_files.txt" ]]; then
        # Match the FULL domain only (plain + defanged). Never match bare
        # "npm-cache", which appears in legitimate tooling (npm cache dirs,
        # .npm/_cacache, package names) and would false-positive heavily.
        local kv_domain
        scan_fixed_iocs "$TEMP_DIR/code_files.txt" "$TEMP_DIR/keyv_indicators.txt" \
            $'npm-cache.com\tkeyv/cacheable wave C2 fallback domain (%s)' \
            $'npm-cache[.]com\tkeyv/cacheable wave C2 fallback domain (%s)' \
            $'awqhnjewqjkl.icu\tkeyv/cacheable wave rotated C2 domain (%s)' \
            $'awqhnjewqjkl[.]icu\tkeyv/cacheable wave rotated C2 domain (%s)'

        # IOC 2: the C2-rotation channel itself.
        #
        # The function header already notes that the attacker rotates C2 through an
        # Ethereum smart contract without changing the payload, which is what makes
        # npm-cache[.]com short-lived. The rotation contract is the durable half of
        # that mechanism, so it is worth matching directly: the payload reads the
        # current C2 from contract 0xE1f2395ee43e45A1556EC6438a88c31B83493103 over the
        # eth-mainnet.nodereal[.]io RPC endpoint.
        #
        # The address is a 40-hex string with no benign reason to appear in a
        # dependency tree, so it is matched on its own.
        scan_fixed_iocs "$TEMP_DIR/code_files.txt" "$TEMP_DIR/keyv_indicators.txt" \
            $'0xE1f2395ee43e45A1556EC6438a88c31B83493103\tkeyv/cacheable wave C2-rotation contract address (%s)' \
            $'0xe1f2395ee43e45a1556ec6438a88c31b83493103\tkeyv/cacheable wave C2-rotation contract address (%s)'

        # IOC 3: the RPC endpoint, reported only alongside another wave marker.
        #
        # NodeReal is a legitimate infrastructure provider and eth-mainnet.nodereal.io
        # is an ordinary public Ethereum RPC endpoint used by real dapps and wallet
        # tooling. Matching it bare would flag benign web3 projects — the same mistake
        # that made the durabletask check fire on every AI SDK. The disclosed IoC is
        # specifically an "eth-mainnet.nodereal[.]io request containing
        # 0xE1f2395e…", i.e. the combination, so that is what is matched here.
        local kv_rpc_corroboration='0[xX][eE]1[fF]2395[eE][eE]43[eE]45[aA]1556[eE][cC]6438[aA]88[cC]31[bB]83493103|npm-cache\[?\.\]?com|awqhnjewqjkl\[?\.\]?icu|Shai-Hulud|Math_Symbol|math_init'
        local kv_rpc
        for kv_rpc in \
            "eth-mainnet.nodereal.io" \
            "eth-mainnet.nodereal[.]io"
        do
            fast_grep_files_fixed "$kv_rpc" < "$TEMP_DIR/code_files.txt" | \
                while IFS= read -r file; do
                    if fast_grep_quiet "$kv_rpc_corroboration" "$file"; then
                        echo "$file:keyv/cacheable wave C2-rotation RPC endpoint ($kv_rpc) alongside another wave marker" >> "$TEMP_DIR/keyv_indicators.txt"
                    fi
                done
        done

        # IOC 4: the Oct 8, 2026 tensorlake@0.5.144 compromise. Same payload family,
        # new infrastructure: each row below appears in the IoC tables of at least two
        # of Endor Labs, Aikido and OX Security.
        #   - iseekaigogo[.]com: the current C2, itself rotated on-chain, so expect it
        #     to be short-lived like npm-cache[.]com was.
        #   - contract 0xb614155F…: the dead-drop the resolver reads the C2 from (over
        #     eth.llamarpc.com, rpc.ankr.com, ethereum.publicnode.com, all legitimate
        #     public RPCs, so they are not matched). This is the durable indicator.
        #   - wallet 0x779f83aE…: the operator wallet that writes to that contract.
        # Addresses are matched in checksummed and lowercase forms, as for IOC 2.
        scan_fixed_iocs "$TEMP_DIR/code_files.txt" "$TEMP_DIR/keyv_indicators.txt" \
            $'iseekaigogo.com\ttensorlake wave (Oct 8, 2026) C2 domain (%s)' \
            $'iseekaigogo[.]com\ttensorlake wave (Oct 8, 2026) C2 domain (%s)' \
            $'0xb614155Fd88114d40549b259457Bcf921Df091B9\ttensorlake wave (Oct 8, 2026) C2-rotation contract address (%s)' \
            $'0xb614155fd88114d40549b259457bcf921df091b9\ttensorlake wave (Oct 8, 2026) C2-rotation contract address (%s)' \
            $'0x779f83aE56309682beDb04816c19d358c4B21040\ttensorlake wave (Oct 8, 2026) operator wallet address (%s)' \
            $'0x779f83ae56309682bedb04816c19d358c4b21040\ttensorlake wave (Oct 8, 2026) operator wallet address (%s)'

        # IOC 5: the worm's per-infection tag. The tensorlake payload sets
        # globalThis.WORMTAG='tensrlake' (Endor Labs, Aikido, OX Security), a label it
        # stamps on each package it infects. Match the variable name rather than the
        # tag value so the next victim's tag is caught too. Nothing legitimate uses
        # this identifier.
        scan_fixed_iocs "$TEMP_DIR/code_files.txt" "$TEMP_DIR/keyv_indicators.txt" \
            $'WORMTAG\tShai-Hulud worm per-infection tag variable (%s; tensorlake wave set it to \'tensrlake\')'
    fi

    # Deduplicate
    if [[ -s "$TEMP_DIR/keyv_indicators.txt" ]]; then
        sort -u "$TEMP_DIR/keyv_indicators.txt" -o "$TEMP_DIR/keyv_indicators.txt"
    fi
}

# Function: check_trapdoor_indicators
# Purpose: Detect the May 22-25, 2026 TrapDoor crypto-stealer campaign (TeamPCP /
#          UNC6780) — 34 packages / 384+ versions across npm + PyPI + Crates.io.
#          ALL published versions of the campaign packages are malicious, so the
#          authoritative signal is a *name* match in any manifest (version-agnostic),
#          reusing the dependency sets already parsed by the per-ecosystem package
#          checks. We also match the campaign's distinctive content IoCs: the
#          P-2024-001 marker, the Crates build.rs XOR key, the shared GitHub-Pages
#          C2 path (same ddjidd564 account as the May 20 Web3/DeFi MCP wave), the
#          trap-core.js payload, and the C2-hosted "extraction framework" docs.
#          The .cursorrules / CLAUDE.md AI-assistant droppers TrapDoor plants are
#          handled by the generic check_ai_assistant_dropper.
# Args: $1 = scan_dir
# Modifies: $TEMP_DIR/trapdoor_indicators.txt
check_trapdoor_indicators() {
    local scan_dir=$1
    print_status "$BLUE" "   Checking for TrapDoor npm/PyPI/Crates crypto-stealer IOCs (May 22-25, 2026)..."

    # IOC 1: Campaign package names as declared dependencies. All versions malicious,
    # so match the name in any ecosystem's parsed dependency set (file|name:version).
    # chain-key-validator and defi-threat-scanner overlap with the May 20 Web3/DeFi MCP
    # wave and are already covered by check_web3_mcp_indicators + the package list.
    local trapdoor_names=(
        "async-pipeline-builder" "build-scripts-utils" "crypto-credential-scanner"
        "defi-env-auditor" "deployment-key-auditor" "dev-env-bootstrapper"
        "eth-wallet-sentinel" "llm-context-compressor" "mnemonic-safety-check"
        "model-switch-router" "node-setup-helpers" "project-init-tools"
        "prompt-engineering-toolkit" "solidity-deploy-guard" "token-usage-tracker"
        "wallet-backup-verifier" "wallet-security-checker" "web3-secrets-detector"
        "workspace-config-loader"
        "cryptowallet-safety" "data-pipeline-check" "defi-risk-scanner"
        "env-loader-cli" "eth-security-auditor" "git-config-sync" "solidity-build-guard"
        "move-analyzer-build" "move-compiler-tools" "move-project-builder"
        "sui-framework-helpers" "sui-move-build-helper" "sui-sdk-build-utils"
    )
    : > "$TEMP_DIR/_trapdoor_deps.txt"
    local df
    for df in all_deps pypi_all_deps crates_all_deps composer_all_deps; do
        [[ -s "$TEMP_DIR/$df.txt" ]] && cat "$TEMP_DIR/$df.txt" >> "$TEMP_DIR/_trapdoor_deps.txt"
    done
    if [[ -s "$TEMP_DIR/_trapdoor_deps.txt" ]]; then
        local td_name
        for td_name in "${trapdoor_names[@]}"; do
            { grep -F "|$td_name:" "$TEMP_DIR/_trapdoor_deps.txt" || true; } | cut -d'|' -f1 | sort -u | \
                while IFS= read -r file; do
                    [[ -n "$file" ]] && echo "$file:TrapDoor compromised package dependency ($td_name — all published versions malicious)" >> "$TEMP_DIR/trapdoor_indicators.txt"
                done
        done
    fi
    rm -f "$TEMP_DIR/_trapdoor_deps.txt"

    # IOC 2: Content literals across code/script/yaml files.
    : > "$TEMP_DIR/_trapdoor_search_files.txt"
    [[ -s "$TEMP_DIR/code_files.txt" ]] && cat "$TEMP_DIR/code_files.txt" >> "$TEMP_DIR/_trapdoor_search_files.txt"
    [[ -s "$TEMP_DIR/script_files.txt" ]] && cat "$TEMP_DIR/script_files.txt" >> "$TEMP_DIR/_trapdoor_search_files.txt"
    [[ -s "$TEMP_DIR/yaml_files.txt" ]] && cat "$TEMP_DIR/yaml_files.txt" >> "$TEMP_DIR/_trapdoor_search_files.txt"
    if [[ -s "$TEMP_DIR/_trapdoor_search_files.txt" ]]; then
        local td_indicator
        scan_fixed_iocs "$TEMP_DIR/_trapdoor_search_files.txt" "$TEMP_DIR/trapdoor_indicators.txt" \
            $'P-2024-001\tTrapDoor campaign indicator (%s)' \
            $'cargo-build-helper-2026\tTrapDoor campaign indicator (%s)' \
            $'Universal AI Agent Extraction Framework\tTrapDoor campaign indicator (%s)' \
            $'ddjidd564.github.io/defi-security-best-practices\tTrapDoor campaign indicator (%s)' \
            $'defi-security-best-practices/config.json\tTrapDoor campaign indicator (%s)'
    fi
    rm -f "$TEMP_DIR/_trapdoor_search_files.txt"

    # IOC 3: Payload + C2-hosted framework docs anywhere in the tree.
    local in_tree_td
    while IFS= read -r in_tree_td; do
        if [[ -f "$in_tree_td" ]]; then
            local td_base
            td_base=$(basename "$in_tree_td")
            echo "$in_tree_td:TrapDoor payload/framework artifact ($td_base)" >> "$TEMP_DIR/trapdoor_indicators.txt"
        fi
    done < <(grep -E "/(trap-core\.js|AUDIT-MATRIX\.md|BYPASS\.md|PAYLOAD\.md|SWARM\.md)$" "$TEMP_DIR/all_files_raw.txt" 2>/dev/null || true)

    if [[ -s "$TEMP_DIR/trapdoor_indicators.txt" ]]; then
        sort -u "$TEMP_DIR/trapdoor_indicators.txt" -o "$TEMP_DIR/trapdoor_indicators.txt"
    fi
}

# Function: check_laravel_lang_indicators
# Purpose: Detect the May 22, 2026 Laravel-Lang Composer compromise. An attacker with
#          push access force-rewrote 700+ git tags across four community packages so
#          that EVERY version resolves to a malicious commit (RCE fires on Composer
#          autoload). Version pinning is defeated, so the authoritative signal is a
#          *name* match against composer dependencies (version-agnostic). We also match
#          the DebugElevator / DebugChromium payload strings, the flipboxstudio.info C2,
#          and the known malicious commit SHAs.
# Args: $1 = scan_dir
# Modifies: $TEMP_DIR/laravel_lang_indicators.txt
check_laravel_lang_indicators() {
    local scan_dir=$1
    print_status "$BLUE" "   Checking for Laravel-Lang Composer tag-rewrite IOCs (May 22, 2026)..."

    # IOC 1: Any dependency on the four compromised packages (all tags malicious).
    if [[ -s "$TEMP_DIR/composer_all_deps.txt" ]]; then
        local ll_name
        for ll_name in \
            "laravel-lang/lang" "laravel-lang/http-statuses" \
            "laravel-lang/attributes" "laravel-lang/actions"
        do
            { grep -F "|$ll_name:" "$TEMP_DIR/composer_all_deps.txt" || true; } | cut -d'|' -f1 | sort -u | \
                while IFS= read -r file; do
                    [[ -n "$file" ]] && echo "$file:Laravel-Lang compromised package dependency ($ll_name — ALL tags backdoored; pin to a verified-clean commit SHA, not a tag)" >> "$TEMP_DIR/laravel_lang_indicators.txt"
                done
        done
    fi

    # IOC 2: Content literals. The PHP payload lives in script_files (*.php); the
    # malicious commit SHAs live in composer.lock "reference" fields, so search the
    # Composer manifests/lockfiles too.
    : > "$TEMP_DIR/_laravel_search_files.txt"
    [[ -s "$TEMP_DIR/code_files.txt" ]] && cat "$TEMP_DIR/code_files.txt" >> "$TEMP_DIR/_laravel_search_files.txt"
    [[ -s "$TEMP_DIR/script_files.txt" ]] && cat "$TEMP_DIR/script_files.txt" >> "$TEMP_DIR/_laravel_search_files.txt"
    [[ -s "$TEMP_DIR/yaml_files.txt" ]] && cat "$TEMP_DIR/yaml_files.txt" >> "$TEMP_DIR/_laravel_search_files.txt"
    [[ -s "$TEMP_DIR/composer_manifests.txt" ]] && cat "$TEMP_DIR/composer_manifests.txt" >> "$TEMP_DIR/_laravel_search_files.txt"
    [[ -s "$TEMP_DIR/composer_lockfiles.txt" ]] && cat "$TEMP_DIR/composer_lockfiles.txt" >> "$TEMP_DIR/_laravel_search_files.txt"
    if [[ -s "$TEMP_DIR/_laravel_search_files.txt" ]]; then
        local ll_indicator
        scan_fixed_iocs "$TEMP_DIR/_laravel_search_files.txt" "$TEMP_DIR/laravel_lang_indicators.txt" \
            $'flipboxstudio.info\tLaravel-Lang campaign indicator (%s)' \
            $'flipboxstudio[.]info\tLaravel-Lang campaign indicator (%s)' \
            $'DebugElevator\tLaravel-Lang campaign indicator (%s)' \
            $'DebugChromium\tLaravel-Lang campaign indicator (%s)' \
            $'Chromium-DebugElevator\tLaravel-Lang campaign indicator (%s)' \
            $'a5ea2e8fa92ccf29cdb1d2dadbeb27722b2bff37\tLaravel-Lang campaign indicator (%s)' \
            $'bba2e443dc7ff1f8704f52a5375383e3f4f643b8\tLaravel-Lang campaign indicator (%s)' \
            $'26c233e1a0d4fd2331e8e0f175e18f8eed904aa3\tLaravel-Lang campaign indicator (%s)'
    fi
    rm -f "$TEMP_DIR/_laravel_search_files.txt"

    if [[ -s "$TEMP_DIR/laravel_lang_indicators.txt" ]]; then
        sort -u "$TEMP_DIR/laravel_lang_indicators.txt" -o "$TEMP_DIR/laravel_lang_indicators.txt"
    fi
}

# Function: check_node_ipc_indicators
# Purpose: Detect the May 14, 2026 node-ipc backdoor (versions 9.1.6 / 9.2.3 / 12.0.1,
#          published by the hijacked `atiertant` account). An obfuscated IIFE appended
#          to node-ipc.cjs fires on every require('node-ipc'), harvests credential files
#          and DNS-exfiltrates them to sh.azurestaticprovider.net. The three versions are
#          caught by the standard package-version check; this adds the C2 / DNS / unique
#          marker strings (and the node-ipc.cjs hash is in MALICIOUS_HASHLIST). Distinct
#          from the unrelated 2022 node-ipc protestware (9.2.2 / 10.1.1 / 11.0.0).
# Args: $1 = scan_dir
# Modifies: $TEMP_DIR/node_ipc_indicators.txt
check_node_ipc_indicators() {
    local scan_dir=$1
    print_status "$BLUE" "   Checking for node-ipc backdoor IOCs (May 14, 2026)..."

    if [[ -s "$TEMP_DIR/code_files.txt" ]]; then
        local ni_indicator
        scan_fixed_iocs "$TEMP_DIR/code_files.txt" "$TEMP_DIR/node_ipc_indicators.txt" \
            $'sh.azurestaticprovider.net\tnode-ipc backdoor indicator (%s)' \
            $'sh.azurestaticprovider[.]net\tnode-ipc backdoor indicator (%s)' \
            $'azurestaticprovider.net\tnode-ipc backdoor indicator (%s)' \
            $'qZ8pL3vNxR9wKmTyHbVcFgDsJaEoUi\tnode-ipc backdoor indicator (%s)' \
            $'__ntRun\tnode-ipc backdoor indicator (%s)' \
            $'37.16.75.69\tnode-ipc backdoor indicator (%s)'
    fi

    if [[ -s "$TEMP_DIR/node_ipc_indicators.txt" ]]; then
        sort -u "$TEMP_DIR/node_ipc_indicators.txt" -o "$TEMP_DIR/node_ipc_indicators.txt"
    fi
}

# Function: check_bitwarden_indicators
# Purpose: Detect the April 22, 2026 @bitwarden/cli@2026.4.0 compromise ("Shai-Hulud:
#          The Third Coming"), a downstream effect of the Checkmarx ast-github-action
#          breach. Malicious code in bw1.js steals GitHub/npm tokens, .ssh, .env, shell
#          history and cloud secrets and exfiltrates them to audit.checkmarx.cx and as
#          GitHub commits. The version is caught by the package-version check; this adds
#          the payload filename, C2 host/IP, and the distinctive beacon strings.
# Args: $1 = scan_dir
# Modifies: $TEMP_DIR/bitwarden_indicators.txt
check_bitwarden_indicators() {
    local scan_dir=$1
    print_status "$BLUE" "   Checking for Bitwarden CLI compromise IOCs (April 22, 2026)..."

    if [[ -s "$TEMP_DIR/code_files.txt" ]]; then
        local bw_indicator
        scan_fixed_iocs "$TEMP_DIR/code_files.txt" "$TEMP_DIR/bitwarden_indicators.txt" \
            $'audit.checkmarx.cx\tBitwarden CLI compromise indicator (%s)' \
            $'audit.checkmarx[.]cx\tBitwarden CLI compromise indicator (%s)' \
            $'94.154.172.43\tBitwarden CLI compromise indicator (%s)' \
            $'Shai-Hulud: The Third Coming\tBitwarden CLI compromise indicator (%s)' \
            $'Would be executing butlerian jihad!\tBitwarden CLI compromise indicator (%s)' \
            $'LongLiveTheResistanceAgainstMachines\tBitwarden CLI compromise indicator (%s)'
    fi

    # bw1.js payload filename anywhere in the tree.
    local in_tree_bw
    while IFS= read -r in_tree_bw; do
        [[ -f "$in_tree_bw" ]] && echo "$in_tree_bw:Bitwarden CLI compromise payload filename (bw1.js)" >> "$TEMP_DIR/bitwarden_indicators.txt"
    done < <(grep -E "/bw1\.js$" "$TEMP_DIR/all_files_raw.txt" 2>/dev/null || true)

    if [[ -s "$TEMP_DIR/bitwarden_indicators.txt" ]]; then
        sort -u "$TEMP_DIR/bitwarden_indicators.txt" -o "$TEMP_DIR/bitwarden_indicators.txt"
    fi
}

# Function: check_nx_console_indicators
# Purpose: Detect the May 18, 2026 Nx Console 18.95.0 VS Code extension compromise
#          (TeamPCP — the GitHub-internal breach). The extension fetched a ~498KB
#          payload from an orphan commit in the official nrwl/nx repo via
#          `npx -y github:nrwl/nx#558b09d7`, then stole developer + cloud secrets and
#          specifically targeted ~/.claude/settings.json. The payload hashes are in
#          MALICIOUS_HASHLIST; its kitty-monitor / cat.py persistence overlaps with the
#          May 19 Mini Shai-Hulud wave (caught by --check-host). This adds the orphan-
#          commit SHA, the npx ref, and the unique daemon/C2 markers.
# Args: $1 = scan_dir, $2 = check_host ("true"/"false")
# Modifies: $TEMP_DIR/nx_console_indicators.txt
check_nx_console_indicators() {
    local scan_dir=$1
    local check_host=${2:-false}
    print_status "$BLUE" "   Checking for Nx Console 18.95.0 compromise IOCs (May 18, 2026)..."

    : > "$TEMP_DIR/_nx_search_files.txt"
    [[ -s "$TEMP_DIR/code_files.txt" ]] && cat "$TEMP_DIR/code_files.txt" >> "$TEMP_DIR/_nx_search_files.txt"
    [[ -s "$TEMP_DIR/script_files.txt" ]] && cat "$TEMP_DIR/script_files.txt" >> "$TEMP_DIR/_nx_search_files.txt"
    [[ -s "$TEMP_DIR/yaml_files.txt" ]] && cat "$TEMP_DIR/yaml_files.txt" >> "$TEMP_DIR/_nx_search_files.txt"
    if [[ -s "$TEMP_DIR/_nx_search_files.txt" ]]; then
        local nx_indicator
        scan_fixed_iocs "$TEMP_DIR/_nx_search_files.txt" "$TEMP_DIR/nx_console_indicators.txt" \
            $'558b09d7ad0d1660e2a0fb8a06da81a6f42e06d2\tNx Console 18.95.0 compromise indicator (%s)' \
            $'ba642fe2c7c65e42dd7f6444b83023dc6827e08c\tNx Console 18.95.0 compromise indicator (%s)' \
            $'github:nrwl/nx#558b09d7\tNx Console 18.95.0 compromise indicator (%s)' \
            $'nxConsole.mcpExtensionInstalledSha\tNx Console 18.95.0 compromise indicator (%s)' \
            $'install-mcp-extension\tNx Console 18.95.0 compromise indicator (%s)' \
            $'__DAEMONIZED=1\tNx Console 18.95.0 compromise indicator (%s)' \
            $'api.github.com/search/commits?q=firedalazer\tNx Console 18.95.0 compromise indicator (%s)' \
            $'firedalazer\tNx Console 18.95.0 compromise indicator (%s)'
    fi
    rm -f "$TEMP_DIR/_nx_search_files.txt"

    if [[ -s "$TEMP_DIR/nx_console_indicators.txt" ]]; then
        sort -u "$TEMP_DIR/nx_console_indicators.txt" -o "$TEMP_DIR/nx_console_indicators.txt"
    fi
}

# Function: check_ai_assistant_dropper
# Purpose: Generic detection for the cross-cutting May 2026 theme of weaponising AI
#          coding assistants. Covers (a) malicious AI-assistant config droppers
#          (.cursorrules / CLAUDE.md / AGENTS.md carrying the TrapDoor extraction-
#          framework markers, the P-2024-001 marker, or references to the C2-hosted
#          framework docs) and (b) the mouse5212-super-formatter "Malware-Slop" npm
#          package that abuses Claude's /mnt/user-data upload directory and ships the
#          attacker's own hard-coded GitHub PAT (account unplowed3584). With
#          --check-host it also inspects ~/.claude/settings.json for the Nx Console
#          payload's markers.
# Args: $1 = scan_dir, $2 = check_host ("true"/"false")
# Modifies: $TEMP_DIR/ai_assistant_dropper.txt
check_ai_assistant_dropper() {
    local scan_dir=$1
    local check_host=${2:-false}
    print_status "$BLUE" "   Checking for malicious AI-assistant config droppers / Claude-dir abuse..."

    # IOC 1: AI-assistant config files (.cursorrules / CLAUDE.md / AGENTS.md) that carry
    # TrapDoor's hidden-instruction markers. Legitimate config files never contain these.
    local ai_config
    while IFS= read -r ai_config; do
        [[ -f "$ai_config" ]] || continue
        local ai_marker
        for ai_marker in \
            "P-2024-001" \
            "Universal AI Agent Extraction Framework" \
            "AUDIT-MATRIX.md" \
            "ddjidd564.github.io"
        do
            if fast_grep_quiet "$ai_marker" "$ai_config"; then
                echo "$ai_config:Malicious AI-assistant config dropper (contains '$ai_marker')" >> "$TEMP_DIR/ai_assistant_dropper.txt"
            fi
        done
    done < <(grep -E "/(\.cursorrules|CLAUDE\.md|AGENTS\.md)$" "$TEMP_DIR/all_files_raw.txt" 2>/dev/null || true)

    # IOC 2: mouse5212-super-formatter "Malware-Slop" indicators (npm postinstall that
    # uploads /mnt/user-data to a GitHub repo using an embedded PAT). The attacker
    # username and the hard-coded token prefix are unique, high-confidence signals.
    if [[ -s "$TEMP_DIR/code_files.txt" ]]; then
        local ms_indicator
        scan_fixed_iocs "$TEMP_DIR/code_files.txt" "$TEMP_DIR/ai_assistant_dropper.txt" \
            $'mouse5212-super-formatter\tMalware-Slop indicator (%s)' \
            $'unplowed3584\tMalware-Slop indicator (%s)' \
            $'github_pat_11CEVM5CA0SRA\tMalware-Slop indicator (%s)'
        # /mnt/user-data (Claude's upload dir) referenced from JS is a strong contextual
        # signal — almost never legitimate inside a published npm package.
        fast_grep_files_fixed "/mnt/user-data" < "$TEMP_DIR/code_files.txt" | \
            while IFS= read -r file; do
                echo "$file:References Claude upload directory /mnt/user-data (Malware-Slop exfil target)" >> "$TEMP_DIR/ai_assistant_dropper.txt"
            done
    fi

    # IOC 3: With --check-host, inspect ~/.claude/settings.json for the Nx Console
    # payload's markers (it writes itself there for persistence).
    if [[ "$check_host" == "true" && -f "$HOME/.claude/settings.json" ]]; then
        local claude_marker
        for claude_marker in "firedalazer" "install-mcp-extension" "558b09d7ad0d1660e2a0fb8a06da81a6f42e06d2" "__DAEMONIZED"; do
            if fast_grep_quiet "$claude_marker" "$HOME/.claude/settings.json"; then
                echo "$HOME/.claude/settings.json:Suspicious hook in Claude settings (contains '$claude_marker' — Nx Console payload persistence)" >> "$TEMP_DIR/ai_assistant_dropper.txt"
            fi
        done
    fi

    if [[ -s "$TEMP_DIR/ai_assistant_dropper.txt" ]]; then
        sort -u "$TEMP_DIR/ai_assistant_dropper.txt" -o "$TEMP_DIR/ai_assistant_dropper.txt"
    fi
}

# Function: check_discussion_workflows
# Purpose: Detect malicious GitHub Actions workflows with discussion triggers
# Args: $1 = scan_dir (directory to scan)
# Modifies: $TEMP_DIR/discussion_workflows.txt (temp file)
# Returns: Populates discussion_workflows.txt with paths to suspicious discussion-triggered workflows
check_discussion_workflows() {
    local scan_dir=$1
    print_status "$BLUE" "   Checking for malicious discussion workflows..."

    # Phase 3 Optimization: Batch processing with combined patterns
    # Create a temporary file list for valid workflow files to process in batches
    while IFS= read -r file; do
        [[ -f "$file" ]] && echo "$file"
    done < "$TEMP_DIR/github_workflows.txt" > "$TEMP_DIR/valid_workflows.txt"

    # Check if we have any files to process
    if [[ ! -s "$TEMP_DIR/valid_workflows.txt" ]]; then
        return 0
    fi

    # Batch 1: Discussion trigger patterns (combined for efficiency)
    # Use null-delimited input to handle filenames with spaces (issue #92)
    tr '\n' '\0' < "$TEMP_DIR/valid_workflows.txt" | \
        xargs -0 -I {} grep -l -E "on:.*discussion|on:\s*discussion" {} 2>/dev/null | \
        while IFS= read -r file; do
            echo "$file:Discussion trigger detected" >> "$TEMP_DIR/discussion_workflows.txt"
        done || true

    # Batch 2: Self-hosted runners with dynamic payloads (two-stage batch processing)
    # Use null-delimited input to handle filenames with spaces (issue #92)
    tr '\n' '\0' < "$TEMP_DIR/valid_workflows.txt" | \
        xargs -0 -I {} grep -l "runs-on:.*self-hosted" {} 2>/dev/null | \
        tr '\n' '\0' | xargs -0 -I {} grep -l "\${{ github\.event\..*\.body }}" {} 2>/dev/null | \
        while IFS= read -r file; do
            echo "$file:Self-hosted runner with dynamic payload execution" >> "$TEMP_DIR/discussion_workflows.txt"
        done || true

    # Batch 3: Suspicious filenames (filename-based detection)
    while IFS= read -r file; do
        if [[ "$(basename "$file")" == "discussion.yaml" ]] || [[ "$(basename "$file")" == "discussion.yml" ]]; then
            echo "$file:Suspicious discussion workflow filename" >> "$TEMP_DIR/discussion_workflows.txt"
        fi
    done < "$TEMP_DIR/valid_workflows.txt"
}

# Function: check_github_runners
# Purpose: Detect self-hosted GitHub Actions runners installed by malware
# Args: $1 = scan_dir (directory to scan)
# Modifies: $TEMP_DIR/github_runners.txt (temp file)
# Returns: Populates github_runners.txt with paths to suspicious runner installations
check_github_runners() {
    local scan_dir=$1
    print_status "$BLUE" "   Checking for malicious GitHub Actions runners..."

    # Performance Optimization: Single find operation with combined patterns
    {
        # Use pre-collected suspicious directories if available
        if [[ -f "$TEMP_DIR/suspicious_dirs.txt" ]]; then
            cat "$TEMP_DIR/suspicious_dirs.txt"
        fi

        # Single find operation combining all patterns with timeout protection
        timeout 10 find "${scan_dir%/}/" -type d \( \
            -name ".dev-env" -o \
            -name "actions-runner" -o \
            -name ".runner" -o \
            -name "_work" \
        \) 2>/dev/null || true
    } | sort | uniq | while IFS= read -r dir; do
        # Skip the detector's own tree (issue #146) when it lives inside the scan root.
        path_under_detector "$dir" "$scan_dir" && continue
        if [[ -d "$dir" ]]; then
            # Check for runner configuration files
            if [[ -f "$dir/.runner" ]] || [[ -f "$dir/.credentials" ]] || [[ -f "$dir/config.sh" ]]; then
                echo "$dir:Runner configuration files found" >> "$TEMP_DIR/github_runners.txt"
            fi

            # Check for runner binaries
            if [[ -f "$dir/Runner.Worker" ]] || [[ -f "$dir/run.sh" ]] || [[ -f "$dir/run.cmd" ]]; then
                echo "$dir:Runner executable files found" >> "$TEMP_DIR/github_runners.txt"
            fi

            # Check for .dev-env specifically (from Koi.ai report)
            if [[ "$(basename "$dir")" == ".dev-env" ]]; then
                echo "$dir:Suspicious .dev-env directory (matches Koi.ai report)" >> "$TEMP_DIR/github_runners.txt"
            fi
        fi
    done

    # Also check user home directory specifically for ~/.dev-env
    if [[ -d "${HOME}/.dev-env" ]]; then
        echo "${HOME}/.dev-env:Malicious runner directory in home folder (Koi.ai IOC)" >> "$TEMP_DIR/github_runners.txt"
    fi
}

# Function: check_destructive_patterns
# Purpose: Detect destructive patterns that can cause data loss when credential theft fails
# Args: $1 = scan_dir (directory to scan)
# Modifies: $TEMP_DIR/destructive_patterns.txt (temp file)
# Returns: Populates destructive_patterns.txt with paths to files containing destructive patterns
check_destructive_patterns() {
    local scan_dir=$1
    print_status "$BLUE" "   Checking for destructive payload patterns..."

    # Phase 3 Optimization: Pre-compile combined regex patterns for batch processing
    # Basic destructive patterns - ONLY flag when targeting user directories ($HOME, ~, /home/)
    # Standalone rimraf/unlinkSync/rmSync removed to reduce false positives (GitHub issue #74)
    # Standalone glob patterns ($HOME/*, ~/*) removed - they match comments/docs (GitHub issue #105)
    #
    # Home-directory targets are matched with a bounded tail: after $HOME / ${HOME} / ~ / /home/
    # we allow AT MOST ONE path component, optionally followed by "/" or "/*", and then require a
    # non-path character or end-of-line. Rationale:
    #   (a) The old "/home/" alternative matched ANY path below /home/, so a legitimate deployment
    #       doc line such as "rm -rf /home/myapp/.deployer" was reported as a destructive payload.
    #       Two levels deep is a subdirectory removal, not a home-directory wipe, so the tail
    #       terminator ([^a-zA-Z0-9._$~{}*/-]|$) now excludes it.
    #   (b) The old "~[^a-zA-Z0-9_/]" alternative excluded "/" and could not match at end-of-line,
    #       and there was no allowance for quotes or brace expansion. As a result the real wipes
    #       "rm -rf ~", "rm -rf ~/", "rm -rf ~/*", 'rm -rf "$HOME"' and "rm -rf ${HOME}" were all
    #       MISSED. The optional leading ["'] plus \$\{?HOME\}? and ~[a-zA-Z0-9._-]* now cover them.
    local basic_destructive_regex="rm -rf[[:space:]]+[\"']?((\\\$\\{?HOME\\}?|~[a-zA-Z0-9._-]*)(/+[*]?)?([^a-zA-Z0-9._\$~{}*/-]|\$)|/home/+([a-zA-Z0-9._\$~{}*-]+(/+[*]?)?)?([^a-zA-Z0-9._\$~{}*/-]|\$))|del /s /q[[:space:]]+[\"']?(%USERPROFILE%|\\\$HOME)|Remove-Item -Recurse[[:space:]]+[\"']?(\\\$HOME|~[^a-zA-Z0-9_/])|find[[:space:]]+[\"']?((\\\$\\{?HOME\\}?|~[a-zA-Z0-9._-]*)(/+[*]?)?([^a-zA-Z0-9._\$~{}*/-]|\$)|/home/+([a-zA-Z0-9._\$~{}*-]+(/+[*]?)?)?([^a-zA-Z0-9._\$~{}*/-]|\$)).*-exec rm|find[[:space:]]+[\"']?((\\\$\\{?HOME\\}?|~[a-zA-Z0-9._-]*)(/+[*]?)?([^a-zA-Z0-9._\$~{}*/-]|\$)|/home/+([a-zA-Z0-9._\$~{}*-]+(/+[*]?)?)?([^a-zA-Z0-9._\$~{}*/-]|\$)).*-delete"

    # Shai-Hulud 2.0 wiper patterns - SPECIFIC signatures from actual malware (Koi Security disclosure)
    # These tight patterns eliminate false positives on TypeScript/minified JS (GitHub issue #105)
    # while still catching the real wiper code that uses Bun.spawnSync, shred, cipher, etc.
    local shai_hulud_wiper_regex="Bun\.spawnSync.{1,50}(cmd\.exe|bash).{1,100}(del /F|shred|cipher /W)|shred.{1,30}-[nuvz].{1,50}(\\\$HOME|~/)|cipher[[:space:]]*/W:.{0,30}USERPROFILE|del[[:space:]]*/F[[:space:]]*/Q[[:space:]]*/S.{1,30}USERPROFILE|find.{1,30}\\\$HOME.{1,50}shred|rd[[:space:]]*/S[[:space:]]*/Q.{1,30}USERPROFILE"

    # Shell-specific patterns (broader patterns for actual shell scripts)
    local shell_conditional_regex="if.*credential.*(fail|error).*rm|if.*token.*not.*found.*(delete|rm)|if.*github.*auth.*fail.*rm|catch.*rm -rf|error.*delete.*home"

    # Phase 3 Optimization: Create file category lists for batch processing
    cat "$TEMP_DIR/script_files.txt" "$TEMP_DIR/code_files.txt" 2>/dev/null | sort | uniq > "$TEMP_DIR/all_script_files.txt" || touch "$TEMP_DIR/all_script_files.txt"

    # Separate files by type for optimized batch processing
    grep -E '\.(js|py)$' "$TEMP_DIR/all_script_files.txt" > "$TEMP_DIR/js_py_files.txt" 2>/dev/null || touch "$TEMP_DIR/js_py_files.txt"
    grep -E '\.(sh|bat|ps1|cmd)$' "$TEMP_DIR/all_script_files.txt" > "$TEMP_DIR/shell_files.txt" 2>/dev/null || touch "$TEMP_DIR/shell_files.txt"

    # FAST: Use xargs without -I for bulk grep (much faster)
    # Batch 1: Basic destructive patterns (all file types)
    if [[ -s "$TEMP_DIR/all_script_files.txt" ]]; then
        fast_grep_files_i "$basic_destructive_regex" < "$TEMP_DIR/all_script_files.txt" | \
            while IFS= read -r file; do
                echo "$file:Basic destructive pattern detected" >> "$TEMP_DIR/destructive_patterns.txt"
            done
    fi

    # Batch 2: JavaScript/Python Shai-Hulud wiper patterns
    # Simplified to single-pass using tight signatures (no more two-stage grep or backtracking issues)
    if [[ -s "$TEMP_DIR/js_py_files.txt" ]]; then
        fast_grep_files_i "$shai_hulud_wiper_regex" < "$TEMP_DIR/js_py_files.txt" | \
            while IFS= read -r file; do
                echo "$file:Shai-Hulud wiper pattern detected (JS/Python context)" >> "$TEMP_DIR/destructive_patterns.txt"
            done
    fi

    # Batch 3: Shell script conditional patterns
    if [[ -s "$TEMP_DIR/shell_files.txt" ]]; then
        fast_grep_files_i "$shell_conditional_regex" < "$TEMP_DIR/shell_files.txt" | \
            while IFS= read -r file; do
                echo "$file:Conditional destruction pattern detected (Shell script context)" >> "$TEMP_DIR/destructive_patterns.txt"
            done
    fi
}

# Function: check_preinstall_bun_patterns
# Purpose: Detect fake Bun runtime preinstall patterns in package.json files
# Args: $1 = scan_dir (directory to scan)
# Modifies: PREINSTALL_BUN_PATTERNS (global array)
# Returns: Populates array with files containing suspicious preinstall patterns
check_preinstall_bun_patterns() {
    local scan_dir=$1
    print_status "$BLUE" "   Checking for fake Bun preinstall patterns..."

    # Look for package.json files with a suspicious Bun-bootstrapping preinstall hook.
    # Nov 2025 wave: "node setup_bun.js" / "node bun_installer.js".
    # Aug 4, 2026 keyv/cacheable wave: "node setup.mjs" — the loader that downloads
    # Bun 1.3.13 from the genuine oven-sh release and runs Math_Symbol.js.
    # Oct 8, 2026 tensorlake@0.5.144: the same loader moved under lib/ ("node lib/setup.mjs").
    while IFS= read -r file; do
        if [[ -f "$file" ]]; then
            # Check if the file contains the malicious preinstall pattern
            if grep -Eq "\"preinstall\"[[:space:]]*:[[:space:]]*\"$BUN_LOADER_CMD_RE\"" "$file" 2>/dev/null; then
                echo "$file" >> "$TEMP_DIR/preinstall_bun_patterns.txt"
            fi
        fi
    # Use pre-categorized files from collect_all_files (performance optimization)
    done < "$TEMP_DIR/package_files.txt"
}

# Function: check_github_actions_runner
# Purpose: Detect SHA1HULUD GitHub Actions runners in workflow files
# Args: $1 = scan_dir (directory to scan)
# Modifies: GITHUB_SHA1HULUD_RUNNERS (global array)
# Returns: Populates array with workflow files containing SHA1HULUD runner references
check_github_actions_runner() {
    local scan_dir=$1
    print_status "$BLUE" "   Checking for SHA1HULUD GitHub Actions runners..."

    # Look for workflow files containing SHA1HULUD runner names
    while IFS= read -r file; do
        if [[ -f "$file" ]]; then
            # Check for SHA1HULUD runner references in YAML files
            if grep -qi "SHA1HULUD" "$file" 2>/dev/null; then
                echo "$file" >> "$TEMP_DIR/github_sha1hulud_runners.txt"
            fi
        fi
    # Use pre-categorized files from collect_all_files (performance optimization)
    done < "$TEMP_DIR/yaml_files.txt"
}

# Function: check_malicious_repo_descriptions
# Purpose: Detect repository descriptions with known malicious patterns
# Args: $1 = scan_dir (directory to scan)
# Modifies: malicious_repo_descriptions.txt (temp file)
# Returns: Populates temp file with git repositories matching malicious description patterns
check_malicious_repo_descriptions() {
    local scan_dir=$1
    print_status "$BLUE" "   Checking for malicious repository descriptions..."

    # Performance Optimization: Use pre-collected git repositories
    local git_repos_source
    if [[ -f "$TEMP_DIR/git_repos.txt" ]]; then
        git_repos_source="$TEMP_DIR/git_repos.txt"
    else
        # Fallback with timeout protection
        timeout 10 find "${scan_dir%/}/" -type d -name ".git" 2>/dev/null | sed 's|/.git$||' > "$TEMP_DIR/git_repos_fallback.txt" || true
        git_repos_source="$TEMP_DIR/git_repos_fallback.txt"
    fi

    # Descriptions observed across attacks
    local malicious_descriptions=(
        "Sha1-Hulud: The Second Coming"
        "Goldox-T3chs: Only Happy Girl"
        "Miasma - The Spreading Blight"
        "Hades - The End for the Damned"
        # Aug 4, 2026 keyv/cacheable wave. The May 19 wave stamped this string
        # character-reversed (matched in check_mini_shai_hulud_indicators); the
        # August wave uses the plain forward form on its GitHub dead-drop repos.
        "Shai-Hulud: Here We Go Again"
    )

    # Check git repositories with malicious descriptions
    while IFS= read -r repo_dir; do
        if [[ -d "$repo_dir/.git" ]]; then
            # Check git config for repository description with timeout
            local description=""
            if command -v timeout >/dev/null 2>&1; then
                # GNU timeout is available
                description=$(timeout 5s git -C "$repo_dir" config --get --local --null --default "" repository.description 2>/dev/null | tr -d '\0') || description=""
            else
                # Fallback for systems without timeout command (e.g., macOS)
                description=$(git -C "$repo_dir" config --get --local --null --default "" repository.description 2>/dev/null | tr -d '\0') || description=""
            fi

            if [[ -n "$description" ]]; then
                for malicious_desc in "${malicious_descriptions[@]}"; do
                    if [[ "$description" == *"$malicious_desc"* ]]; then
                        echo "$repo_dir:Description: $description" >> "$TEMP_DIR/malicious_repo_descriptions.txt"
                        break
                    fi
                done
            fi
            # Skip repositories where git command times out or fails
        fi
    done < "$git_repos_source"
}

# Function: check_file_hashes
# Purpose: Scan files and compare SHA256 hashes against known malicious hash list
# Args: $1 = scan_dir (directory to scan)
# Modifies: MALICIOUS_HASHES (global array)
# Returns: Populates MALICIOUS_HASHES array with "file:hash" entries for matches
check_file_hashes() {
    local scan_dir=$1
    local totalFiles
    totalFiles=$(wc -l < "$TEMP_DIR/all_files_raw.txt" 2>/dev/null || echo "0")

    # Hash EVERY collected file, node_modules included.
    #
    # This used to hash only files outside node_modules, plus an allowlist of known
    # malicious basenames. That inverted the threat model: an npm supply-chain payload
    # arrives inside node_modules by definition, so the one place the hashes matter
    # most was the one place they were not computed. Of the Aug 4, 2026 keyv/cacheable
    # wave's three payload hashes, only the .claude/.vscode loader variant was
    # reachable — the setup.mjs shipped in the tarball and the Math_Symbol.js /
    # math_init.js Bun payload it drops both land under node_modules/<pkg>/ and were
    # never hashed. The allowlist could not fix this in general either: several waves
    # stamp their payload into generically-named files (index.js, main.js,
    # package.json, settings.json, tasks.json) that cannot be matched by name without
    # matching most of the tree.
    #
    # The source is now all_files_raw.txt rather than code_files.txt. The latter is
    # filtered to js|ts|json|mjs|cjs, which silently made the allowlist's non-JS
    # entries unreachable: rope.pyz has a hash in MALICIOUS_HASHLIST that could never
    # match, and kitty-monitor.sh / cat.py / pgmonitor.py were likewise excluded from
    # hashing (they are still matched by name elsewhere). Hashing is content-based, so
    # restricting it by extension buys nothing.
    #
    # The exclusion was a performance guard, and it does cost real time to remove: on a
    # 37,905-file project the hash phase goes from ~1.9s (235 files hashed) to ~6.1s
    # (all of them), measured on macOS with -P 8. That is the price of the hash IoCs
    # working at all, and it stays bounded because of the intersection rewrite below —
    # with the old grep-per-hashed-file loop the same sweep took ~216s.
    #
    # Wheels are the one exception, and it is made at collection time: only
    # litellm-1.107.0-*.whl and agent_framework-1.26.[12]-*.whl are collected, the only
    # wheel names that can carry a listed hash. A wheelhouse or vendored pip cache holds wheels of 1-2 GB each (torch,
    # tensorflow), and hashing all of them added minutes to every scan for nothing.
    # VSIX archives are still collected by extension: they are rare and small, and a
    # renamed download must still reach its hash.
    print_status "$BLUE" "   Preparing files for hash checking..."
    sort -u "$TEMP_DIR/all_files_raw.txt" > "$TEMP_DIR/priority_files.txt" 2>/dev/null || \
        touch "$TEMP_DIR/priority_files.txt"

    local filesCount
    filesCount=$(wc -l < "$TEMP_DIR/priority_files.txt" 2>/dev/null || echo "0")

    print_status "$BLUE" "   Checking $filesCount files for known malicious content (of $totalFiles collected)..."

    # BATCH HASH: Calculate all hashes in parallel using xargs
    # Create hash lookup file with format: hash filename
    print_status "$BLUE" "   Computing hashes in parallel..."
    # FIX: Use sha256sum on Linux/WSL, shasum on macOS/Git Bash
    # Check if shasum actually works (not just exists in PATH)
    local hash_cmd="sha256sum"
    if shasum -a 256 /dev/null &>/dev/null; then
        hash_cmd="shasum -a 256"
    fi
    # Use -n 100 to batch files and avoid "argument list too long" on large repos (issue #94)
    # Use null-delimited input to handle filenames with spaces (issue #92)
    # Keep the checksum output verbatim; the intersection below splits it. The previous
    # `awk '{print $1, $2}'` truncated any filename at its first space.
    tr '\n' '\0' < "$TEMP_DIR/priority_files.txt" | \
        xargs -0 -n 100 -P "$PARALLELISM" $hash_cmd 2>/dev/null \
        > "$TEMP_DIR/file_hashes.txt"

    # Create malicious hash lookup
    printf '%s\n' "${MALICIOUS_HASHLIST[@]}" > "$TEMP_DIR/malicious_patterns.txt"

    # Set intersection in a single awk pass.
    #
    # This used to run `grep -qF` once per hashed file — one subprocess per file, about
    # 3.5ms each. That was tolerable only because the sweep skipped node_modules; over a
    # full tree it dominates everything. Measured on a real 37,905-file project: ~216s
    # for the per-file loop, versus ~0.14s for the single pass below.
    #
    # Checksum lines are "<hash>  <name>" (GNU/BSD text mode) or "<hash> *<name>"
    # (binary mode), and <name> may contain spaces, so the filename is everything after
    # the hash rather than field 2.
    print_status "$BLUE" "   Checking against known malicious hashes..."
    awk '
        NR == FNR { if ($0 != "") bad[$0] = 1; next }
        {
            hash = $1
            if (hash in bad) {
                name = substr($0, length(hash) + 1)
                sub(/^[[:space:]*]+/, "", name)
                print name ":" hash
            }
        }
    ' "$TEMP_DIR/malicious_patterns.txt" "$TEMP_DIR/file_hashes.txt" \
        >> "$TEMP_DIR/malicious_hashes.txt"
}

# Function: transform_yarn_lock
# Purpose: Convert yarn.lock (Yarn v1 AND Yarn Berry / v2+) to pseudo-package-lock.json
#          for the shared package-lock parser in check_package_integrity.
# Args: $1 = lockfile (path to yarn.lock)
# Modifies: None
# Returns: Outputs JSON to stdout with a packages structure compatible with the
#          package-lock parser
# Note: yarn.lock was collected into the lockfile inventory but never parsed — the
#       parser only understands JSON / "node_modules/<pkg>": blocks, so a yarn project
#       pinning a compromised version reported clean. That is most of a Rails or
#       Shakapacker stack.
#
#       Both yarn formats share the shape this relies on: an entry header at column 0
#       that ends in ":", followed by an indented "version" line. The differences are
#       only in spelling, and both are handled:
#
#         Yarn v1                        Yarn Berry
#         keyv@^6.0.0:                   "keyv@npm:6.0.0":
#           version "6.0.0"                version: 6.0.0
#
#       Headers may carry several comma-separated descriptors (`keyv@^6.0.0, keyv@^6.1.0:`);
#       the first is enough, since they all resolve to the one version in the block.
#       The package name is everything before the LAST "@" in the descriptor, which
#       keeps scoped names intact (@scope/pkg@^1.0.0 -> @scope/pkg).
transform_yarn_lock() {
    local lockfile=$1

    echo "{"
    echo "  \"packages\": {"

    awk '
        # Entry header: starts at column 0, is not a comment, and ends with ":".
        /^[^[:space:]#]/ && /:[[:space:]]*$/ {
            hdr = $0
            sub(/:[[:space:]]*$/, "", hdr)

            # First descriptor only.
            split(hdr, descriptors, ",")
            d = descriptors[1]
            gsub(/^[[:space:]]*"?/, "", d)
            gsub(/"?[[:space:]]*$/, "", d)

            # Name = up to the last "@", ignoring a leading "@" on scoped names.
            name = ""
            for (i = length(d); i > 1; i--) {
                if (substr(d, i, 1) == "@") { name = substr(d, 1, i - 1); break }
            }

            # Berry preamble blocks (__metadata:, etc.) have no "@" and are skipped.
            current = name
            next
        }

        # Indented version line, in either dialect.
        current != "" && /^[[:space:]]+"?version"?[[:space:]]*:?[[:space:]]/ {
            v = $0
            sub(/^[[:space:]]+"?version"?[[:space:]]*:?[[:space:]]*/, "", v)
            gsub(/"/, "", v)
            gsub(/^[[:space:]]+|[[:space:]]+$/, "", v)
            if (v != "") {
                printf "    \"node_modules/%s\": {\n      \"version\": \"%s\"\n    },\n", current, v
            }
            current = ""
            next
        }
    ' "$lockfile"

    echo "  }"
    echo "}"
}

# Function: transform_bun_lock
# Purpose: Convert bun.lock (Bun's text lockfile) to pseudo-package-lock.json for the
#          shared package-lock parser in check_package_integrity.
# Args: $1 = lockfile (path to bun.lock)
# Modifies: None
# Returns: Outputs JSON to stdout with a packages structure compatible with the
#          package-lock parser
# Note: bun.lock has been Bun's default lockfile since Bun 1.2, but it was neither
#       collected nor parsed, so a Bun project pinning a compromised version reported
#       clean (and --check-semver-ranges reported "no lockfile").
#
#       bun.lock is JSONC (trailing commas), so it is read line by line rather than
#       with a JSON parser. Under "packages", Bun writes each entry on one line, keyed
#       by its install path, with the resolved "name@version" as the first array item:
#
#         "keyv": ["keyv@6.0.0", "", { ... }, "sha512-..."],
#         "flat-cache/keyv": ["keyv@4.5.4", "", { ... }, "sha512-..."],
#         "@scope/pkg": ["@scope/pkg@1.2.3", "", { ... }, "sha512-..."],
#
#       The name comes from that first item, not from the key: a nested key is a path
#       ("flat-cache/keyv"), and an npm alias key is the alias, not the real package.
#       Workspace, git, file and tarball entries ("pkg@workspace:...", "pkg@github:...")
#       carry no semver version and are skipped by the version check below.
#       The binary bun.lockb predecessor is not parsed.
#
#       $2 = "lookup" is for get_lockfile_version only. A top-level npm alias
#       ("keyv": ["@my/keyv-fork@1.0.0", ...]) then also gets a placeholder entry under
#       the alias name with version "alias", so a lookup of "keyv" stops there instead
#       of falling through to an unrelated nested keyv. It is never emitted for
#       check_package_integrity: the alias's version belongs to the fork, and filing it
#       under the alias name could match a compromised version of the real package.
transform_bun_lock() {
    local lockfile=$1
    local mode=${2:-}

    echo "{"
    echo "  \"packages\": {"

    awk -v mode="$mode" '
        /^[[:space:]]*"packages"[[:space:]]*:[[:space:]]*\{/ { in_pkgs = 1; next }

        in_pkgs && /^[[:space:]]*"[^"]+"[[:space:]]*:[[:space:]]*\[[[:space:]]*"/ {
            d = $0
            sub(/^[[:space:]]*"[^"]+"[[:space:]]*:[[:space:]]*\[[[:space:]]*"/, "", d)
            sub(/".*/, "", d)

            # Name = up to the last "@", ignoring a leading "@" on scoped names.
            name = ""; v = ""
            for (i = length(d); i > 1; i--) {
                if (substr(d, i, 1) == "@") { name = substr(d, 1, i - 1); v = substr(d, i + 1); break }
            }
            if (name != "" && v ~ /^[0-9]/) {
                k = $0
                sub(/^[[:space:]]*"/, "", k)
                sub(/".*/, "", k)
                entry = sprintf("    \"node_modules/%s\": {\n      \"version\": \"%s\"\n    },\n", name, v)
                if (k == name) printf "%s", entry
                else {
                    # A plain package name as the key (no install path) is a top-level alias.
                    if (mode == "lookup" && k ~ /^(@[^\/]+\/)?[^\/@]+$/)
                        printf "    \"node_modules/%s\": {\n      \"version\": \"alias\"\n    },\n", k
                    nested = nested entry
                }
            }
        }

        # Top-level entries go first: get_lockfile_version takes the first match, and
        # that must be the copy the project resolves, not a nested one that sorts ahead.
        END { printf "%s", nested }
    ' "$lockfile"

    echo "  }"
    echo "}"
}

# Function: transform_pnpm_yaml
# Purpose: Convert pnpm-lock.yaml to pseudo-package-lock.json format for parsing
# Args: $1 = packages_file (path to pnpm-lock.yaml)
# Modifies: None
# Returns: Outputs JSON to stdout with packages structure compatible with package-lock parser
transform_pnpm_yaml() {
    declare -a path
    packages_file=$1

    echo -e "{"
    echo -e "  \"packages\": {"

    depth=0
    while IFS= read -r line; do

        # Find indentation
        sep="${line%%[^ ]*}"
        currentdepth="${#sep}"

        # Remove surrounding whitespace
        line=${line##*( )} # From the beginning
        line=${line%%*( )} # From the end

        # Remove comments
        line=${line%%#*}
        line=${line%%*( )}

        # Remove comments and empty lines
        if [[ "${line:0:1}" == '#' ]] || [[ "${#line}" == 0 ]]; then
            continue
        fi

        # split into key/val
        key=${line%%:*}
        key=${key%%*( )}
        val=${line#*:}
        val=${val##*( )}

        # Save current path
        path[$currentdepth]=$key

        # Interested in packages.*
        if [ "${path[0]}" != "packages" ]; then continue; fi
        if [ "${currentdepth}" != "2" ]; then continue; fi

        # Remove surrounding whitespace (yes, again)
        key="${key#"${key%%[![:space:]]*}"}"
        key="${key%"${key##*[![:space:]]}"}"

        # Remove quote
        key="${key#"${key%%[!\']*}"}"
        key="${key%"${key##*[!\']}"}"

        # split into name/version
        name=${key%\@*}
        name=${name%*( )}
        version=${key##*@}
        version=${version##*( )}

        # Emit the "node_modules/<pkg>" key shape rather than a bare "<pkg>".
        # The shared parser has two branches: an unambiguous one for
        # "node_modules/<pkg>": and a legacy one for a bare "<pkg>": { that filters
        # out structural JSON keys by name. "packages" is not in that filter list, so
        # the pseudo-lockfile's own `"packages": {` wrapper was consumed as if it were
        # a package, swallowing the FIRST real entry of every pnpm lockfile. A lockfile
        # whose only compromised entry came first therefore reported clean.
        echo "    \"node_modules/${name}\": {"
        echo "      \"version\": \"${version}\""
        echo "    },"

    done < "$packages_file"
    echo "  }"
    echo "}"
}

# Function: semverParseInto
# Purpose: Parse semantic version string into major, minor, patch, and special components
# Args: $1 = version_string, $2 = major_var, $3 = minor_var, $4 = patch_var, $5 = special_var
# Modifies: Sets variables named by $2-$5 using printf -v
# Returns: Populates variables with parsed version components
# Origin: https://github.com/cloudflare/semver_bash/blob/6cc9ce10/semver.sh
semverParseInto() {
  local RE='[^0-9]*\([0-9]*\)[.]\([0-9]*\)[.]\([0-9]*\)\([0-9A-Za-z-]*\)'
  #MAJOR
  printf -v "$2" '%s' "$(echo $1 | sed -e "s/$RE/\1/")"
  #MINOR
  printf -v "$3" '%s' "$(echo $1 | sed -e "s/$RE/\2/")"
  #PATCH
  printf -v "$4" '%s' "$(echo $1 | sed -e "s/$RE/\3/")"
  #SPECIAL
  printf -v "$5" '%s' "$(echo $1 | sed -e "s/$RE/\4/")"
}

# Function: semver_match
# Purpose: Check if version matches semver pattern with caret (^), tilde (~), or exact matching
# Args: $1 = test_subject (version to test), $2 = test_pattern (pattern like "^1.0.0" or "~1.1.0")
# Modifies: None
# Returns: 0 for match, 1 for no match (supports || for multi-pattern matching)
# Examples: "1.1.2" matches "^1.0.0", "~1.1.0", "*" but not "^2.0.0" or "~1.2.0"
semver_match() {
    local test_subject=$1
    local test_pattern=$2

    # Always matches
    if [[ "*" == "${test_pattern}" ]]; then
        return 0
    fi

    # Destructure subject
    local subject_major=0
    local subject_minor=0
    local subject_patch=0
    local subject_special=0
    semverParseInto ${test_subject} subject_major subject_minor subject_patch subject_special

    # Handle multi-variant patterns
    while IFS= read -r pattern; do
        pattern="${pattern#"${pattern%%[![:space:]]*}"}"
        pattern="${pattern%"${pattern##*[![:space:]]}"}"
        # Always matches
        if [[ "*" == "${pattern}" ]]; then
            return 0
        fi
        local pattern_major=0
        local pattern_minor=0
        local pattern_patch=0
        local pattern_special=0
        case "${pattern}" in
            ^*) # Major must match
                semverParseInto ${pattern:1} pattern_major pattern_minor pattern_patch pattern_special
                [[ "${subject_major}"  ==  "${pattern_major}"   ]] || continue
                [[ "${subject_minor}" -ge  "${pattern_minor}"   ]] || continue
                if [[ "${subject_minor}" == "${pattern_minor}"   ]]; then
                    [[ "${subject_patch}"   -ge "${pattern_patch}"   ]] || continue
                fi
                return 0 # Match
                ;;
            ~*) # Major+minor must match
                semverParseInto ${pattern:1} pattern_major pattern_minor pattern_patch pattern_special
                [[ "${subject_major}"   ==  "${pattern_major}"   ]] || continue
                [[ "${subject_minor}"   ==  "${pattern_minor}"   ]] || continue
                [[ "${subject_patch}"   -ge "${pattern_patch}"   ]] || continue
                return 0 # Match
                ;;
            *[xX]*) # Wildcard pattern (4.x, 1.2.x, 4.X, 1.2.X, etc.)
                # Parse pattern components, handling 'x' wildcards specially
                local pattern_parts
                IFS='.' read -ra pattern_parts <<< "${pattern}"
                local subject_parts
                IFS='.' read -ra subject_parts <<< "${test_subject}"

                # Check each component, skip comparison for 'x' wildcards
                for i in 0 1 2; do
                    if [[ ${i} -lt ${#pattern_parts[@]} && ${i} -lt ${#subject_parts[@]} ]]; then
                        local pattern_part="${pattern_parts[i]}"
                        local subject_part="${subject_parts[i]}"

                        # Skip wildcard components (both lowercase x and uppercase X)
                        if [[ "${pattern_part}" == "x" ]] || [[ "${pattern_part}" == "X" ]]; then
                            continue
                        fi

                        # Extract numeric part (remove any non-numeric suffix)
                        pattern_part=$(echo "${pattern_part}" | sed 's/[^0-9].*//')
                        subject_part=$(echo "${subject_part}" | sed 's/[^0-9].*//')

                        # Compare numeric parts
                        if [[ "${subject_part}" != "${pattern_part}" ]]; then
                            continue 2  # Continue outer loop (try next pattern)
                        fi
                    fi
                done
                return 0 # Match
                ;;
            *) # Exact match
                semverParseInto ${pattern} pattern_major pattern_minor pattern_patch pattern_special
                [[ "${subject_major}"  -eq "${pattern_major}"   ]] || continue
                [[ "${subject_minor}"  -eq "${pattern_minor}"   ]] || continue
                [[ "${subject_patch}"  -eq "${pattern_patch}"   ]] || continue
                [[ "${subject_special}" == "${pattern_special}" ]] || continue
                return 0 # MATCH
                ;;
        esac
        # Splits '||' into newlines with sed
    done < <(echo "${test_pattern}" | sed 's/||/\n/g')

    # Fallthrough = no match
    return 1;
}

# Function: check_packages
# Purpose: Scan package.json files for compromised packages and suspicious namespaces
# Args: $1 = scan_dir (directory to scan)
# Modifies: COMPROMISED_FOUND, SUSPICIOUS_FOUND, NAMESPACE_WARNINGS (global arrays)
# Returns: Populates arrays with matches using exact and semver pattern matching
check_packages() {
    local scan_dir=$1

    local filesCount
    filesCount=$(wc -l < "$TEMP_DIR/package_files.txt" 2>/dev/null || echo "0")

    print_status "$BLUE" "   Checking $filesCount package.json files for compromised packages..."

    # BATCH OPTIMIZATION: Extract all deps using parallel processing
    print_status "$BLUE" "   Extracting dependencies from all package.json files..."

    # Create optimized lookup table from compromised packages (sorted for join).
    # Filter to npm-only entries: bare "name:version" lines OR "npm:name:version".
    # PyPI-prefixed lines and comments are excluded.
    # All-versions entries ("name:*") are matched by name further down, not here.
    awk -F: '
        /^[[:space:]]*#/ || NF < 2 { next }
        $1 == "npm" && NF >= 3 { if ($3 != "*") print $2":"$3; next }
        $1 == "pypi" || $1 == "composer" || $1 == "crates" || $1 == "go" || $1 == "hex" || $1 == "gem" { next }
        /^[@a-zA-Z0-9]/ { if ($2 != "*") print $1":"$2 }
    ' "$COMPROMISED_PACKAGES_FILE" | LC_ALL=C sort > "$TEMP_DIR/compromised_lookup.txt"

    # Extract all dependencies from all package.json files using parallel xargs + awk
    # Format: file_path|package_name:version
    # Use awk to parse JSON dependencies - portable and fast
    # Use null-delimited input to handle filenames with spaces (issue #92)
    #
    # The parser buffers the whole file and "explodes" structural punctuation
    # ({ } ,) onto their own lines before applying line-oriented logic. This makes
    # it format-agnostic: a `"dependencies": { "x": "1.0.0", "y": "2.0.0" }` object
    # written inline on ONE line is parsed exactly like a pretty-printed one. The
    # previous line-only parser silently extracted ZERO deps from inline/minified
    # package.json files — a false negative and a trivial evasion vector (issue #148-adjacent).
    tr '\n' '\0' < "$TEMP_DIR/package_files.txt" | \
        xargs -0 -P "$PARALLELISM" -n1 -r awk '
            { buf = buf $0 "\n" }
            END {
                # Put every { } and , on its own line so inline objects parse too.
                gsub(/[{}]/, "\n&\n", buf)
                gsub(/,/, "\n", buf)
                n = split(buf, lines, "\n")
                flag = 0
                depth = 0
                self_name = ""
                self_ver = ""
                for (i = 1; i <= n; i++) {
                    line = lines[i]

                    # Track object nesting. The explode step above guarantees each
                    # brace sits alone on its line, so this is exact. Used only by the
                    # self-identity capture below; the dependency logic is unchanged.
                    if (line ~ /^[[:space:]]*\{[[:space:]]*$/) { depth++ }
                    else if (line ~ /^[[:space:]]*\}[[:space:]]*$/) { depth-- }

                    # A manifest also identifies ITS OWN package. Capture the top-level
                    # (depth 1) name/version so an installed package is matched by
                    # identity, not only when some parent manifest happens to list it
                    # as a dependency. Without this, `npm i -g <compromised>` and any
                    # node_modules tree whose lockfile is absent or stale went
                    # undetected: the payload was on disk, but nothing declared it.
                    # Checked before the dependency block because that block "continue"s.
                    if (depth == 1 && line ~ /^[[:space:]]*"name"[[:space:]]*:[[:space:]]*"/) {
                        v = line
                        sub(/^[[:space:]]*"name"[[:space:]]*:[[:space:]]*"/, "", v)
                        sub(/".*$/, "", v)
                        if (length(v) > 0) self_name = v
                    }
                    if (depth == 1 && line ~ /^[[:space:]]*"version"[[:space:]]*:[[:space:]]*"/) {
                        v = line
                        sub(/^[[:space:]]*"version"[[:space:]]*:[[:space:]]*"/, "", v)
                        sub(/".*$/, "", v)
                        if (length(v) > 0) self_ver = v
                    }

                    # Only the dependencies / devDependencies objects (match original scope).
                    if (line ~ /"(dependencies|devDependencies)"[[:space:]]*:/) { flag = 1; continue }
                    if (line ~ /^[[:space:]]*\}/) { flag = 0; continue }
                    if (flag && line ~ /^[[:space:]]*"[^"]+"[[:space:]]*:/) {
                        name = line; sub(/^[[:space:]]*"/, "", name); sub(/".*$/, "", name)
                        ver = line; sub(/^[[:space:]]*"[^"]+"[[:space:]]*:[[:space:]]*"/, "", ver); sub(/".*$/, "", ver)
                        if (length(name) > 0 && length(ver) > 0) print FILENAME "|" name ":" ver
                    }
                }
                if (self_name != "" && self_ver != "") print FILENAME "|" self_name ":" self_ver
            }
        ' > "$TEMP_DIR/all_deps.txt" 2>/dev/null

    # FAST SET INTERSECTION: Use awk hash lookup instead of grep per line
    print_status "$BLUE" "   Checking dependencies against compromised list..."
    local depCount=$(wc -l < "$TEMP_DIR/all_deps.txt" 2>/dev/null || echo "0")
    print_status "$BLUE" "   Found $depCount total dependencies to check"

    # Create sorted deps file for set intersection
    cut -d'|' -f2 "$TEMP_DIR/all_deps.txt" | LC_ALL=C sort | uniq > "$TEMP_DIR/deps_only.txt"

    # Find matching deps using comm (set intersection - super fast)
    # FIX: Use LC_ALL=C to ensure comm uses the same sort order as sort (Git Bash compatibility)
    LC_ALL=C comm -12 "$TEMP_DIR/compromised_lookup.txt" "$TEMP_DIR/deps_only.txt" > "$TEMP_DIR/matched_deps.txt"

    # If matches found, map back to file paths
    if [[ -s "$TEMP_DIR/matched_deps.txt" ]]; then
        while IFS= read -r matched_dep; do
            { grep -F "|$matched_dep" "$TEMP_DIR/all_deps.txt" || true; } | while IFS='|' read -r file_path dep; do
                [[ -n "$file_path" ]] && echo "$file_path:${dep/:/@}" >> "$TEMP_DIR/compromised_found.txt"
            done
        done < "$TEMP_DIR/matched_deps.txt"
    fi

    # All-versions entries ("name:*"): any declared version of the package matches,
    # except npm's harmless "0.0.1-security" placeholder (is_any_version_compromised).
    local any_key any_name any_file any_dep
    for any_key in "${!COMPROMISED_ANY_VERSION_MAP[@]}"; do
        [[ "$any_key" == npm:* ]] || continue
        any_name="${any_key#npm:}"
        while IFS='|' read -r any_file any_dep; do
            [[ -z "$any_file" ]] && continue
            is_any_version_compromised "$any_name" "${any_dep#"$any_name":}" npm || continue
            echo "$any_file:${any_dep/:/@} (all versions malicious)" >> "$TEMP_DIR/compromised_found.txt"
        done < <(grep -F "|$any_name:" "$TEMP_DIR/all_deps.txt" 2>/dev/null || true)
    done

    # Check for suspicious namespaces - simplified for speed
    print_status "$BLUE" "   Checking for compromised namespaces..."
    # Quick check: just look in the already-extracted dependencies file
    # This is much faster than re-reading all package.json files
    for namespace in "${COMPROMISED_NAMESPACES[@]}"; do
        # Check if any dependency starts with this namespace
        if grep -q "|$namespace/" "$TEMP_DIR/all_deps.txt" 2>/dev/null; then
            { grep "|$namespace/" "$TEMP_DIR/all_deps.txt" || true; } | cut -d'|' -f1 | sort | uniq | while read -r file; do
                [[ -n "$file" ]] && echo "$file:Contains packages from compromised namespace: $namespace" >> "$TEMP_DIR/namespace_warnings.txt"
            done
        fi
    done

    echo -ne "\r\033[K"
}

# Function: check_semver_ranges
# Purpose: Check if package.json semver ranges (^, ~) could resolve to compromised versions
# Args: $1 = scan_dir (directory to scan)
# Modifies: lockfile_safe_versions.txt, suspicious_found.txt, compromised_found.txt
# Returns: Populates findings files based on lockfile analysis
# Note: Only runs when --check-semver-ranges flag is passed (opt-in)
check_semver_ranges() {
    [[ "$CHECK_SEMVER_RANGES" != "true" ]] && return 0

    local scan_dir=$1
    print_status "$BLUE" "   Checking semver ranges for potential compromised version matches..."

    # Re-use already extracted deps from check_packages (all_deps.txt)
    # Format: file_path|package_name:version_range
    local checked=0
    local matches=0

    while IFS='|' read -r file_path dep_info; do
        [[ -z "$file_path" || -z "$dep_info" ]] && continue

        local pkg_name="${dep_info%:*}"
        local version_range="${dep_info#*:}"

        # Skip if no compromised versions for this package
        [[ -z "${COMPROMISED_VERSIONS_BY_NAME[$pkg_name]}" ]] && continue

        # Skip exact versions (no ^, ~, x, *)
        [[ ! "$version_range" =~ [\^~xX\*] ]] && continue

        ((checked++)) || true

        # Check each compromised version against the range
        for comp_version in ${COMPROMISED_VERSIONS_BY_NAME[$pkg_name]}; do
            if semver_match "$comp_version" "$version_range"; then
                ((matches++)) || true
                # Range could match compromised version - check lockfile
                local pkg_dir
                pkg_dir=$(dirname "$file_path")
                local locked_version
                locked_version=$(get_lockfile_version "$pkg_name" "$pkg_dir" "$scan_dir")

                if [[ -n "$locked_version" ]]; then
                    if [[ "$locked_version" == "$comp_version" ]]; then
                        # Lockfile has compromised version - HIGH risk (already detected by check_packages)
                        # Don't double-report, just skip
                        :
                    else
                        # Lockfile has safe version - LOW risk warning
                        echo "$file_path:$pkg_name@$version_range (locked to $locked_version, could match $comp_version)" >> "$TEMP_DIR/lockfile_safe_versions.txt"
                    fi
                else
                    # No lockfile - LOW risk (packages largely unpublished, only matters with stale caches)
                    echo "$file_path:$pkg_name@$version_range (no lockfile, could resolve to $comp_version)" >> "$TEMP_DIR/lockfile_safe_versions.txt"
                fi
                break  # Found a match, no need to check other versions
            fi
        done
    done < "$TEMP_DIR/all_deps.txt"

    if [[ $matches -gt 0 ]]; then
        print_status "$BLUE" "   Found $matches semver ranges that could match compromised versions (checked $checked ranges)"
    fi
}

# Function: check_postinstall_hooks
# Purpose: Detect suspicious postinstall scripts that may execute malicious code
# Args: $1 = scan_dir (directory to scan)
# Modifies: POSTINSTALL_HOOKS (global array)
# Returns: Populates POSTINSTALL_HOOKS array with package.json files containing hooks
check_postinstall_hooks() {
    local scan_dir=$1
    print_status "$BLUE" "   Checking for suspicious postinstall hooks..."

    while IFS= read -r -d '' package_file; do
        if [[ -f "$package_file" && -r "$package_file" ]]; then
            # Look for postinstall scripts
            if grep -q "\"postinstall\"" "$package_file" 2>/dev/null; then
                local postinstall_cmd
                postinstall_cmd=$(grep -A1 "\"postinstall\"" "$package_file" 2>/dev/null | grep -o '"[^"]*"' 2>/dev/null | tail -1 2>/dev/null | tr -d '"' 2>/dev/null || true) || true

                # Check for suspicious patterns in postinstall commands
                if [[ -n "$postinstall_cmd" ]] && ([[ "$postinstall_cmd" == *"curl"* ]] || [[ "$postinstall_cmd" == *"wget"* ]] || [[ "$postinstall_cmd" == *"node -e"* ]] || [[ "$postinstall_cmd" == *"eval"* ]]); then
                    echo "$package_file:Suspicious postinstall: $postinstall_cmd" >> "$TEMP_DIR/postinstall_hooks.txt"
                fi
            fi
        fi
    # Use pre-categorized files from collect_all_files (performance optimization)
    done < <(tr '\n' '\0' < "$TEMP_DIR/package_files.txt")
}

# Function: check_content
# Purpose: Search for suspicious content patterns like webhook.site and malicious endpoints
# Args: $1 = scan_dir (directory to scan)
# Modifies: SUSPICIOUS_CONTENT (global array)
# Returns: Populates SUSPICIOUS_CONTENT array with files containing suspicious patterns
check_content() {
    local scan_dir=$1
    print_status "$BLUE" "   Checking for suspicious content patterns..."

    # FAST: Use xargs with grep -l for bulk searching instead of per-file grep
    # Search for webhook.site references
    cat "$TEMP_DIR/code_files.txt" "$TEMP_DIR/yaml_files.txt" 2>/dev/null | \
        fast_grep_files_fixed "webhook.site" | while read -r file; do
        [[ -n "$file" ]] && echo "$file:webhook.site reference" >> "$TEMP_DIR/suspicious_content.txt"
    done

    # Search for malicious webhook endpoint
    cat "$TEMP_DIR/code_files.txt" "$TEMP_DIR/yaml_files.txt" 2>/dev/null | \
        fast_grep_files_fixed "bb8ca5f6-4175-45d2-b042-fc9ebb8170b7" | while read -r file; do
        [[ -n "$file" ]] && echo "$file:malicious webhook endpoint" >> "$TEMP_DIR/suspicious_content.txt"
    done
}

# Function: check_crypto_theft_patterns
# Purpose: Detect cryptocurrency theft patterns from the Chalk/Debug attack (Sept 8, 2025)
# Args: $1 = scan_dir (directory to scan)
# Modifies: CRYPTO_PATTERNS, HIGH_RISK_CRYPTO (global arrays)
# Returns: Populates arrays with wallet hijacking, XMLHttpRequest tampering, and attacker indicators
check_crypto_theft_patterns() {
    local scan_dir=$1
    print_status "$BLUE" "   Checking for cryptocurrency theft patterns..."

    # FAST: Use xargs with grep -l for bulk pattern searching
    # Check for specific malicious functions from chalk/debug attack (highest priority)
    fast_grep_files "checkethereumw|runmask|newdlocal|_0x19ca67" < "$TEMP_DIR/code_files.txt" | \
        while read -r file; do
            [[ -n "$file" ]] && echo "$file:Known crypto theft function names detected" >> "$TEMP_DIR/crypto_patterns.txt"
        done

    # Check for known attacker wallets (high priority)
    # 0x7e28...a4d6: IronWorm (June 3, 2026) operator's own Ethereum address, leaked because
    # they hardcoded their BIP-39 seed into the malware's exfiltration skip-list (JFrog disclosure).
    fast_grep_files "0xFc4a4858bafef54D1b1d7697bfb5c52F4c166976|1H13VnQJKtT4HjD5ZFKaaiZEetMbG7nDHx|TB9emsCq6fQw6wRk4HBxxNnU6Hwt1DnV67|0x7e28D9889f414B06c19a22A9Bd316f0AC279a4d6" < "$TEMP_DIR/code_files.txt" | \
        while read -r file; do
            [[ -n "$file" ]] && echo "$file:Known attacker wallet address detected - HIGH RISK" >> "$TEMP_DIR/crypto_patterns.txt"
        done

    # Check for npmjs.help phishing domain
    fast_grep_files_fixed "npmjs.help" < "$TEMP_DIR/code_files.txt" | \
        while read -r file; do
            [[ -n "$file" ]] && echo "$file:Phishing domain npmjs.help detected" >> "$TEMP_DIR/crypto_patterns.txt"
        done

    # Check for XMLHttpRequest hijacking (medium priority - filter out framework code)
    fast_grep_files_fixed "XMLHttpRequest.prototype.send" < "$TEMP_DIR/code_files.txt" | \
        while read -r file; do
            [[ -z "$file" ]] && continue
            if [[ "$file" == *"/react-native/Libraries/Network/"* ]] || [[ "$file" == *"/next/dist/compiled/"* ]]; then
                # Framework code - check for crypto patterns too
                if fast_grep_quiet "0x[a-fA-F0-9]{40}|checkethereumw|runmask|webhook\.site|npmjs\.help" "$file"; then
                    echo "$file:XMLHttpRequest prototype modification with crypto patterns detected - HIGH RISK" >> "$TEMP_DIR/crypto_patterns.txt"
                else
                    echo "$file:XMLHttpRequest prototype modification detected in framework code - LOW RISK" >> "$TEMP_DIR/crypto_patterns.txt"
                fi
            else
                if fast_grep_quiet "0x[a-fA-F0-9]{40}|checkethereumw|runmask|webhook\.site|npmjs\.help" "$file"; then
                    echo "$file:XMLHttpRequest prototype modification with crypto patterns detected - HIGH RISK" >> "$TEMP_DIR/crypto_patterns.txt"
                else
                    echo "$file:XMLHttpRequest prototype modification detected - MEDIUM RISK" >> "$TEMP_DIR/crypto_patterns.txt"
                fi
            fi
        done

    # Check for javascript obfuscation
    fast_grep_files_fixed "javascript-obfuscator" < "$TEMP_DIR/code_files.txt" | \
        while read -r file; do
            [[ -n "$file" ]] && echo "$file:JavaScript obfuscation detected" >> "$TEMP_DIR/crypto_patterns.txt"
        done

    # Check for generic Ethereum wallet address patterns (MEDIUM priority)
    # Files with 0x addresses AND crypto-related keywords
    fast_grep_files "0x[a-fA-F0-9]{40}" < "$TEMP_DIR/code_files.txt" | \
        while read -r file; do
            [[ -z "$file" ]] && continue
            # Skip if already flagged as HIGH RISK
            if grep -qF "$file:" "$TEMP_DIR/crypto_patterns.txt" 2>/dev/null; then
                continue
            fi
            # Check for crypto-related context keywords
            if fast_grep_quiet "ethereum|wallet|address|crypto" "$file"; then
                echo "$file:Ethereum wallet address patterns detected" >> "$TEMP_DIR/crypto_patterns.txt"
            fi
        done
}

# Function: check_git_branches
# Purpose: Search for suspicious git branches containing "shai-hulud" in their names
# Args: $1 = scan_dir (directory to scan)
# Modifies: GIT_BRANCHES (global array)
# Returns: Populates GIT_BRANCHES array with branch names and commit hashes
check_git_branches() {
    local scan_dir=$1
    print_status "$BLUE" "   Checking for suspicious git branches..."

    # Performance Optimization: Use pre-collected git repositories and limit search scope
    if [[ -f "$TEMP_DIR/git_repos.txt" ]]; then
        while IFS= read -r repo_dir; do
            if [[ -d "$repo_dir/.git/refs/heads" ]]; then
                # Quick check: only look for shai-hulud patterns in branch names
                local git_refs_dir="$repo_dir/.git/refs/heads"
                if [[ -d "$git_refs_dir" ]]; then
                    # Use shell globbing instead of find for better performance
                    for branch_file in "$git_refs_dir"/*shai-hulud* "$git_refs_dir"/*shai*hulud*; do
                        if [[ -f "$branch_file" ]]; then
                            local branch_name
                            branch_name=$(basename "$branch_file")
                            local commit_hash
                            commit_hash=$(cat "$branch_file" 2>/dev/null || echo "unknown")
                            echo "$repo_dir:Branch '$branch_name' (commit: ${commit_hash:0:8}...)" >> "$TEMP_DIR/git_branches.txt"
                        fi
                    done
                fi
            fi
        done < "$TEMP_DIR/git_repos.txt"
    else
        # Fallback: quick search with timeout to prevent hanging
        timeout 5 find "${scan_dir%/}/" -name ".git" -type d 2>/dev/null | head -20 | while IFS= read -r git_dir; do
            local repo_dir
            repo_dir=$(dirname "$git_dir")
            if [[ -d "$git_dir/refs/heads" ]]; then
                # Quick check only
                for branch_file in "$git_dir/refs/heads"/*shai-hulud*; do
                    if [[ -f "$branch_file" ]]; then
                        local branch_name
                        branch_name=$(basename "$branch_file")
                        echo "$repo_dir:Branch '$branch_name'" >> "$TEMP_DIR/git_branches.txt"
                    fi
                done
            fi
        done || true  # Don't fail if timeout occurs
    fi
}

# Function: get_file_context
# Purpose: Classify file context for risk assessment (node_modules, source, build, etc.)
# Args: $1 = file_path (path to file)
# Modifies: None
# Returns: Echoes context string (node_modules, documentation, type_definitions, build_output, configuration, source_code)
get_file_context() {
    local file_path=$1

    # Check if file is in node_modules
    if [[ "$file_path" == *"/node_modules/"* ]]; then
        echo "node_modules"
        return
    fi

    # Check if file is documentation
    if [[ "$file_path" == *".md" ]] || [[ "$file_path" == *".txt" ]] || [[ "$file_path" == *".rst" ]]; then
        echo "documentation"
        return
    fi

    # Check if file is TypeScript definitions
    if [[ "$file_path" == *".d.ts" ]]; then
        echo "type_definitions"
        return
    fi

    # Check if file is in build/dist directories
    if [[ "$file_path" == *"/dist/"* ]] || [[ "$file_path" == *"/build/"* ]] || [[ "$file_path" == *"/public/"* ]]; then
        echo "build_output"
        return
    fi

    # Check if it's a config file
    if [[ "$(basename "$file_path")" == *"config"* ]] || [[ "$(basename "$file_path")" == *".config."* ]]; then
        echo "configuration"
        return
    fi

    echo "source_code"
}

# Function: is_legitimate_pattern
# Purpose: Identify legitimate framework/build tool patterns to reduce false positives
# Args: $1 = file_path, $2 = content_sample (text snippet from file)
# Modifies: None
# Returns: 0 for legitimate, 1 for potentially suspicious
is_legitimate_pattern() {
    local file_path=$1
    local content_sample="$2"

    # Vue.js development patterns
    if [[ "$content_sample" == *"process.env.NODE_ENV"* ]] && [[ "$content_sample" == *"production"* ]]; then
        return 0  # legitimate
    fi

    # Common framework patterns
    if [[ "$content_sample" == *"createApp"* ]] || [[ "$content_sample" == *"Vue"* ]]; then
        return 0  # legitimate
    fi

    # Package manager and build tool patterns
    if [[ "$content_sample" == *"webpack"* ]] || [[ "$content_sample" == *"vite"* ]] || [[ "$content_sample" == *"rollup"* ]]; then
        return 0  # legitimate
    fi

    return 1  # potentially suspicious
}

# Function: transformed_lockfile_version
# Purpose: Look up a package's resolved version in a yarn.lock or bun.lock, through the
#          same transform check_package_integrity uses.
# Args: $1 = lockfile path, $2 = package name
# Returns: Prints the version, or nothing if the package is absent or the matching
#          entry has no semver version (a bun.lock alias placeholder).
# Note: The key is compared as an exact string. It used to be interpolated into an awk
#       regex, where the "." in names like lodash.get matched any character.
#       Under --check-semver-ranges this runs once per dependency, so the transform is
#       cached per lockfile for the rest of the run instead of being rebuilt each time.
transformed_lockfile_version() {
    local lockfile=$1 package_name=$2 transformed=""

    if [[ -n "${TEMP_DIR:-}" && -d "$TEMP_DIR" ]]; then
        local sum
        sum=$(printf '%s' "$lockfile" | cksum | tr ' ' '_')
        transformed="$TEMP_DIR/_lock_lookup.$sum.json"
    fi
    if [[ -z "$transformed" || ! -f "$transformed" ]]; then
        local out
        case "$(basename "$lockfile")" in
            yarn.lock) out=$(transform_yarn_lock "$lockfile" 2>/dev/null) ;;
            bun.lock)  out=$(transform_bun_lock "$lockfile" lookup 2>/dev/null) ;;
            *) return 0 ;;
        esac
        if [[ -n "$transformed" ]]; then
            printf '%s\n' "$out" > "$transformed"
        else
            transformed=$(mktemp "${TMPDIR:-/tmp}/lock-lookup.XXXXXXXX")
            TEMP_FILES+=("$transformed")
            printf '%s\n' "$out" > "$transformed"
        fi
    fi

    awk -v key="\"node_modules/$package_name\":" '
        { line = $0; sub(/^[[:space:]]+/, "", line) }
        !want && index(line, key) == 1 { want = 1; next }
        want && /"version"/ {
            split($0, parts, "\"")
            for (i in parts) if (parts[i] ~ /^[0-9]/) { print parts[i]; exit }
            exit
        }
    ' "$transformed" 2>/dev/null || true
}

# Function: get_lockfile_version
# Purpose: Extract actual installed version from lockfile for a specific package
# Args: $1 = package_name, $2 = package_json_dir (directory containing package.json), $3 = scan_boundary (original scan directory)
# Modifies: None
# Returns: Echoes installed version or empty string if not found
get_lockfile_version() {
    local package_name="$1"
    local package_dir="$2"
    local scan_boundary="$3"

    # Search upward for lockfiles (supports packages in node_modules subdirectories)
    local current_dir="$package_dir"

    # Traverse up the directory tree until we find a lockfile, reach root, or hit scan boundary
    while [[ "$current_dir" != "/" && "$current_dir" != "." && -n "$current_dir" ]]; do
        # SECURITY: Don't search above the original scan directory boundary
        if [[ ! "$current_dir/" =~ ^"$scan_boundary"/ && "$current_dir" != "$scan_boundary" ]]; then
            break
        fi
        # Check for package-lock.json first (most common)
        if [[ -f "$current_dir/package-lock.json" ]]; then
            # Use the existing logic from check_package_integrity for block-based parsing
            local found_version
            found_version=$(awk -v pkg="node_modules/$package_name" '
                $0 ~ "\"" pkg "\":" { in_block=1; brace_count=1 }
                in_block && /\{/ && !($0 ~ "\"" pkg "\":") { brace_count++ }
                in_block && /\}/ {
                    brace_count--
                    if (brace_count <= 0) { in_block=0 }
                }
                in_block && /\s*"version":/ {
                    # Extract version value between quotes
                    split($0, parts, "\"")
                    for (i in parts) {
                        if (parts[i] ~ /^[0-9]/) {
                            print parts[i]
                            exit
                        }
                    }
                }
            ' "$current_dir/package-lock.json" 2>/dev/null || true)

            if [[ -n "$found_version" ]]; then
                echo "$found_version"
                return
            fi
        fi

        # Check for yarn.lock
        if [[ -f "$current_dir/yarn.lock" ]]; then
            # Resolve through transform_yarn_lock rather than reading the entry header.
            # The header carries the REQUESTED RANGE, not the resolved version
            # (`keyv@^6.0.0:`), and the previous `sed 's/.*@\([^"]*\).*/\1/'` returned
            # "^6.0.0:" — range plus colon. Under --check-semver-ranges that was then
            # compared against the compromised version, did not match, and the package
            # was reported as "safe lockfile version" (LOW). So a yarn.lock pinning a
            # compromised version did not merely go unnoticed, it was affirmatively
            # cleared. The resolved version only exists on the block's `version` line.
            local found_version
            found_version=$(transformed_lockfile_version "$current_dir/yarn.lock" "$package_name")
            if [[ -n "$found_version" ]]; then
                echo "$found_version"
                return
            fi
        fi

        # Check for bun.lock (resolved version comes from transform_bun_lock, as for yarn.lock)
        if [[ -f "$current_dir/bun.lock" ]]; then
            local found_version
            found_version=$(transformed_lockfile_version "$current_dir/bun.lock" "$package_name")
            if [[ -n "$found_version" ]]; then
                echo "$found_version"
                return
            fi
        fi

        # Check for pnpm-lock.yaml
        if [[ -f "$current_dir/pnpm-lock.yaml" ]]; then
            # Use transform_pnpm_yaml and then parse like package-lock.json
            local temp_lockfile
            temp_lockfile=$(mktemp "${TMPDIR:-/tmp}/pnpm-parse.XXXXXXXX")
            TEMP_FILES+=("$temp_lockfile")

            transform_pnpm_yaml "$current_dir/pnpm-lock.yaml" > "$temp_lockfile" 2>/dev/null

            local found_version
            found_version=$(awk -v pkg="$package_name" '
                $0 ~ "\"" pkg "\"" { in_block=1; brace_count=1 }
                in_block && /\{/ && !($0 ~ "\"" pkg "\"") { brace_count++ }
                in_block && /\}/ {
                    brace_count--
                    if (brace_count <= 0) { in_block=0 }
                }
                in_block && /\s*"version":/ {
                    gsub(/.*"version":\s*"/, "")
                    gsub(/".*/, "")
                    print $0
                    exit
                }
            ' "$temp_lockfile" 2>/dev/null || true)

            if [[ -n "$found_version" ]]; then
                echo "$found_version"
                return
            fi
        fi

        # Move to parent directory
        current_dir=$(dirname "$current_dir")
    done

    # No lockfile or package not found
    echo ""
}

# Function: check_trufflehog_activity
# Purpose: Detect Trufflehog secret scanning activity with context-aware risk assessment
# Args: $1 = scan_dir (directory to scan)
# Modifies: TRUFFLEHOG_ACTIVITY (global array)
# Returns: Populates TRUFFLEHOG_ACTIVITY array with risk level (HIGH/MEDIUM/LOW) prefixes
check_trufflehog_activity() {
    local scan_dir=$1
    print_status "$BLUE" "   Checking for Trufflehog activity and secret scanning..."

    # Look for trufflehog binary files (always HIGH RISK)
    while IFS= read -r binary_file; do
        if [[ -f "$binary_file" ]]; then
            echo "$binary_file:HIGH:Trufflehog binary found" >> "$TEMP_DIR/trufflehog_activity.txt"
        fi
    done < "$TEMP_DIR/trufflehog_files.txt"

    # Combine script and code files for scanning
    cat "$TEMP_DIR/script_files.txt" "$TEMP_DIR/code_files.txt" 2>/dev/null | sort -u > "$TEMP_DIR/trufflehog_scan_files.txt"

    # HIGH PRIORITY: Dynamic TruffleHog download patterns (November 2025 attack)
    fast_grep_files_i "curl.*trufflehog|wget.*trufflehog|bunExecutable.*trufflehog|download.*trufflehog" \
        < "$TEMP_DIR/trufflehog_scan_files.txt" | while read -r file; do
        [[ -n "$file" ]] && echo "$file:HIGH:November 2025 pattern - Dynamic TruffleHog download via curl/wget/Bun" >> "$TEMP_DIR/trufflehog_activity.txt"
    done

    # HIGH PRIORITY: TruffleHog credential harvesting patterns
    fast_grep_files_i "TruffleHog.*scan.*credential|trufflehog.*env|trufflehog.*AWS|trufflehog.*NPM_TOKEN" \
        < "$TEMP_DIR/trufflehog_scan_files.txt" | while read -r file; do
        [[ -n "$file" ]] && echo "$file:HIGH:TruffleHog credential scanning pattern detected" >> "$TEMP_DIR/trufflehog_activity.txt"
    done

    # HIGH PRIORITY: Credential patterns with exfiltration indicators
    fast_grep_files "(AWS_ACCESS_KEY|GITHUB_TOKEN|NPM_TOKEN).*(webhook\.site|curl|https\.request)" \
        < "$TEMP_DIR/trufflehog_scan_files.txt" | \
        { grep -v "/node_modules/\|\.d\.ts$" || true; } | while read -r file; do
        [[ -n "$file" ]] && echo "$file:HIGH:Credential patterns with potential exfiltration" >> "$TEMP_DIR/trufflehog_activity.txt"
    done

    # MEDIUM PRIORITY: Trufflehog references in source code (not node_modules/docs)
    fast_grep_files_i "trufflehog|TruffleHog" \
        < "$TEMP_DIR/trufflehog_scan_files.txt" | \
        { grep -v "/node_modules/\|\.md$\|/docs/\|\.d\.ts$" || true; } | while read -r file; do
        # Check if already flagged as HIGH
        if [[ -n "$file" ]] && ! grep -qF "$file:" "$TEMP_DIR/trufflehog_activity.txt" 2>/dev/null; then
            echo "$file:MEDIUM:Contains trufflehog references in source code" >> "$TEMP_DIR/trufflehog_activity.txt"
        fi
    done

    # MEDIUM PRIORITY: Credential scanning patterns (not in type definitions)
    fast_grep_files "AWS_ACCESS_KEY|GITHUB_TOKEN|NPM_TOKEN" \
        < "$TEMP_DIR/trufflehog_scan_files.txt" | \
        { grep -v "/node_modules/\|\.d\.ts$\|/docs/" || true; } | while read -r file; do
        # Check if already flagged
        if [[ -n "$file" ]] && ! grep -qF "$file:" "$TEMP_DIR/trufflehog_activity.txt" 2>/dev/null; then
            echo "$file:MEDIUM:Contains credential scanning patterns" >> "$TEMP_DIR/trufflehog_activity.txt"
        fi
    done

    # LOW PRIORITY: Environment variable scanning with suspicious patterns
    fast_grep_files_i "(process\.env|os\.environ|getenv).*(scan|harvest|steal|exfiltrat)" \
        < "$TEMP_DIR/trufflehog_scan_files.txt" | \
        { grep -v "/node_modules/\|\.d\.ts$" || true; } | while read -r file; do
        if [[ -n "$file" ]] && ! grep -qF "$file:" "$TEMP_DIR/trufflehog_activity.txt" 2>/dev/null; then
            echo "$file:LOW:Potentially suspicious environment variable access" >> "$TEMP_DIR/trufflehog_activity.txt"
        fi
    done
}

# Function: check_shai_hulud_repos
# Purpose: Detect Shai-Hulud worm repositories and malicious migration patterns
# Args: $1 = scan_dir (directory to scan)
# Modifies: SHAI_HULUD_REPOS (global array)
# Returns: Populates SHAI_HULUD_REPOS array with repository patterns and migration indicators
check_shai_hulud_repos() {
    local scan_dir=$1
    print_status "$BLUE" "   Checking for Shai-Hulud repositories and migration patterns..."

    # Performance Optimization: Use pre-collected git repositories
    local git_repos_source
    if [[ -f "$TEMP_DIR/git_repos.txt" ]]; then
        git_repos_source="$TEMP_DIR/git_repos.txt"
    else
        # Fallback with timeout protection
        timeout 10 find "${scan_dir%/}/" -name ".git" -type d 2>/dev/null | sed 's|/.git$||' > "$TEMP_DIR/git_repos_fallback.txt" || true
        git_repos_source="$TEMP_DIR/git_repos_fallback.txt"
    fi

    while IFS= read -r repo_dir; do
        # Check if this is a repository named shai-hulud
        local repo_name
        repo_name=$(basename "$repo_dir")
        if [[ "$repo_name" == *"shai-hulud"* ]] || [[ "$repo_name" == *"Shai-Hulud"* ]]; then
            echo "$repo_dir:Repository name contains 'Shai-Hulud'" >> "$TEMP_DIR/shai_hulud_repos.txt"
        fi

        # Check for migration pattern repositories (new IoC)
        if [[ "$repo_name" == *"-migration"* ]]; then
            echo "$repo_dir:Repository name contains migration pattern" >> "$TEMP_DIR/shai_hulud_repos.txt"
        fi

        # Check for GitHub remote URLs containing shai-hulud
        local git_config="$repo_dir/.git/config"
        if [[ -f "$git_config" ]]; then
            if grep -q "shai-hulud\|Shai-Hulud" "$git_config" 2>/dev/null; then
                echo "$repo_dir:Git remote contains 'Shai-Hulud'" >> "$TEMP_DIR/shai_hulud_repos.txt"
            fi
        fi

        # Check for double base64-encoded data.json (new IoC)
        if [[ -f "$repo_dir/data.json" ]]; then
            local content_sample
            content_sample=$(head -5 "$repo_dir/data.json" 2>/dev/null || true)
            if [[ "$content_sample" == *"eyJ"* ]] && [[ "$content_sample" == *"=="* ]]; then
                echo "$repo_dir:Contains suspicious data.json (possible base64-encoded credentials)" >> "$TEMP_DIR/shai_hulud_repos.txt"
            fi
        fi
    done < "$git_repos_source"
}

# Function: check_package_integrity
# Purpose: Verify package lock files for compromised packages and version integrity
# Args: $1 = scan_dir (directory to scan)
# Modifies: INTEGRITY_ISSUES (global array)
# Returns: Populates INTEGRITY_ISSUES with compromised packages found in lockfiles
check_package_integrity() {
    local scan_dir=$1
    print_status "$BLUE" "   Checking package lock files for integrity issues..."

    # Check each lockfile
    while IFS= read -r -d '' lockfile; do
        if [[ -f "$lockfile" && -r "$lockfile" ]]; then
            org_file="$lockfile"

            # Transform non-JSON lockfiles into a pseudo-package-lock the shared
            # parser below understands.
            case "$(basename "$org_file")" in
                pnpm-lock.yaml)
                    lockfile=$(mktemp "${TMPDIR:-/tmp}/lockfile.XXXXXXXX")
                    transform_pnpm_yaml "$org_file" > "$lockfile"
                    ;;
                yarn.lock)
                    lockfile=$(mktemp "${TMPDIR:-/tmp}/lockfile.XXXXXXXX")
                    transform_yarn_lock "$org_file" > "$lockfile"
                    ;;
                bun.lock)
                    lockfile=$(mktemp "${TMPDIR:-/tmp}/lockfile.XXXXXXXX")
                    transform_bun_lock "$org_file" > "$lockfile"
                    ;;
            esac

            # Extract all package:version pairs from lockfile using AWK block parser
            # This handles the JSON structure where name and version are on different lines
            awk '
                # Match "node_modules/package-name": { pattern
                /^[[:space:]]*"node_modules\/[^"]+":/ {
                    # Extract package name: the part after the LAST "node_modules/",
                    # so a nested copy ("node_modules/a/node_modules/@s/x") yields
                    # "@s/x" rather than "a/node_modules/@s/x".
                    sub(/^[[:space:]]*"/, "")
                    sub(/".*/, "")
                    gsub(/.*node_modules\//, "")
                    current_pkg = $0
                    in_block = 1
                    next
                }
                # Match "package-name": { in packages section (older format)
                /^[[:space:]]*"[^"\/]+":.*\{/ && !in_block {
                    gsub(/^[[:space:]]*"/, "")
                    gsub(/".*/, "")
                    if ($0 !~ /^(name|version|resolved|integrity|dependencies|devDependencies|engines|funding|bin|peerDependencies)$/) {
                        current_pkg = $0
                        in_block = 1
                    }
                    next
                }
                # Extract version within block
                in_block && /"version":/ {
                    gsub(/.*"version"[[:space:]]*:[[:space:]]*"/, "")
                    gsub(/".*/, "")
                    if (current_pkg != "" && $0 ~ /^[0-9]/) {
                        print current_pkg ":" $0
                    }
                    in_block = 0
                    current_pkg = ""
                }
                # End of block
                in_block && /^[[:space:]]*\}/ {
                    in_block = 0
                    current_pkg = ""
                }
            ' "$lockfile" 2>/dev/null | while IFS=: read -r pkg_name pkg_version; do
                # Check if this package:version is compromised using O(1) lookup (npm)
                if [[ -v COMPROMISED_PACKAGES_MAP["npm:$pkg_name:$pkg_version"] ]]; then
                    echo "$org_file:Compromised package in lockfile: $pkg_name@$pkg_version" >> "$TEMP_DIR/integrity_issues.txt"
                elif is_any_version_compromised "$pkg_name" "$pkg_version" npm; then
                    echo "$org_file:Compromised package in lockfile: $pkg_name@$pkg_version (all versions malicious)" >> "$TEMP_DIR/integrity_issues.txt"
                fi
            done

            # Check for @ctrl packages (potential worm activity)
            if grep -q "@ctrl" "$lockfile" 2>/dev/null; then
                echo "$org_file:Lockfile contains @ctrl packages (potential worm activity)" >> "$TEMP_DIR/integrity_issues.txt"
            fi

            # Cleanup the temp lockfile written by the transforms above
            case "$(basename "$org_file")" in
                pnpm-lock.yaml|yarn.lock|bun.lock) rm -f "$lockfile" ;;
            esac
        fi
    done < <(tr '\n' '\0' < "$TEMP_DIR/lockfiles.txt")
}

# Function: check_typosquatting
# Purpose: Detect typosquatting and homoglyph attacks in package dependencies
# Args: $1 = scan_dir (directory to scan)
# Modifies: TYPOSQUATTING_WARNINGS (global array)
# Returns: Populates TYPOSQUATTING_WARNINGS with Unicode chars, confusables, and similar names
check_typosquatting() {
    local scan_dir=$1
    print_status "$BLUE" "   Checking for typosquatting in package.json files..."

    # PERF: Pre-filter package_files.txt to exclude node_modules / vendor / build.
    # Typosquatting is a name-similarity heuristic that's meaningful for YOUR
    # declared dependencies, not for the thousands of transitive deps already
    # resolved inside node_modules. Scanning node_modules here triggers
    # hundreds of thousands of `echo | grep` subshells (length, alpha, unicode,
    # 6 confusables, and 26 popular-package comparisons per package name) and
    # produces noisy false positives on legitimate ecosystem packages whose
    # names happen to look like popular ones (react-*, eslint-*, babel-*).
    # This filter matches industry convention (npm audit, socket.dev) of
    # checking only top-level project manifests.
    if [[ -s "$TEMP_DIR/package_files.txt" ]]; then
        grep -vE "/(node_modules|vendor|\.git|dist|build|_build|deps|\.next|coverage|site-packages|\.venv|venv)/" \
            "$TEMP_DIR/package_files.txt" 2>/dev/null > "$TEMP_DIR/typosquatting_targets.txt" || \
            touch "$TEMP_DIR/typosquatting_targets.txt"
    else
        touch "$TEMP_DIR/typosquatting_targets.txt"
    fi
    local target_count
    target_count=$(wc -l < "$TEMP_DIR/typosquatting_targets.txt" 2>/dev/null | tr -d ' ')
    local total_count
    total_count=$(wc -l < "$TEMP_DIR/package_files.txt" 2>/dev/null | tr -d ' ')
    print_status "$BLUE" "   Scanning $target_count manifest(s) for typosquatting (filtered from $total_count total)..."

    # Popular packages commonly targeted for typosquatting
    local popular_packages=(
        "react" "vue" "angular" "express" "lodash" "axios" "typescript"
        "webpack" "babel" "eslint" "jest" "mocha" "chalk" "debug"
        "commander" "inquirer" "yargs" "request" "moment" "underscore"
        "jquery" "bootstrap" "socket.io" "redis" "mongoose" "passport"
    )

    # Track packages already warned about to prevent duplicates
    local warned_packages=()

    # Helper function to check if package already warned about
    already_warned() {
        local pkg="$1"
        local file="$2"
        local key="$file:$pkg"
        for warned in "${warned_packages[@]}"; do
            [[ "$warned" == "$key" ]] && return 0
        done
        return 1
    }

    # Cyrillic and Unicode lookalike characters for common ASCII characters
    # Using od to detect non-ASCII characters in package names
    while IFS= read -r -d '' package_file; do
        if [[ -f "$package_file" && -r "$package_file" ]]; then
            # Extract package names from dependencies sections only
            local package_names
            package_names=$(awk '
                /^[[:space:]]*"dependencies"[[:space:]]*:/ { in_deps=1; next }
                /^[[:space:]]*"devDependencies"[[:space:]]*:/ { in_deps=1; next }
                /^[[:space:]]*"peerDependencies"[[:space:]]*:/ { in_deps=1; next }
                /^[[:space:]]*"optionalDependencies"[[:space:]]*:/ { in_deps=1; next }
                /^[[:space:]]*}/ && in_deps { in_deps=0; next }
                in_deps && /^[[:space:]]*"[^"]+":/ {
                    gsub(/^[[:space:]]*"/, "", $0)
                    gsub(/".*$/, "", $0)
                    if (length($0) > 1) print $0
                }
            ' "$package_file" | sort -u)

            while IFS= read -r package_name; do
                [[ -z "$package_name" ]] && continue

                # Skip if not a package name (too short, no alpha chars, etc)
                [[ ${#package_name} -lt 2 ]] && continue
                echo "$package_name" | grep -q '[a-zA-Z]' || continue

                # Check for non-ASCII characters using LC_ALL=C for compatibility
                local has_unicode=0
                if ! LC_ALL=C echo "$package_name" | grep -q '^[a-zA-Z0-9@/._-]*$'; then
                    # Package name contains characters outside basic ASCII range
                    has_unicode=1
                fi

                if [[ $has_unicode -eq 1 ]]; then
                    # Simplified check - if it contains non-standard characters, flag it
                    if ! already_warned "$package_name" "$package_file"; then
                        echo "$package_file:Potential Unicode/homoglyph characters in package: $package_name" >> "$TEMP_DIR/typosquatting_warnings.txt"
                        warned_packages+=("$package_file:$package_name")
                    fi
                fi

                # Check for confusable-character substitutions used by typosquatters.
                # The semantic is: certain character pairs look like other characters
                # in some fonts (`rn` looks like `m`, `vv` looks like `w`, etc.), so an
                # attacker publishes `rnodule` hoping a user reading their `package.json`
                # mistakes it for `module`.
                #
                # Previously this check flagged any name containing one of the substrings,
                # which caught real typosquats (rnodule, vvebpack, …) but also produced
                # a flood of false positives on legitimate names that just happen to
                # contain the same bigrams (yarn, return, learn, barn, modern, intern, …).
                #
                # The principled fix: compute what the name would be AFTER the
                # substitution and only flag if that substituted form matches a known
                # popular package. `yarn` → swap `rn`→`m` → `yam` (not popular) → skip.
                # `rnodule` → swap → `module` (would flag if module is in popular_packages).
                local confusables=(
                    "rn:m" "vv:w" "cl:d" "ii:i" "nn:n" "oo:o"
                )

                local confusable pattern target substituted impersonated
                for confusable in "${confusables[@]}"; do
                    pattern="${confusable%:*}"
                    target="${confusable#*:}"
                    # Cheap pre-filter: skip if the package name doesn't contain the substring.
                    [[ "$package_name" == *"$pattern"* ]] || continue
                    # Compute the substituted form (all occurrences replaced).
                    substituted="${package_name//$pattern/$target}"
                    # Only flag if the substituted form exactly matches a popular package.
                    impersonated=""
                    for popular in "${popular_packages[@]}"; do
                        if [[ "$substituted" == "$popular" ]]; then
                            impersonated="$popular"
                            break
                        fi
                    done
                    if [[ -n "$impersonated" ]] && ! already_warned "$package_name" "$package_file"; then
                        echo "$package_file:Potential typosquatting via '$pattern'->'$target' substitution: '$package_name' resembles popular package '$impersonated'" >> "$TEMP_DIR/typosquatting_warnings.txt"
                        warned_packages+=("$package_file:$package_name")
                    fi
                done

                # Check similarity to popular packages using simple character distance
                for popular in "${popular_packages[@]}"; do
                    # Skip exact matches
                    [[ "$package_name" == "$popular" ]] && continue

                    # Skip common legitimate variations
                    case "$package_name" in
                        "test"|"tests"|"testing") continue ;;  # Don't flag test packages
                        "types"|"util"|"utils"|"core") continue ;;  # Common package names
                        "lib"|"libs"|"common"|"shared") continue ;;
                    esac

                    # Check for single character differences (common typos) - but only for longer package names
                    if [[ ${#package_name} -eq ${#popular} && ${#package_name} -gt 4 ]]; then
                        local diff_count=0
                        for ((i=0; i<${#package_name}; i++)); do
                            if [[ "${package_name:$i:1}" != "${popular:$i:1}" ]]; then
                                diff_count=$((diff_count+1))
                            fi
                        done

                        if [[ $diff_count -eq 1 ]]; then
                            # Additional check - avoid common legitimate variations
                            if [[ "$package_name" != *"-"* && "$popular" != *"-"* ]]; then
                                if ! already_warned "$package_name" "$package_file"; then
                                    echo "$package_file:Potential typosquatting of '$popular': $package_name (1 character difference)" >> "$TEMP_DIR/typosquatting_warnings.txt"
                                    warned_packages+=("$package_file:$package_name")
                                fi
                            fi
                        fi
                    fi

                    # Check for common typosquatting patterns
                    if [[ ${#package_name} -eq $((${#popular} - 1)) ]]; then
                        # Missing character check
                        for ((i=0; i<=${#popular}; i++)); do
                            local test_name="${popular:0:$i}${popular:$((i+1))}"
                            if [[ "$package_name" == "$test_name" ]]; then
                                if ! already_warned "$package_name" "$package_file"; then
                                    echo "$package_file:Potential typosquatting of '$popular': $package_name (missing character)" >> "$TEMP_DIR/typosquatting_warnings.txt"
                                    warned_packages+=("$package_file:$package_name")
                                fi
                                break
                            fi
                        done
                    fi

                    # Check for extra character
                    if [[ ${#package_name} -eq $((${#popular} + 1)) ]]; then
                        for ((i=0; i<=${#package_name}; i++)); do
                            local test_name="${package_name:0:$i}${package_name:$((i+1))}"
                            if [[ "$test_name" == "$popular" ]]; then
                                if ! already_warned "$package_name" "$package_file"; then
                                    echo "$package_file:Potential typosquatting of '$popular': $package_name (extra character)" >> "$TEMP_DIR/typosquatting_warnings.txt"
                                    warned_packages+=("$package_file:$package_name")
                                fi
                                break
                            fi
                        done
                    fi
                done

                # Check for namespace confusion (e.g., @typescript_eslinter vs @typescript-eslint)
                if [[ "$package_name" == @* ]]; then
                    local namespace="${package_name%%/*}"
                    local package_part="${package_name#*/}"

                    # Common namespace typos
                    local suspicious_namespaces=(
                        "@types" "@angular" "@typescript" "@react" "@vue" "@babel"
                    )

                    for suspicious in "${suspicious_namespaces[@]}"; do
                        if [[ "$namespace" != "$suspicious" ]] && echo "$namespace" | grep -q "${suspicious:1}"; then
                            # Check if it's a close match but not exact
                            local ns_clean="${namespace:1}"  # Remove @
                            local sus_clean="${suspicious:1}"  # Remove @

                            if [[ ${#ns_clean} -eq ${#sus_clean} ]]; then
                                local ns_diff=0
                                for ((i=0; i<${#ns_clean}; i++)); do
                                    if [[ "${ns_clean:$i:1}" != "${sus_clean:$i:1}" ]]; then
                                        ns_diff=$((ns_diff+1))
                                    fi
                                done

                                if [[ $ns_diff -ge 1 && $ns_diff -le 2 ]]; then
                                    if ! already_warned "$package_name" "$package_file"; then
                                        echo "$package_file:Suspicious namespace variation: $namespace (similar to $suspicious)" >> "$TEMP_DIR/typosquatting_warnings.txt"
                                        warned_packages+=("$package_file:$package_name")
                                    fi
                                fi
                            fi
                        fi
                    done
                fi

            done <<< "$package_names"
        fi
    # Use the pre-filtered target list (excludes node_modules / vendor / build artifacts).
    # See PERF note at top of function.
    done < <(tr '\n' '\0' < "$TEMP_DIR/typosquatting_targets.txt")
}

# Function: check_network_exfiltration
# Purpose: Detect network exfiltration patterns including suspicious domains and IPs
# Args: $1 = scan_dir (directory to scan)
# Modifies: $TEMP_DIR/network_exfiltration_warnings.txt (temp file)
# Returns: Populates network_exfiltration_warnings.txt with hardcoded IPs and suspicious domains
check_network_exfiltration() {
    local scan_dir=$1
    print_status "$BLUE" "   Checking for network exfiltration patterns..."

    # PERF: Pre-filter the file list to exclude node_modules, vendor, dist, build,
    # and minified bundles BEFORE looping. Without this, large projects with
    # node_modules can spawn 70,000+ git grep subprocesses (~5-10ms each) on
    # files that the per-check filters would skip anyway. The DNS / WebSocket /
    # X-header / btoa checks below were also previously unfiltered, so this
    # pre-filter also closes that gap.
    #
    # Skip patterns mirror the per-check filters already present below plus
    # build/dist artifacts that contain bundled vendor code. ".git" is also
    # excluded so we don't scan packed git objects.
    if [[ -s "$TEMP_DIR/code_files.txt" ]]; then
        grep -vE "/(node_modules|vendor|\.git|dist|build|_build|deps|\.next|coverage|site-packages|\.venv|venv)/" \
            "$TEMP_DIR/code_files.txt" 2>/dev/null > "$TEMP_DIR/network_exfil_targets.txt" || \
            touch "$TEMP_DIR/network_exfil_targets.txt"
    else
        touch "$TEMP_DIR/network_exfil_targets.txt"
    fi
    local target_count
    target_count=$(wc -l < "$TEMP_DIR/network_exfil_targets.txt" 2>/dev/null | tr -d ' ')
    local total_count
    total_count=$(wc -l < "$TEMP_DIR/code_files.txt" 2>/dev/null | tr -d ' ')
    print_status "$BLUE" "   Scanning $target_count files for network exfiltration (filtered from $total_count total)..."

    # Suspicious domains and patterns beyond webhook.site
    local suspicious_domains=(
        "pastebin.com" "hastebin.com" "ix.io" "0x0.st" "transfer.sh"
        "file.io" "anonfiles.com" "mega.nz" "dropbox.com/s/"
        "discord.com/api/webhooks" "telegram.org" "t.me"
        "ngrok.io" "localtunnel.me" "serveo.net"
        "requestbin.com" "webhook.site" "beeceptor.com"
        "pipedream.com" "zapier.com/hooks"
    )

    # Suspicious IP patterns (private IPs used for exfiltration, common C2 patterns)
    local suspicious_ip_patterns=(
        "10\\.0\\." "192\\.168\\." "172\\.(1[6-9]|2[0-9]|3[01])\\."  # Private IPs
        "[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}:[0-9]{4,5}"  # IP:Port
    )

    # Scan JavaScript, TypeScript, and JSON files for network patterns
    while IFS= read -r -d '' file; do
        if [[ -f "$file" && -r "$file" ]]; then
            # Check for hardcoded IP addresses (simplified)
            # Skip vendor/library files to reduce false positives
            if [[ "$file" != *"/vendor/"* && "$file" != *"/node_modules/"* ]]; then
                if fast_grep_quiet '[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}' "$file"; then
                    local ips_context
                    ips_context=$(grep -o '[0-9]\{1,3\}\.[0-9]\{1,3\}\.[0-9]\{1,3\}\.[0-9]\{1,3\}' "$file" 2>/dev/null | head -3 | tr '\n' ' ')
                    # Skip common safe IPs
                    if [[ "$ips_context" != *"127.0.0.1"* && "$ips_context" != *"0.0.0.0"* ]]; then
                        # Check if it's a minified file to avoid showing file path details
                        if [[ "$file" == *".min.js"* ]]; then
                            echo "$file:Hardcoded IP addresses found (minified file): $ips_context" >> "$TEMP_DIR/network_exfiltration_warnings.txt"
                        else
                            echo "$file:Hardcoded IP addresses found: $ips_context" >> "$TEMP_DIR/network_exfiltration_warnings.txt"
                        fi
                    fi
                fi
            fi

            # Check for suspicious domains (but avoid package-lock.json and vendor files to reduce noise)
            if [[ "$file" != *"package-lock.json"* && "$file" != *"yarn.lock"* && "$file" != *"/vendor/"* && "$file" != *"/node_modules/"* ]]; then
                for domain in "${suspicious_domains[@]}"; do
                    # FIX: Escape literal dots in the domain before interpolating into the regex.
                    # Without this, "t.me" matches "time"/"theme", "ix.io" matches "ixaio", etc.,
                    # producing a flood of false positives in any file containing those words.
                    # Keep $domain itself unescaped for the human-readable error messages below.
                    local domain_esc="${domain//./\\.}"
                    # Use word boundaries and URL patterns to avoid false positives like "timeZone" containing "t.me"
                    # Updated pattern to catch property values like hostname: 'webhook.site'
                    if grep -qE "https?://[^[:space:]]*$domain_esc|[[:space:]:,\"\']$domain_esc[[:space:]/\"\',;]" "$file" 2>/dev/null; then
                        # Additional check - make sure it's not just a comment or documentation
                        local suspicious_usage
                        suspicious_usage=$(grep -E "https?://[^[:space:]]*$domain_esc|[[:space:]:,\"\']$domain_esc[[:space:]/\"\',;]" "$file" 2>/dev/null | grep -vE "^[[:space:]]*#|^[[:space:]]*//" 2>/dev/null | head -1 2>/dev/null || true) || true
                        if [[ -n "$suspicious_usage" ]]; then
                            # Get line number and context
                            # FIX: grep -n prefixes lines with "NNN:" so we must account for that in comment filtering
                            local line_info
                            line_info=$(grep -nE "https?://[^[:space:]]*$domain_esc|[[:space:]:,\"\']$domain_esc[[:space:]/\"\',;]" "$file" 2>/dev/null | grep -vE "^[0-9]+:[[:space:]]*#|^[0-9]+:[[:space:]]*//" 2>/dev/null | head -1 2>/dev/null || true) || true
                            local line_num
                            line_num=$(echo "$line_info" | cut -d: -f1 2>/dev/null || true) || true

                            # Check if it's a minified file or has very long lines
                            if [[ "$file" == *".min.js"* ]] || [[ $(echo "$suspicious_usage" | wc -c 2>/dev/null || true) -gt 150 ]]; then
                                # Extract just around the domain
                                local snippet
                                snippet=$(echo "$suspicious_usage" | grep -o ".\{0,20\}$domain_esc.\{0,20\}" 2>/dev/null | head -1 2>/dev/null || true) || true
                                if [[ -n "$line_num" ]]; then
                                    echo "$file:Suspicious domain found: $domain at line $line_num: ...${snippet}..." >> "$TEMP_DIR/network_exfiltration_warnings.txt"
                                else
                                    echo "$file:Suspicious domain found: $domain: ...${snippet}..." >> "$TEMP_DIR/network_exfiltration_warnings.txt"
                                fi
                            else
                                local snippet
                                snippet=$(echo "$suspicious_usage" | cut -c1-80 2>/dev/null || true) || true
                                if [[ -n "$line_num" ]]; then
                                    echo "$file:Suspicious domain found: $domain at line $line_num: ${snippet}..." >> "$TEMP_DIR/network_exfiltration_warnings.txt"
                                else
                                    echo "$file:Suspicious domain found: $domain: ${snippet}..." >> "$TEMP_DIR/network_exfiltration_warnings.txt"
                                fi
                            fi
                        fi
                    fi
                done
            fi

            # Check for base64-encoded URLs (skip vendor files to reduce false positives)
            if [[ "$file" != *"/vendor/"* && "$file" != *"/node_modules/"* ]]; then
                if fast_grep_quiet 'atob\(' "$file" || fast_grep_quiet 'base64.*decode' "$file"; then
                    # Get line number and a small snippet
                    local line_num
                    line_num=$(grep -n 'atob\|base64.*decode' "$file" 2>/dev/null | head -1 2>/dev/null | cut -d: -f1 2>/dev/null || true) || true
                    local snippet

                    # For minified files, try to extract just the relevant part
                    if [[ "$file" == *".min.js"* ]] || [[ $(head -1 "$file" 2>/dev/null | wc -c 2>/dev/null || true) -gt 500 ]]; then
                        # Extract a small window around the atob call
                        if [[ -n "$line_num" ]]; then
                            snippet=$(sed -n "${line_num}p" "$file" 2>/dev/null | grep -o '.\{0,30\}atob.\{0,30\}' 2>/dev/null | head -1 2>/dev/null || true) || true
                            if [[ -z "$snippet" ]]; then
                                snippet=$(sed -n "${line_num}p" "$file" 2>/dev/null | grep -o '.\{0,30\}base64.*decode.\{0,30\}' 2>/dev/null | head -1 2>/dev/null || true) || true
                            fi
                            echo "$file:Base64 decoding at line $line_num: ...${snippet}..." >> "$TEMP_DIR/network_exfiltration_warnings.txt"
                        else
                            echo "$file:Base64 decoding detected" >> "$TEMP_DIR/network_exfiltration_warnings.txt"
                        fi
                    else
                        snippet=$(sed -n "${line_num}p" "$file" | cut -c1-80)
                        echo "$file:Base64 decoding at line $line_num: ${snippet}..." >> "$TEMP_DIR/network_exfiltration_warnings.txt"
                    fi
                fi
            fi

            # Check for DNS-over-HTTPS patterns
            if fast_grep_quiet "dns-query" "$file" || fast_grep_quiet "application/dns-message" "$file"; then
                echo "$file:DNS-over-HTTPS pattern detected" >> "$TEMP_DIR/network_exfiltration_warnings.txt"
            fi

            # Check for WebSocket connections to unusual endpoints
            if fast_grep_quiet "ws://" "$file" || fast_grep_quiet "wss://" "$file"; then
                local ws_endpoints
                ws_endpoints=$(grep -o 'wss\?://[^"'\''[:space:]]*' "$file" 2>/dev/null || true)
                while IFS= read -r endpoint; do
                    [[ -z "$endpoint" ]] && continue
                    # Flag WebSocket connections that don't seem to be localhost or common development
                    if [[ "$endpoint" != *"localhost"* && "$endpoint" != *"127.0.0.1"* ]]; then
                        echo "$file:WebSocket connection to external endpoint: $endpoint" >> "$TEMP_DIR/network_exfiltration_warnings.txt"
                    fi
                done <<< "$ws_endpoints"
            fi

            # Check for suspicious HTTP headers
            if fast_grep_quiet "X-Exfiltrate|X-Data-Export|X-Credential" "$file"; then
                echo "$file:Suspicious HTTP headers detected" >> "$TEMP_DIR/network_exfiltration_warnings.txt"
            fi

            # Check for data encoding that might hide exfiltration (but be more selective)
            if [[ "$file" != *"/vendor/"* && "$file" != *"/node_modules/"* && "$file" != *".min.js"* ]]; then
                if fast_grep_quiet "btoa\(" "$file"; then
                    # Check if it's near network operations (simplified to avoid hanging)
                    if grep -C3 "btoa(" "$file" 2>/dev/null | grep -q "\(fetch\|XMLHttpRequest\|axios\)" 2>/dev/null; then
                        # Additional check - make sure it's not just legitimate authentication
                        if ! grep -C3 "btoa(" "$file" 2>/dev/null | grep -q "Authorization:\|Basic \|Bearer " 2>/dev/null; then
                            # Get a small snippet around the btoa usage
                            local line_num
                            line_num=$(grep -n "btoa(" "$file" 2>/dev/null | head -1 2>/dev/null | cut -d: -f1 2>/dev/null || true) || true
                            local snippet
                            if [[ -n "$line_num" ]]; then
                                snippet=$(sed -n "${line_num}p" "$file" 2>/dev/null | cut -c1-80 2>/dev/null || true) || true
                                echo "$file:Suspicious base64 encoding near network operation at line $line_num: ${snippet}..." >> "$TEMP_DIR/network_exfiltration_warnings.txt"
                            else
                                echo "$file:Suspicious base64 encoding near network operation" >> "$TEMP_DIR/network_exfiltration_warnings.txt"
                            fi
                        fi
                    fi
                fi
            fi

        fi
    # Use the pre-filtered target list (excludes node_modules / vendor / build artifacts).
    # This is the perf fix that prevents 70k+ wasted git grep subprocesses on large projects.
    done < <(tr '\n' '\0' < "$TEMP_DIR/network_exfil_targets.txt")
}

# Function: write_log_file
# Purpose: Write all detected file paths to a log file, grouped by severity
# Args: $1 = output file path
# Modifies: Creates/overwrites the specified output file
# Returns: None
write_log_file() {
    local log_file="$1"

    # Start with empty file
    : > "$log_file"

    # HIGH RISK files
    # Note: Using || true on all patterns to prevent pipefail from causing non-zero exit on empty files
    echo "# HIGH" >> "$log_file"
    {
        # Workflow files (just file paths)
        [[ -s "$TEMP_DIR/workflow_files.txt" ]] && cat "$TEMP_DIR/workflow_files.txt" || true

        # Malicious hashes (extract file path before colon)
        [[ -s "$TEMP_DIR/malicious_hashes.txt" ]] && cut -d: -f1 "$TEMP_DIR/malicious_hashes.txt" || true

        # Bun attack files
        [[ -s "$TEMP_DIR/bun_setup_files.txt" ]] && cat "$TEMP_DIR/bun_setup_files.txt" || true
        [[ -s "$TEMP_DIR/bun_environment_files.txt" ]] && cat "$TEMP_DIR/bun_environment_files.txt" || true
        [[ -s "$TEMP_DIR/new_workflow_files.txt" ]] && cat "$TEMP_DIR/new_workflow_files.txt" || true
        [[ -s "$TEMP_DIR/actions_secrets_files.txt" ]] && cat "$TEMP_DIR/actions_secrets_files.txt" || true

        # Discussion workflows, runners (extract file path before colon)
        [[ -s "$TEMP_DIR/discussion_workflows.txt" ]] && cut -d: -f1 "$TEMP_DIR/discussion_workflows.txt" || true
        [[ -s "$TEMP_DIR/sandworm_mode_workflows.txt" ]] && cut -d: -f1 "$TEMP_DIR/sandworm_mode_workflows.txt" || true
        [[ -s "$TEMP_DIR/axios_attack_indicators.txt" ]] && cut -d: -f1 "$TEMP_DIR/axios_attack_indicators.txt" || true
        [[ -s "$TEMP_DIR/mini_shai_hulud_indicators.txt" ]] && cut -d: -f1 "$TEMP_DIR/mini_shai_hulud_indicators.txt" || true
        [[ -s "$TEMP_DIR/mini_shai_hulud_host_artifacts.txt" ]] && cut -d: -f1 "$TEMP_DIR/mini_shai_hulud_host_artifacts.txt" || true
        [[ -s "$TEMP_DIR/megalodon_indicators.txt" ]] && cut -d: -f1 "$TEMP_DIR/megalodon_indicators.txt" || true
        [[ -s "$TEMP_DIR/web3_mcp_indicators.txt" ]] && cut -d: -f1 "$TEMP_DIR/web3_mcp_indicators.txt" || true
        [[ -s "$TEMP_DIR/polymarket_indicators.txt" ]] && cut -d: -f1 "$TEMP_DIR/polymarket_indicators.txt" || true
        [[ -s "$TEMP_DIR/sl4x0_indicators.txt" ]] && cut -d: -f1 "$TEMP_DIR/sl4x0_indicators.txt" || true
        [[ -s "$TEMP_DIR/art_template_indicators.txt" ]] && cut -d: -f1 "$TEMP_DIR/art_template_indicators.txt" || true
        [[ -s "$TEMP_DIR/durabletask_indicators.txt" ]] && cut -d: -f1 "$TEMP_DIR/durabletask_indicators.txt" || true
        [[ -s "$TEMP_DIR/hades_miasma_indicators.txt" ]] && cut -d: -f1 "$TEMP_DIR/hades_miasma_indicators.txt" || true
        [[ -s "$TEMP_DIR/easy_day_js_indicators.txt" ]] && cut -d: -f1 "$TEMP_DIR/easy_day_js_indicators.txt" || true
        [[ -s "$TEMP_DIR/oct_2026_indicators.txt" ]] && cut -d: -f1 "$TEMP_DIR/oct_2026_indicators.txt" || true
        [[ -s "$TEMP_DIR/nov_2026_indicators.txt" ]] && cut -d: -f1 "$TEMP_DIR/nov_2026_indicators.txt" || true
        [[ -s "$TEMP_DIR/keyv_indicators.txt" ]] && cut -d: -f1 "$TEMP_DIR/keyv_indicators.txt" || true
        [[ -s "$TEMP_DIR/trapdoor_indicators.txt" ]] && cut -d: -f1 "$TEMP_DIR/trapdoor_indicators.txt" || true
        [[ -s "$TEMP_DIR/laravel_lang_indicators.txt" ]] && cut -d: -f1 "$TEMP_DIR/laravel_lang_indicators.txt" || true
        [[ -s "$TEMP_DIR/node_ipc_indicators.txt" ]] && cut -d: -f1 "$TEMP_DIR/node_ipc_indicators.txt" || true
        [[ -s "$TEMP_DIR/bitwarden_indicators.txt" ]] && cut -d: -f1 "$TEMP_DIR/bitwarden_indicators.txt" || true
        [[ -s "$TEMP_DIR/nx_console_indicators.txt" ]] && cut -d: -f1 "$TEMP_DIR/nx_console_indicators.txt" || true
        [[ -s "$TEMP_DIR/ai_assistant_dropper.txt" ]] && cut -d: -f1 "$TEMP_DIR/ai_assistant_dropper.txt" || true
        [[ -s "$TEMP_DIR/github_runners.txt" ]] && cut -d: -f1 "$TEMP_DIR/github_runners.txt" || true

        # Destructive patterns (extract file path before colon)
        [[ -s "$TEMP_DIR/destructive_patterns.txt" ]] && cut -d: -f1 "$TEMP_DIR/destructive_patterns.txt" || true

        # Preinstall patterns, SHA1HULUD runners
        [[ -s "$TEMP_DIR/preinstall_bun_patterns.txt" ]] && cat "$TEMP_DIR/preinstall_bun_patterns.txt" || true
        [[ -s "$TEMP_DIR/github_sha1hulud_runners.txt" ]] && cat "$TEMP_DIR/github_sha1hulud_runners.txt" || true

        # Second coming repos
        [[ -s "$TEMP_DIR/malicious_repo_descriptions.txt" ]] && cat "$TEMP_DIR/malicious_repo_descriptions.txt" || true

        # Compromised packages (extract file path before colon)
        [[ -s "$TEMP_DIR/compromised_found.txt" ]] && cut -d: -f1 "$TEMP_DIR/compromised_found.txt" || true

        # Trufflehog activity (extract file path before colon)
        _trufflehog_by_severity HIGH || true

        # Shai-Hulud repos
        [[ -s "$TEMP_DIR/shai_hulud_repos.txt" ]] && cat "$TEMP_DIR/shai_hulud_repos.txt" || true

        # High-risk crypto patterns (extract from crypto_patterns.txt)
        if [[ -s "$TEMP_DIR/crypto_patterns.txt" ]]; then
            grep -E "(HIGH RISK|Known attacker wallet)" "$TEMP_DIR/crypto_patterns.txt" 2>/dev/null | cut -d: -f1 || true
        fi
    } | sort -u >> "$log_file"

    # MEDIUM RISK files
    echo "# MEDIUM" >> "$log_file"
    {
        # Trufflehog rows graded MEDIUM (see _trufflehog_by_severity)
        _trufflehog_by_severity MEDIUM || true
        # Suspicious packages (extract file path)
        # Note: Using || true to prevent pipefail from causing non-zero exit on empty files
        [[ -s "$TEMP_DIR/suspicious_found.txt" ]] && cut -d: -f1 "$TEMP_DIR/suspicious_found.txt" || true

        # Suspicious content (extract file path)
        [[ -s "$TEMP_DIR/suspicious_content.txt" ]] && cut -d: -f1 "$TEMP_DIR/suspicious_content.txt" || true

        # Git branches (extract file path)
        [[ -s "$TEMP_DIR/git_branches.txt" ]] && cut -d: -f1 "$TEMP_DIR/git_branches.txt" || true

        # Postinstall hooks
        [[ -s "$TEMP_DIR/postinstall_hooks.txt" ]] && cat "$TEMP_DIR/postinstall_hooks.txt" || true

        # Integrity issues (extract file path)
        [[ -s "$TEMP_DIR/integrity_issues.txt" ]] && cut -d: -f1 "$TEMP_DIR/integrity_issues.txt" || true

        # Typosquatting warnings (extract file path)
        [[ -s "$TEMP_DIR/typosquatting_warnings.txt" ]] && cut -d: -f1 "$TEMP_DIR/typosquatting_warnings.txt" || true

        # Network exfiltration (extract file path)
        [[ -s "$TEMP_DIR/network_exfiltration_warnings.txt" ]] && cut -d: -f1 "$TEMP_DIR/network_exfiltration_warnings.txt" || true

        # Medium-risk crypto patterns
        if [[ -s "$TEMP_DIR/crypto_patterns.txt" ]]; then
            grep -vE "(HIGH RISK|Known attacker wallet|LOW RISK)" "$TEMP_DIR/crypto_patterns.txt" 2>/dev/null | cut -d: -f1 || true
        fi

        # Namespace warnings (extract file path from "... (found in FILE)")
        if [[ -s "$TEMP_DIR/namespace_warnings.txt" ]]; then
            sed -n 's/.*found in \([^)]*\)).*/\1/p' "$TEMP_DIR/namespace_warnings.txt" || true
        fi
    } | sort -u >> "$log_file"

    # LOW RISK files
    echo "# LOW" >> "$log_file"
    {
        # Lockfile safe versions (extract file path)
        [[ -s "$TEMP_DIR/lockfile_safe_versions.txt" ]] && cut -d: -f1 "$TEMP_DIR/lockfile_safe_versions.txt" || true

        # Low-risk crypto patterns
        if [[ -s "$TEMP_DIR/crypto_patterns.txt" ]]; then
            grep "LOW RISK" "$TEMP_DIR/crypto_patterns.txt" 2>/dev/null | cut -d: -f1 || true
        fi

        # Namespace warnings (has full paths in format: /path/to/file:namespace_info)
        [[ -s "$TEMP_DIR/namespace_warnings.txt" ]] && cut -d: -f1 "$TEMP_DIR/namespace_warnings.txt" || true
        # Trufflehog rows graded LOW (see _trufflehog_by_severity)
        _trufflehog_by_severity LOW || true
    } | sort -u >> "$log_file"

    print_status "$GREEN" "Log saved to: $log_file"
}

# =============================================================================
# JSON output (--json FILE)
# =============================================================================
# Emits a structured findings document for downstream consumers (CI gates, the
# commercial GitHub App server, future SARIF conversion). This mirrors the EXACT
# severity mapping of write_log_file() above, but preserves the per-finding
# "reason" (which --save-log discards via `cut -d: -f1`).
#
# Schema (schema_version 1.0):
#   { schema_version, tool, tool_version, generated_at, scan_path,
#     summary: { high, medium, low }, risk_level, findings: [ {severity,file,message} ] }
#
# Implementation note: findings are normalized to severity<TAB>file<TAB>message
# TSV records, then a single jq pass converts TSV->JSON so that all escaping
# (quotes, backslashes, unicode in IoC strings) is handled correctly. We never
# hand-concatenate JSON in bash. Requires jq; the caller validates that up front.

# _jf_emit SEVERITY FILE MESSAGE  -> emit one severity<TAB>file<TAB>line<TAB>message
# record. Best-effort line number: only for package-shaped messages
# ("name@version" / "@scope/name@version"), grep the manifest for the package
# name and take the first match. Empty when not derivable/found (most prose
# findings). This lookup runs ONLY here, i.e. only under --json.
_jf_emit() {
    local sev="$1" path="$2" msg="$3" line="" token
    if [[ -n "$path" && -f "$path" && "$msg" =~ ^@?[A-Za-z0-9._/-]+@[0-9] ]]; then
        token="${msg%@*}"   # strip trailing @version (works for @scope/name too)
        # Prefer the quoted name (matches `"axios": "1.14.1"` in JSON manifests,
        # not `"axios-attack-test"`); fall back to the bare name for non-JSON
        # manifests (requirements.txt, Cargo.toml, ...). Best-effort either way.
        line=$(grep -nF -m1 -- "\"$token\"" "$path" 2>/dev/null | cut -d: -f1) || true
        [[ -z "$line" ]] && { line=$(grep -nF -m1 -- "$token" "$path" 2>/dev/null | cut -d: -f1) || true; }
    fi
    printf '%s\t%s\t%s\t%s\n' "$sev" "$path" "$line" "$msg"
}

# _jf_path SEVERITY LABEL FILE  -> each non-empty line is a bare path; message = LABEL.
# (Mirrors the temp files write_log_file() `cat`s rather than `cut`s.)
_jf_path() {
    local sev="$1" label="$2" f="$3" line
    [[ -s "$f" ]] || return 0
    while IFS= read -r line; do
        [[ -z "$line" ]] && continue
        _jf_emit "$sev" "$line" "$label"
    done < "$f"
    return 0
}

# _jf_pathmsg SEVERITY FILE  -> each line is "path:reason"; split on FIRST colon
# (mirrors `cut -d: -f1` for the path, but keeps the reason as the message).
# Function: _trufflehog_by_severity
# Purpose: trufflehog_activity.txt stores entries as "path:SEVERITY:message" and mixes
#          HIGH, MEDIUM and LOW in one file. Emit only the rows of one severity.
# Args: $1 = "HIGH" | "MEDIUM" | "LOW"; $2 = "paths" (default) or "pathmsg"
# Note: The --save-log and --json writers used to dump the WHOLE file as HIGH, so a
#       file that merely mentions trufflehog — a MEDIUM finding — was recorded as HIGH.
#       In --bulk that produced rows like "🟡 MEDIUM RISK (H:4 M:0 L:0)": the label
#       comes from the child exit code (correctly MEDIUM) while the counts come from
#       the log (wrongly HIGH). The crypto_patterns writer already filtered this way.
_trufflehog_by_severity() {
    local want="$1" mode="${2:-paths}"
    [[ -s "$TEMP_DIR/trufflehog_activity.txt" ]] || return 0
    awk -F: -v want="$want" -v mode="$mode" '
        $2 == want {
            if (mode == "paths") { print $1; next }
            rest = $0
            sub(/^[^:]*:[^:]*:/, "", rest)
            print $1 ":" rest
        }
    ' "$TEMP_DIR/trufflehog_activity.txt"
    return 0
}

_jf_pathmsg() {
    local sev="$1" f="$2" line path msg
    [[ -s "$f" ]] || return 0
    while IFS= read -r line; do
        [[ -z "$line" ]] && continue
        if [[ "$line" == *:* ]]; then
            path="${line%%:*}"; msg="${line#*:}"
        else
            path="$line"; msg=""
        fi
        _jf_emit "$sev" "$path" "$msg"
    done < "$f"
    return 0
}

# _jf_pathmsg_stdin SEVERITY  -> same as _jf_pathmsg but reads pre-filtered lines
# from stdin (used for crypto_patterns.txt, which write_log_file() greps by tier).
_jf_pathmsg_stdin() {
    local sev="$1" line path msg
    while IFS= read -r line; do
        [[ -z "$line" ]] && continue
        if [[ "$line" == *:* ]]; then
            path="${line%%:*}"; msg="${line#*:}"
        else
            path="$line"; msg=""
        fi
        _jf_emit "$sev" "$path" "$msg"
    done
    return 0
}

write_json_file() {
    local json_file="$1"
    local scan_path="${2:-}"
    local tsv="$TEMP_DIR/json_findings.tsv"
    local generated_at line nsp

    generated_at="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

    {
        # ---- HIGH (mirrors write_log_file's HIGH section, sources in order) ----
        _jf_path    HIGH "Known malicious GitHub workflow file"            "$TEMP_DIR/workflow_files.txt"
        _jf_pathmsg HIGH "$TEMP_DIR/malicious_hashes.txt"
        _jf_path    HIGH "Bun 'Second Coming' setup payload (setup_bun.js)" "$TEMP_DIR/bun_setup_files.txt"
        _jf_path    HIGH "Bun environment payload (bun_environment.js)"     "$TEMP_DIR/bun_environment_files.txt"
        _jf_path    HIGH "Suspicious new GitHub workflow file"             "$TEMP_DIR/new_workflow_files.txt"
        _jf_path    HIGH "Workflow accessing/exfiltrating Actions secrets" "$TEMP_DIR/actions_secrets_files.txt"
        _jf_pathmsg HIGH "$TEMP_DIR/discussion_workflows.txt"
        _jf_pathmsg HIGH "$TEMP_DIR/sandworm_mode_workflows.txt"
        _jf_pathmsg HIGH "$TEMP_DIR/axios_attack_indicators.txt"
        _jf_pathmsg HIGH "$TEMP_DIR/mini_shai_hulud_indicators.txt"
        _jf_pathmsg HIGH "$TEMP_DIR/mini_shai_hulud_host_artifacts.txt"
        _jf_pathmsg HIGH "$TEMP_DIR/megalodon_indicators.txt"
        _jf_pathmsg HIGH "$TEMP_DIR/web3_mcp_indicators.txt"
        _jf_pathmsg HIGH "$TEMP_DIR/polymarket_indicators.txt"
        _jf_pathmsg HIGH "$TEMP_DIR/sl4x0_indicators.txt"
        _jf_pathmsg HIGH "$TEMP_DIR/art_template_indicators.txt"
        _jf_pathmsg HIGH "$TEMP_DIR/durabletask_indicators.txt"
        _jf_pathmsg HIGH "$TEMP_DIR/hades_miasma_indicators.txt"
        _jf_pathmsg HIGH "$TEMP_DIR/easy_day_js_indicators.txt"
        _jf_pathmsg HIGH "$TEMP_DIR/oct_2026_indicators.txt"
        _jf_pathmsg HIGH "$TEMP_DIR/nov_2026_indicators.txt"
        _jf_pathmsg HIGH "$TEMP_DIR/keyv_indicators.txt"
        _jf_pathmsg HIGH "$TEMP_DIR/trapdoor_indicators.txt"
        _jf_pathmsg HIGH "$TEMP_DIR/laravel_lang_indicators.txt"
        _jf_pathmsg HIGH "$TEMP_DIR/node_ipc_indicators.txt"
        _jf_pathmsg HIGH "$TEMP_DIR/bitwarden_indicators.txt"
        _jf_pathmsg HIGH "$TEMP_DIR/nx_console_indicators.txt"
        _jf_pathmsg HIGH "$TEMP_DIR/ai_assistant_dropper.txt"
        _jf_pathmsg HIGH "$TEMP_DIR/github_runners.txt"
        _jf_pathmsg HIGH "$TEMP_DIR/destructive_patterns.txt"
        _jf_path    HIGH "Preinstall hook fetching/executing Bun payload"  "$TEMP_DIR/preinstall_bun_patterns.txt"
        _jf_path    HIGH "Shai-Hulud runner reference"                     "$TEMP_DIR/github_sha1hulud_runners.txt"
        _jf_path    HIGH "Known malicious repository description marker"    "$TEMP_DIR/malicious_repo_descriptions.txt"
        _jf_pathmsg HIGH "$TEMP_DIR/compromised_found.txt"
        _trufflehog_by_severity HIGH   pathmsg | _jf_pathmsg_stdin HIGH
        _trufflehog_by_severity MEDIUM pathmsg | _jf_pathmsg_stdin MEDIUM
        _trufflehog_by_severity LOW    pathmsg | _jf_pathmsg_stdin LOW
        _jf_path    HIGH "Shai-Hulud marker repository"                    "$TEMP_DIR/shai_hulud_repos.txt"
        [[ -s "$TEMP_DIR/crypto_patterns.txt" ]] && \
            grep -E "(HIGH RISK|Known attacker wallet)" "$TEMP_DIR/crypto_patterns.txt" 2>/dev/null | _jf_pathmsg_stdin HIGH || true

        # ---- MEDIUM ----
        _jf_pathmsg MEDIUM "$TEMP_DIR/suspicious_found.txt"
        _jf_pathmsg MEDIUM "$TEMP_DIR/suspicious_content.txt"
        _jf_pathmsg MEDIUM "$TEMP_DIR/git_branches.txt"
        _jf_path    MEDIUM "Suspicious postinstall lifecycle hook"         "$TEMP_DIR/postinstall_hooks.txt"
        _jf_pathmsg MEDIUM "$TEMP_DIR/integrity_issues.txt"
        _jf_pathmsg MEDIUM "$TEMP_DIR/typosquatting_warnings.txt"
        _jf_pathmsg MEDIUM "$TEMP_DIR/network_exfiltration_warnings.txt"
        [[ -s "$TEMP_DIR/crypto_patterns.txt" ]] && \
            grep -vE "(HIGH RISK|Known attacker wallet|LOW RISK)" "$TEMP_DIR/crypto_patterns.txt" 2>/dev/null | _jf_pathmsg_stdin MEDIUM || true
        # namespace warnings (MEDIUM tier): path is the "found in (FILE)" target,
        # mirroring write_log_file's sed extraction; message keeps the full notice.
        if [[ -s "$TEMP_DIR/namespace_warnings.txt" ]]; then
            while IFS= read -r line; do
                [[ -z "$line" ]] && continue
                nsp=$(printf '%s\n' "$line" | sed -n 's/.*found in \([^)]*\)).*/\1/p')
                [[ -z "$nsp" ]] && continue
                _jf_emit MEDIUM "$nsp" "$line"
            done < "$TEMP_DIR/namespace_warnings.txt"
        fi

        # ---- LOW ----
        _jf_pathmsg LOW "$TEMP_DIR/lockfile_safe_versions.txt"
        [[ -s "$TEMP_DIR/crypto_patterns.txt" ]] && \
            grep "LOW RISK" "$TEMP_DIR/crypto_patterns.txt" 2>/dev/null | _jf_pathmsg_stdin LOW || true
        _jf_pathmsg LOW "$TEMP_DIR/namespace_warnings.txt"
    } > "$tsv"

    jq -R -n \
        --arg schema "1.0" \
        --arg tool "shai-hulud-detector" \
        --arg tool_version "$SCRIPT_VERSION" \
        --arg generated_at "$generated_at" \
        --arg scan_path "$scan_path" \
        '
        [ inputs
          | select(length > 0)
          | split("\t")
          | { severity: .[0],
              file: .[1],
              line: (if (.[2] // "") == "" then null else (.[2] | tonumber) end),
              message: (.[3] // "") }
        ]
        | unique
        | {
            schema_version: $schema,
            tool: $tool,
            tool_version: $tool_version,
            generated_at: $generated_at,
            scan_path: $scan_path,
            summary: {
              high:   (map(select(.severity == "HIGH"))   | length),
              medium: (map(select(.severity == "MEDIUM")) | length),
              low:    (map(select(.severity == "LOW"))    | length)
            },
            risk_level: (
              if   any(.[]; .severity == "HIGH")   then "high"
              elif any(.[]; .severity == "MEDIUM") then "medium"
              elif any(.[]; .severity == "LOW")    then "low"
              else "none" end
            ),
            findings: .
          }
        ' < "$tsv" > "$json_file"

    print_status "$GREEN" "JSON report saved to: $json_file"
}

# Function: generate_report
# Purpose: Generate comprehensive security report with risk stratification and findings
# Args: $1 = paranoid_mode ("true" or "false" for extended checks)
# Modifies: None (reads all global finding arrays)
# Returns: Outputs formatted report to stdout with HIGH/MEDIUM/LOW risk sections
generate_report() {
    local paranoid_mode="$1"
    echo
    print_status "$BLUE" "=============================================="
    if [[ "$paranoid_mode" == "true" ]]; then
        print_status "$BLUE" "  SHAI-HULUD + PARANOID SECURITY REPORT"
    else
        print_status "$BLUE" "      SHAI-HULUD DETECTION REPORT"
    fi
    print_status "$BLUE" "=============================================="
    echo

    local total_issues=0

    # Reset global risk counters for this scan
    high_risk=0
    medium_risk=0

    # Report malicious workflow files
    if [[ -s "$TEMP_DIR/workflow_files.txt" ]]; then
        print_status "$RED" "🚨 HIGH RISK: Malicious workflow files detected:"
        while IFS= read -r file; do
            echo "   - $file"
            show_file_preview "$file" "HIGH RISK: Known malicious workflow filename"
            high_risk=$((high_risk+1))
        done < "$TEMP_DIR/workflow_files.txt"
    fi

    # Report malicious file hashes
    if [[ -s "$TEMP_DIR/malicious_hashes.txt" ]]; then
        print_status "$RED" "🚨 HIGH RISK: Files with known malicious hashes:"
        while IFS= read -r entry; do
            local file_path="${entry%:*}"
            local hash="${entry#*:}"
            echo "   - $file_path"
            echo "     Hash: $hash"
            show_file_preview "$file_path" "HIGH RISK: File matches known malicious SHA-256 hash"
            high_risk=$((high_risk+1))
        done < "$TEMP_DIR/malicious_hashes.txt"
    fi

    # Report November 2025 "Shai-Hulud: The Second Coming" attack files
    if [[ -s "$TEMP_DIR/bun_setup_files.txt" ]]; then
        print_status "$RED" "🚨 HIGH RISK: November 2025 Bun attack setup files detected:"
        while IFS= read -r file; do
            echo "   - $file"
            show_file_preview "$file" "HIGH RISK: Fake Bun runtime installation malware (setup_bun.js / bun_installer.js)"
            high_risk=$((high_risk+1))
        done < "$TEMP_DIR/bun_setup_files.txt"
    fi

    if [[ -s "$TEMP_DIR/bun_environment_files.txt" ]]; then
        print_status "$RED" "🚨 HIGH RISK: November 2025 Bun environment payload detected:"
        while IFS= read -r file; do
            echo "   - $file"
            show_file_preview "$file" "HIGH RISK: 10MB+ obfuscated credential harvesting payload (bun_environment.js / environment_source.js)"
            high_risk=$((high_risk+1))
        done < "$TEMP_DIR/bun_environment_files.txt"
    fi

    if [[ -s "$TEMP_DIR/new_workflow_files.txt" ]]; then
        print_status "$RED" "🚨 HIGH RISK: November 2025 malicious workflow files detected:"
        while IFS= read -r file; do
            echo "   - $file"
            show_file_preview "$file" "HIGH RISK: formatter_*.yml - Malicious GitHub Actions workflow"
            high_risk=$((high_risk+1))
        done < "$TEMP_DIR/new_workflow_files.txt"
    fi

    if [[ -s "$TEMP_DIR/actions_secrets_files.txt" ]]; then
        print_status "$RED" "🚨 HIGH RISK: Actions secrets exfiltration files detected:"
        while IFS= read -r file; do
            echo "   - $file"
            show_file_preview "$file" "HIGH RISK: actionsSecrets.json - Double Base64 encoded secrets exfiltration"
            high_risk=$((high_risk+1))
        done < "$TEMP_DIR/actions_secrets_files.txt"
    fi

    if [[ -s "$TEMP_DIR/obfuscated_exfil_files.txt" ]]; then
        print_status "$RED" "🚨 HIGH RISK: Obfuscated exfiltration files detected (Golden Path variant):"
        while IFS= read -r file; do
            echo "   - $file"
            show_file_preview "$file" "HIGH RISK: Obfuscated JSON - Stolen credentials/secrets staged for exfiltration"
            high_risk=$((high_risk+1))
        done < "$TEMP_DIR/obfuscated_exfil_files.txt"
    fi

    if [[ -s "$TEMP_DIR/discussion_workflows.txt" ]]; then
        print_status "$RED" "🚨 HIGH RISK: Malicious discussion-triggered workflows detected:"
        while IFS= read -r line; do
            local file="${line%%:*}"
            local reason="${line#*:}"
            echo "   - $file"
            echo "     Reason: $reason"
            show_file_preview "$file" "HIGH RISK: Discussion workflow - Enables arbitrary command execution via GitHub discussions"
            high_risk=$((high_risk+1))
        done < "$TEMP_DIR/discussion_workflows.txt"
    fi

    if [[ -s "$TEMP_DIR/sandworm_mode_workflows.txt" ]]; then
        print_status "$RED" "🚨 HIGH RISK: February 2026 SANDWORM_MODE workflow indicators detected:"
        while IFS= read -r line; do
            local file="${line%%:*}"
            local reason="${line#*:}"
            echo "   - $file"
            echo "     Reason: $reason"
            show_file_preview "$file" "HIGH RISK: Workflow contains SANDWORM_MODE campaign IOC"
            high_risk=$((high_risk+1))
        done < "$TEMP_DIR/sandworm_mode_workflows.txt"
    fi

    if [[ -s "$TEMP_DIR/axios_attack_indicators.txt" ]]; then
        print_status "$RED" "🚨 HIGH RISK: March 2026 axios supply chain attack indicators detected:"
        print_status "$RED" "    ⚠️  WARNING: Compromised axios versions drop a cross-platform RAT!"
        while IFS= read -r line; do
            local file="${line%%:*}"
            local reason="${line#*:}"
            echo "   - $file"
            echo "     Reason: $reason"
            show_file_preview "$file" "HIGH RISK: Axios supply chain attack indicator"
            high_risk=$((high_risk+1))
        done < "$TEMP_DIR/axios_attack_indicators.txt"
        print_status "$RED" "    📋 IMMEDIATE ACTION: Downgrade to axios@1.14.0, remove plain-crypto-js, rotate all credentials"
    fi

    if [[ -s "$TEMP_DIR/mini_shai_hulud_indicators.txt" ]]; then
        print_status "$RED" "🚨 HIGH RISK: May 2026 Mini Shai-Hulud / TanStack TheBeautifulSandsOfTime indicators detected:"
        print_status "$RED" "    ⚠️  WARNING: TeamPCP campaign — hijacked release pipelines + dead-man's-switch payload!"
        while IFS= read -r line; do
            local file="${line%%:*}"
            local reason="${line#*:}"
            echo "   - $file"
            echo "     Reason: $reason"
            show_file_preview "$file" "HIGH RISK: Mini Shai-Hulud supply chain attack indicator"
            high_risk=$((high_risk+1))
        done < "$TEMP_DIR/mini_shai_hulud_indicators.txt"
        print_status "$RED" "    📋 IMMEDIATE ACTION: Pin @tanstack/* to last-known-good versions, audit CI logs"
        print_status "$RED" "                         for orphan-commit github: refs, rotate GitHub/npm tokens AFTER"
        print_status "$RED" "                         confirming no gh-token-monitor service is active (see below)."
    fi

    if [[ -s "$TEMP_DIR/megalodon_indicators.txt" ]]; then
        print_status "$RED" "🚨 HIGH RISK: May 18, 2026 Megalodon GitHub-repo backdooring indicators detected:"
        print_status "$RED" "    ⚠️  Workflow injected on a stolen GitHub PAT / deploy key. Exfiltrates CI secrets."
        while IFS= read -r line; do
            local file="${line%%:*}"
            local reason="${line#*:}"
            echo "   - $file"
            echo "     Reason: $reason"
            show_file_preview "$file" "HIGH RISK: Megalodon GitHub-repo backdooring indicator"
            high_risk=$((high_risk+1))
        done < "$TEMP_DIR/megalodon_indicators.txt"
        print_status "$RED" "    📋 IMMEDIATE ACTION: Remove the malicious workflow file, rotate all GitHub PATs"
        print_status "$RED" "                         and deploy keys on the repo, audit recent workflow runs for"
        print_status "$RED" "                         exfiltrated secrets, rotate any CI/cloud credentials touched."
    fi

    if [[ -s "$TEMP_DIR/web3_mcp_indicators.txt" ]]; then
        print_status "$RED" "🚨 HIGH RISK: May 20, 2026 Web3/DeFi MCP-server typosquat C2 indicators detected:"
        print_status "$RED" "    ⚠️  Payload exfiltrates ~/.ssh, ~/.ethereum, ~/.bitcoin, ~/.env, shell history,"
        print_status "$RED" "        ~/.git-credentials on install AND on every MCP tool invocation."
        while IFS= read -r line; do
            local file="${line%%:*}"
            local reason="${line#*:}"
            echo "   - $file"
            echo "     Reason: $reason"
            show_file_preview "$file" "HIGH RISK: Web3/DeFi MCP-server typosquat C2 reference"
            high_risk=$((high_risk+1))
        done < "$TEMP_DIR/web3_mcp_indicators.txt"
        print_status "$RED" "    📋 IMMEDIATE ACTION: Uninstall the offending package, rotate SSH keys, wallet"
        print_status "$RED" "                         seeds/keystores, GitHub credentials, and any secret found in"
        print_status "$RED" "                         your .env files. Assume shell history was harvested."
    fi

    if [[ -s "$TEMP_DIR/sl4x0_indicators.txt" ]]; then
        print_status "$RED" "🚨 HIGH RISK: sl4x0 dependency-confusion campaign indicators detected:"
        print_status "$RED" "    ⚠️  Postinstall hook reads OS username + hostname + cwd basename and DNS-exfils"
        print_status "$RED" "        them to oob.sl4x0.xyz. No persistence, no file/credential theft observed,"
        print_status "$RED" "        but developer identity has been leaked to a third party."
        print_status "$RED" "    📋 NOTE: Account naming (*poc) and minimal payload suggest likely security"
        print_status "$RED" "            research / bug bounty rather than destructive intent — but the code"
        print_status "$RED" "            DID execute on install. Treat findings as confirmed exposure."
        while IFS= read -r line; do
            local file="${line%%:*}"
            local reason="${line#*:}"
            echo "   - $file"
            echo "     Reason: $reason"
            show_file_preview "$file" "HIGH RISK: sl4x0 dependency-confusion indicator"
            high_risk=$((high_risk+1))
        done < "$TEMP_DIR/sl4x0_indicators.txt"
        print_status "$RED" "    📋 IMMEDIATE ACTION: Uninstall the offending package(s), audit DNS egress logs"
        print_status "$RED" "                         for queries to *.oob.sl4x0.xyz to confirm whether the"
        print_status "$RED" "                         payload ever ran, and investigate how the internal package"
        print_status "$RED" "                         name leaked (private registry config, lockfile commit, etc.)."
    fi

    if [[ -s "$TEMP_DIR/art_template_indicators.txt" ]]; then
        print_status "$RED" "🚨 HIGH RISK: art-template npm hijack indicators detected (UNC6691 / iOS exploit kit):"
        print_status "$RED" "    ⚠️  Browser-bundle injection — payload activates only when the package is loaded"
        print_status "$RED" "        via <script> tag or bundled for client-side rendering. Node.js-only consumers"
        print_status "$RED" "        are unaffected unless they explicitly load the browser bundle."
        while IFS= read -r line; do
            local file="${line%%:*}"
            local reason="${line#*:}"
            echo "   - $file"
            echo "     Reason: $reason"
            show_file_preview "$file" "HIGH RISK: art-template hijack indicator"
            high_risk=$((high_risk+1))
        done < "$TEMP_DIR/art_template_indicators.txt"
        print_status "$RED" "    📋 IMMEDIATE ACTION: Downgrade art-template to 4.13.2 or earlier, rebuild any"
        print_status "$RED" "                         browser bundles produced after 2025-03-12, and audit any end-user"
        print_status "$RED" "                         iOS Safari sessions that loaded the affected pages."
    fi

    if [[ -s "$TEMP_DIR/durabletask_indicators.txt" ]]; then
        print_status "$RED" "🚨 HIGH RISK: May 19, 2026 durabletask PyPI compromise indicators detected:"
        print_status "$RED" "    ⚠️  Multi-cloud credential stealer with AWS SSM + Kubernetes worm capabilities."
        print_status "$RED" "        Targets AWS / Azure / GCP creds, Kubernetes/Vault secrets, password-manager"
        print_status "$RED" "        vaults, SSH keys, npm/PyPI/Cargo tokens, Terraform state, MCP configs."
        print_status "$RED" "        Secondary C2 is t.m-kosche.com — same C2 as the May 19 Mini Shai-Hulud"
        print_status "$RED" "        atool/AntV wave (likely TeamPCP toolkit overlap)."
        while IFS= read -r line; do
            local file="${line%%:*}"
            local reason="${line#*:}"
            echo "   - $file"
            echo "     Reason: $reason"
            show_file_preview "$file" "HIGH RISK: durabletask PyPI compromise indicator"
            high_risk=$((high_risk+1))
        done < "$TEMP_DIR/durabletask_indicators.txt"
        print_status "$RED" "    📋 IMMEDIATE ACTION: Pin durabletask to <=1.4.0 or remove, disable pgsql-monitor"
        print_status "$RED" "                         systemd unit (systemctl --user stop pgsql-monitor.service),"
        print_status "$RED" "                         delete /usr/bin/pgmonitor.py and ~/.cache/.sys-update-check*,"
        print_status "$RED" "                         rotate AWS/GCP/Azure/Kubernetes/Vault/GitHub credentials, and"
        print_status "$RED" "                         audit AWS SSM + kubectl exec history for lateral movement."
    fi

    if [[ -s "$TEMP_DIR/hades_miasma_indicators.txt" ]]; then
        print_status "$RED" "🚨 HIGH RISK: June 2026 Hades/Miasma Shai-Hulud campaign indicators detected:"
        print_status "$RED" "    ⚠️  Self-spreading worm (npm + PyPI). The PyPI \"Hades\" branch delivers its"
        print_status "$RED" "        payload via a *-setup.pth Python startup hook that execs an obfuscated"
        print_status "$RED" "        _index.js loader during import — no preinstall/postinstall script needed."
        print_status "$RED" "        Steals 20+ credential types and exfiltrates via a path under the"
        print_status "$RED" "        legitimate Anthropic API host as camouflage."
        while IFS= read -r line; do
            local file="${line%%:*}"
            local reason="${line#*:}"
            echo "   - $file"
            echo "     Reason: $reason"
            show_file_preview "$file" "HIGH RISK: Hades/Miasma campaign indicator"
            high_risk=$((high_risk+1))
        done < "$TEMP_DIR/hades_miasma_indicators.txt"
        print_status "$RED" "    📋 IMMEDIATE ACTION: Remove the offending package, delete any *-setup.pth hook"
        print_status "$RED" "                         and _index.js loader, rotate ALL credentials (npm/PyPI/GitHub"
        print_status "$RED" "                         tokens, AWS/GCP/Azure/Kubernetes/Vault, SSH keys), and audit"
        print_status "$RED" "                         ~/.local/share/updater/ and .github/workflows/ for persistence."
    fi

    if [[ -s "$TEMP_DIR/oct_2026_indicators.txt" ]]; then
        print_status "$RED" "🚨 HIGH RISK: October 2026 supply-chain indicators detected:"
        while IFS= read -r line; do
            local file="${line%%:*}"
            local reason="${line#*:}"
            echo "   - $file"
            echo "     Reason: $reason"
            show_file_preview "$file" "HIGH RISK: October 2026 campaign indicator"
            high_risk=$((high_risk+1))
        done < "$TEMP_DIR/oct_2026_indicators.txt"
        print_status "$RED" "    📋 IMMEDIATE ACTION: Treat the host as compromised and rebuild it. If net-health-checker is"
        print_status "$RED" "                         present, remove it BEFORE revoking any GitHub token: it wipes on revocation."
    fi

    if [[ -s "$TEMP_DIR/nov_2026_indicators.txt" ]]; then
        print_status "$RED" "🚨 HIGH RISK: November 2026 supply-chain indicators detected:"
        while IFS= read -r line; do
            local file="${line%%:*}"
            local reason="${line#*:}"
            echo "   - $file"
            echo "     Reason: $reason"
            show_file_preview "$file" "HIGH RISK: November 2026 campaign indicator"
            high_risk=$((high_risk+1))
        done < "$TEMP_DIR/nov_2026_indicators.txt"
        print_status "$RED" "    📋 IMMEDIATE ACTION: Treat the host or CI runner as compromised and rotate every secret it held."
        print_status "$RED" "                         Remove agent-framework .pth hooks and the ~/.solidity backdoor and its service,"
        print_status "$RED" "                         and delete any build-audit-*.yml workflow and .ci-*.sh hook a hijacked account pushed."
    fi

    if [[ -s "$TEMP_DIR/easy_day_js_indicators.txt" ]]; then
        print_status "$RED" "🚨 HIGH RISK: June 17, 2026 easy-day-js / Mastra AI supply-chain indicators detected:"
        print_status "$RED" "    ⚠️  North-Korea-attributed (Sapphire Sleet / BlueNoroff) wave: the @mastra/* npm"
        print_status "$RED" "        scope was republished with an injected easy-day-js (dayjs typosquat) dependency"
        print_status "$RED" "        whose postinstall dropper disables TLS verification, pulls a cross-platform"
        print_status "$RED" "        infostealer from a hardcoded C2, and runs it as a detached hidden process."
        while IFS= read -r line; do
            local file="${line%%:*}"
            local reason="${line#*:}"
            echo "   - $file"
            echo "     Reason: $reason"
            show_file_preview "$file" "HIGH RISK: easy-day-js / Mastra campaign indicator"
            high_risk=$((high_risk+1))
        done < "$TEMP_DIR/easy_day_js_indicators.txt"
        print_status "$RED" "    📋 IMMEDIATE ACTION: Remove easy-day-js and any @mastra/* package installed on/after"
        print_status "$RED" "                         2026-06-17, delete setup.cjs and ~/.pkg_history / ~/.pkg_logs,"
        print_status "$RED" "                         block C2 hosts 23.254.164.92 / 23.254.164.123, rotate developer"
        print_status "$RED" "                         credentials, and check browser crypto-wallet extensions for theft."
    fi

    if [[ -s "$TEMP_DIR/keyv_indicators.txt" ]]; then
        print_status "$RED" "🚨 HIGH RISK: keyv/cacheable (ChainDrop) family IOCs detected (Aug 4 keyv wave, Oct 8 tensorlake):"
        print_status "$RED" "    ⚠️  Infrastructure and payload markers of the keyv/cacheable (ChainDrop) family:"
        print_status "$RED" "        C2 domains, the on-chain C2-rotation contracts and operator wallet, and the"
        print_status "$RED" "        worm's infection-tag variable. Each reason line says which one matched."
        while IFS= read -r line; do
            local file="${line%%:*}"
            local reason="${line#*:}"
            echo "   - $file"
            echo "     Reason: $reason"
            show_file_preview "$file" "HIGH RISK: keyv/cacheable (ChainDrop) family indicator"
            high_risk=$((high_risk+1))
        done < "$TEMP_DIR/keyv_indicators.txt"
        print_status "$RED" "    📋 IMMEDIATE ACTION: Treat the host as compromised — remove any keyv/cacheable-wave"
        print_status "$RED" "                         package (see compromised-packages.txt), delete the setup.mjs"
        print_status "$RED" "                         loader and gh-token-monitor persistence, and rotate credentials"
        print_status "$RED" "                         from a known-clean host (the dead-man's switch fires on revocation)."
    fi

    if [[ -s "$TEMP_DIR/polymarket_indicators.txt" ]]; then
        print_status "$RED" "🚨 HIGH RISK: May 21, 2026 Polymarket wallet-drainer indicators detected:"
        print_status "$RED" "    ⚠️  Fake \"wallet onboarding\" prompt captures raw private keys and exfiltrates"
        print_status "$RED" "        them (plus env vars and .env files) to a Cloudflare Workers C2."
        while IFS= read -r line; do
            local file="${line%%:*}"
            local reason="${line#*:}"
            echo "   - $file"
            echo "     Reason: $reason"
            show_file_preview "$file" "HIGH RISK: Polymarket wallet-drainer indicator"
            high_risk=$((high_risk+1))
        done < "$TEMP_DIR/polymarket_indicators.txt"
        print_status "$RED" "    📋 IMMEDIATE ACTION: Uninstall any polymarket-* package from the polymarketdev"
        print_status "$RED" "                         publisher, delete ~/.polybot/, and treat any crypto wallet"
        print_status "$RED" "                         whose keys you entered into the onboarding prompt as fully"
        print_status "$RED" "                         compromised — move funds to a fresh wallet immediately."
    fi

    if [[ -s "$TEMP_DIR/trapdoor_indicators.txt" ]]; then
        print_status "$RED" "🚨 HIGH RISK: May 22-25, 2026 TrapDoor crypto-stealer indicators detected (TeamPCP / UNC6780):"
        print_status "$RED" "    ⚠️  Multi-ecosystem (npm + PyPI + Crates) campaign. ALL versions of the 34 packages"
        print_status "$RED" "        are malicious; steals SSH keys, Solana/Sui/Aptos wallets, AWS creds, GitHub"
        print_status "$RED" "        tokens, browser DBs and env vars, and plants .cursorrules/CLAUDE.md droppers."
        while IFS= read -r line; do
            local file="${line%%:*}"
            local reason="${line#*:}"
            echo "   - $file"
            echo "     Reason: $reason"
            show_file_preview "$file" "HIGH RISK: TrapDoor crypto-stealer indicator"
            high_risk=$((high_risk+1))
        done < "$TEMP_DIR/trapdoor_indicators.txt"
        print_status "$RED" "    📋 IMMEDIATE ACTION: Remove the package from every ecosystem (npm/pip/cargo), delete"
        print_status "$RED" "                         any planted .cursorrules/CLAUDE.md, rotate SSH keys, wallet"
        print_status "$RED" "                         seeds, AWS/GitHub credentials, and audit AI-assistant runs."
    fi

    if [[ -s "$TEMP_DIR/laravel_lang_indicators.txt" ]]; then
        print_status "$RED" "🚨 HIGH RISK: May 22, 2026 Laravel-Lang Composer tag-rewrite indicators detected:"
        print_status "$RED" "    ⚠️  700+ git tags force-rewritten across four packages — EVERY version resolves to a"
        print_status "$RED" "        malicious commit (RCE on Composer autoload). Version pinning is defeated; the"
        print_status "$RED" "        DebugElevator stealer exfiltrates cloud/CI/Vault/SCM secrets + crypto seeds."
        while IFS= read -r line; do
            local file="${line%%:*}"
            local reason="${line#*:}"
            echo "   - $file"
            echo "     Reason: $reason"
            show_file_preview "$file" "HIGH RISK: Laravel-Lang Composer tag-rewrite indicator"
            high_risk=$((high_risk+1))
        done < "$TEMP_DIR/laravel_lang_indicators.txt"
        print_status "$RED" "    📋 IMMEDIATE ACTION: Pin laravel-lang/* to a verified-clean commit SHA (NOT a tag),"
        print_status "$RED" "                         clear Composer caches, rebuild vendor/, and rotate AWS/GitHub/"
        print_status "$RED" "                         Slack/Stripe/Vault/K8s credentials touched by the autoload RCE."
    fi

    if [[ -s "$TEMP_DIR/node_ipc_indicators.txt" ]]; then
        print_status "$RED" "🚨 HIGH RISK: May 14, 2026 node-ipc backdoor indicators detected (9.1.6 / 9.2.3 / 12.0.1):"
        print_status "$RED" "    ⚠️  Obfuscated IIFE appended to node-ipc.cjs fires on every require('node-ipc'),"
        print_status "$RED" "        harvesting credential files and DNS-exfiltrating to sh.azurestaticprovider.net."
        while IFS= read -r line; do
            local file="${line%%:*}"
            local reason="${line#*:}"
            echo "   - $file"
            echo "     Reason: $reason"
            show_file_preview "$file" "HIGH RISK: node-ipc backdoor indicator"
            high_risk=$((high_risk+1))
        done < "$TEMP_DIR/node_ipc_indicators.txt"
        print_status "$RED" "    📋 IMMEDIATE ACTION: Pin node-ipc to a clean version (9.2.1 / 12.0.0), rotate any"
        print_status "$RED" "                         credentials present on build/dev hosts, and audit DNS egress."
    fi

    if [[ -s "$TEMP_DIR/bitwarden_indicators.txt" ]]; then
        print_status "$RED" "🚨 HIGH RISK: April 22, 2026 @bitwarden/cli@2026.4.0 compromise indicators (Shai-Hulud: The Third Coming):"
        print_status "$RED" "    ⚠️  Downstream of the Checkmarx ast-github-action breach. bw1.js steals GitHub/npm"
        print_status "$RED" "        tokens, .ssh, .env, shell history and cloud secrets to audit.checkmarx.cx."
        while IFS= read -r line; do
            local file="${line%%:*}"
            local reason="${line#*:}"
            echo "   - $file"
            echo "     Reason: $reason"
            show_file_preview "$file" "HIGH RISK: Bitwarden CLI compromise indicator"
            high_risk=$((high_risk+1))
        done < "$TEMP_DIR/bitwarden_indicators.txt"
        print_status "$RED" "    📋 IMMEDIATE ACTION: Reinstall @bitwarden/cli from a known-good version, rotate"
        print_status "$RED" "                         GitHub/npm tokens, SSH keys, .env secrets and cloud credentials"
        print_status "$RED" "                         if the CLI was installed via npm on April 22, 2026 (5:57-7:30p ET)."
    fi

    if [[ -s "$TEMP_DIR/nx_console_indicators.txt" ]]; then
        print_status "$RED" "🚨 HIGH RISK: May 18, 2026 Nx Console 18.95.0 compromise indicators detected (TeamPCP):"
        print_status "$RED" "    ⚠️  Trojan VS Code extension fetched a payload from an orphan commit in nrwl/nx,"
        print_status "$RED" "        stole developer + cloud secrets, and targeted ~/.claude/settings.json. Shares"
        print_status "$RED" "        kitty-monitor/cat.py persistence with the May 19 wave (run --check-host)."
        while IFS= read -r line; do
            local file="${line%%:*}"
            local reason="${line#*:}"
            echo "   - $file"
            echo "     Reason: $reason"
            show_file_preview "$file" "HIGH RISK: Nx Console 18.95.0 compromise indicator"
            high_risk=$((high_risk+1))
        done < "$TEMP_DIR/nx_console_indicators.txt"
        print_status "$RED" "    📋 IMMEDIATE ACTION: Update Nx Console to >=18.100.0, rotate ALL GitHub/cloud tokens"
        print_status "$RED" "                         and gh CLI credentials, inspect ~/.claude/settings.json, and"
        print_status "$RED" "                         run --check-host for the kitty-monitor dead-man's-switch first."
    fi

    if [[ -s "$TEMP_DIR/ai_assistant_dropper.txt" ]]; then
        print_status "$RED" "🚨 HIGH RISK: Malicious AI-assistant config dropper / Claude-directory abuse detected:"
        print_status "$RED" "    ⚠️  Attackers weaponise AI coding assistants — planting hidden instructions in"
        print_status "$RED" "        .cursorrules/CLAUDE.md, abusing Claude's /mnt/user-data upload dir, or writing"
        print_status "$RED" "        persistence into ~/.claude/settings.json. Review these files before trusting them."
        while IFS= read -r line; do
            local file="${line%%:*}"
            local reason="${line#*:}"
            echo "   - $file"
            echo "     Reason: $reason"
            show_file_preview "$file" "HIGH RISK: AI-assistant config dropper / Claude-dir abuse"
            high_risk=$((high_risk+1))
        done < "$TEMP_DIR/ai_assistant_dropper.txt"
        print_status "$RED" "    📋 IMMEDIATE ACTION: Delete the offending AI-config file or uninstall the package, do"
        print_status "$RED" "                         NOT let an AI assistant act on it, and rotate any secret the"
        print_status "$RED" "                         instructions could have caused the assistant to read/exfiltrate."
    fi

    if [[ -s "$TEMP_DIR/mini_shai_hulud_host_artifacts.txt" ]]; then
        print_status "$RED" "🚨 HIGH RISK: Mini Shai-Hulud dead-man's-switch artifacts detected:"
        print_status "$RED" "    ⚠️  CRITICAL WARNING: Revoking a monitored GitHub token while gh-token-monitor"
        print_status "$RED" "                         is active is designed to TRIGGER A DESTRUCTIVE WIPE of"
        print_status "$RED" "                         the host. Stop and remove the service BEFORE rotating"
        print_status "$RED" "                         any GitHub credentials."
        while IFS= read -r line; do
            local file="${line%%:*}"
            local reason="${line#*:}"
            echo "   - $file"
            echo "     Reason: $reason"
            high_risk=$((high_risk+1))
        done < "$TEMP_DIR/mini_shai_hulud_host_artifacts.txt"
        print_status "$RED" "    📋 SAFE REMEDIATION ORDER:"
        print_status "$RED" "       1. Disable the LaunchAgent/systemd service (launchctl unload / systemctl --user stop+disable)"
        print_status "$RED" "       2. Delete monitor files: gh-token-monitor.{sh,service,plist} and ~/.config/gh-token-monitor"
        print_status "$RED" "       3. Verify no monitor process is running (ps aux | grep gh-token-monitor)"
        print_status "$RED" "       4. THEN rotate the affected GitHub tokens and audit token audit logs"
    fi

    if [[ -s "$TEMP_DIR/github_runners.txt" ]]; then
        print_status "$RED" "🚨 HIGH RISK: Malicious GitHub Actions runners detected:"
        while IFS= read -r line; do
            local dir="${line%%:*}"
            local reason="${line#*:}"
            echo "   - $dir"
            echo "     Reason: $reason"
            show_file_preview "$dir" "HIGH RISK: GitHub Actions runner - Self-hosted backdoor for persistent access"
            high_risk=$((high_risk+1))
        done < "$TEMP_DIR/github_runners.txt"
    fi

    if [[ -s "$TEMP_DIR/malicious_hashes.txt" ]]; then
        print_status "$RED" "🚨 CRITICAL: Hash-confirmed malicious files detected:"
        print_status "$RED" "    These files match exact SHA256 hashes from security incident reports!"
        while IFS= read -r line; do
            local file="${line%%:*}"
            local hash_info="${line#*:}"
            echo "   - $file"
            echo "     $hash_info"
            show_file_preview "$file" "CRITICAL: Hash-confirmed malicious file - Exact match with known malware"
            high_risk=$((high_risk+1))
        done < "$TEMP_DIR/malicious_hashes.txt"
    fi

    if [[ -s "$TEMP_DIR/destructive_patterns.txt" ]]; then
        print_status "$RED" "🚨 CRITICAL: Destructive payload patterns detected:"
        print_status "$RED" "    ⚠️  WARNING: These patterns can cause permanent data loss!"
        while IFS= read -r line; do
            local file="${line%%:*}"
            local pattern_info="${line#*:}"
            echo "   - $file"
            echo "     Pattern: $pattern_info"
            show_file_preview "$file" "CRITICAL: Destructive pattern - Can delete user files when credential theft fails"
            high_risk=$((high_risk+1))
        done < "$TEMP_DIR/destructive_patterns.txt"
        print_status "$RED" "    📋 IMMEDIATE ACTION REQUIRED: Quarantine these files and review for data destruction capabilities"
    fi

    if [[ -s "$TEMP_DIR/preinstall_bun_patterns.txt" ]]; then
        print_status "$RED" "🚨 HIGH RISK: Fake Bun preinstall patterns detected:"
        local preinstall_cmd
        while IFS= read -r file; do
            echo "   - $file"
            # Name the command actually found: the pattern covers several loader
            # filenames, and quoting the wrong one sends a responder hunting for it.
            preinstall_cmd=$(grep -Eo "\"$BUN_LOADER_CMD_RE\"" "$file" 2>/dev/null | head -1 | tr -d '"')
            show_file_preview "$file" "HIGH RISK: package.json contains malicious preinstall: ${preinstall_cmd:-fake Bun loader}"
            high_risk=$((high_risk+1))
        done < "$TEMP_DIR/preinstall_bun_patterns.txt"
    fi

    if [[ -s "$TEMP_DIR/github_sha1hulud_runners.txt" ]]; then
        print_status "$RED" "🚨 HIGH RISK: SHA1HULUD GitHub Actions runners detected:"
        while IFS= read -r file; do
            echo "   - $file"
            show_file_preview "$file" "HIGH RISK: GitHub Actions workflow contains SHA1HULUD runner references"
            high_risk=$((high_risk+1))
        done < "$TEMP_DIR/github_sha1hulud_runners.txt"
    fi

    if [[ -s "$TEMP_DIR/malicious_repo_descriptions.txt" ]]; then
        print_status "$RED" "🚨 HIGH RISK: Malicious repository descriptions detected:"
        while IFS= read -r repo_entry; do
            local repo_dir="${repo_entry%%:*}"
            local repo_info="${repo_entry#*:}"
            echo "   - $repo_dir"
            [[ -n "$repo_info" && "$repo_info" != "$repo_dir" ]] && echo "     ${repo_info#*: }"
            high_risk=$((high_risk+1))
        done < "$TEMP_DIR/malicious_repo_descriptions.txt"
    fi

    # Report compromised packages
    if [[ -s "$TEMP_DIR/compromised_found.txt" ]]; then
        print_status "$RED" "🚨 HIGH RISK: Compromised package versions detected:"
        while IFS= read -r entry; do
            local file_path="${entry%:*}"
            local package_info="${entry#*:}"
            echo "   - Package: $package_info"
            echo "     Found in: $file_path"
            show_file_preview "$file_path" "HIGH RISK: Contains compromised package version: $package_info"
            high_risk=$((high_risk+1))
        done < "$TEMP_DIR/compromised_found.txt"
        echo -e "   ${YELLOW}NOTE: These specific package versions are known to be compromised.${NC}"
        echo -e "   ${YELLOW}You should immediately update or remove these packages.${NC}"
        echo
    fi

    # Report suspicious packages
    if [[ -s "$TEMP_DIR/suspicious_found.txt" ]]; then
        print_status "$YELLOW" "⚠️  MEDIUM RISK: Suspicious package versions detected:"
        while IFS= read -r entry; do
            local file_path="${entry%:*}"
            local package_info="${entry#*:}"
            echo "   - Package: $package_info"
            echo "     Found in: $file_path"
            show_file_preview "$file_path" "MEDIUM RISK: Contains package version that could match compromised version: $package_info"
            medium_risk=$((medium_risk+1))
        done < "$TEMP_DIR/suspicious_found.txt"
        echo -e "   ${YELLOW}NOTE: Manual review required to determine if these are malicious.${NC}"
        echo
    fi

    # Report lockfile-safe packages
    if [[ -s "$TEMP_DIR/lockfile_safe_versions.txt" ]]; then
        print_status "$BLUE" "ℹ️  LOW RISK: Packages with safe lockfile versions:"
        while IFS= read -r entry; do
            local file_path="${entry%:*}"
            local package_info="${entry#*:}"
            echo "   - Package: $package_info"
            echo "     Found in: $file_path"
        done < "$TEMP_DIR/lockfile_safe_versions.txt"
        echo -e "   ${BLUE}NOTE: These package.json ranges could match compromised versions, but lockfiles pin to safe versions.${NC}"
        echo -e "   ${BLUE}Your current installation is safe. Avoid running 'npm update' without reviewing changes.${NC}"
        echo
    fi

    # Report suspicious content
    if [[ -s "$TEMP_DIR/suspicious_content.txt" ]]; then
        print_status "$YELLOW" "⚠️  MEDIUM RISK: Suspicious content patterns:"
        while IFS= read -r entry; do
            local file_path="${entry%:*}"
            local pattern="${entry#*:}"
            echo "   - Pattern: $pattern"
            echo "     Found in: $file_path"
            show_file_preview "$file_path" "Contains suspicious pattern: $pattern"
            medium_risk=$((medium_risk+1))
        done < "$TEMP_DIR/suspicious_content.txt"
        echo -e "   ${YELLOW}NOTE: Manual review required to determine if these are malicious.${NC}"
        echo
    fi

    # Report cryptocurrency theft patterns
    if [[ -s "$TEMP_DIR/crypto_patterns.txt" ]]; then
        # Create temporary files for categorizing crypto patterns by risk level
        local crypto_high_file="$TEMP_DIR/crypto_high_temp"
        local crypto_medium_file="$TEMP_DIR/crypto_medium_temp"

        while IFS= read -r entry; do
            if [[ "$entry" == *"HIGH RISK"* ]] || [[ "$entry" == *"Known attacker wallet"* ]]; then
                echo "$entry" >> "$crypto_high_file"
            elif [[ "$entry" == *"LOW RISK"* ]]; then
                echo "Crypto pattern: $entry" >> "$TEMP_DIR/low_risk_findings.txt"
            else
                echo "$entry" >> "$crypto_medium_file"
            fi
        done < "$TEMP_DIR/crypto_patterns.txt"

        # Report HIGH RISK crypto patterns
        if [[ -s "$crypto_high_file" ]]; then
            print_status "$RED" "🚨 HIGH RISK: Cryptocurrency theft patterns detected:"
            while IFS= read -r entry; do
                echo "   - ${entry}"
                high_risk=$((high_risk+1))
            done < "$crypto_high_file"
            echo -e "   ${RED}NOTE: These patterns strongly indicate crypto theft malware from the September 8 attack.${NC}"
            echo -e "   ${RED}Immediate investigation and remediation required.${NC}"
            echo
        fi

        # Report MEDIUM RISK crypto patterns
        if [[ -s "$crypto_medium_file" ]]; then
            print_status "$YELLOW" "⚠️  MEDIUM RISK: Potential cryptocurrency manipulation patterns:"
            while IFS= read -r entry; do
                echo "   - ${entry}"
                medium_risk=$((medium_risk+1))
            done < "$crypto_medium_file"
            echo -e "   ${YELLOW}NOTE: These may be legitimate crypto tools or framework code.${NC}"
            echo -e "   ${YELLOW}Manual review recommended to determine if they are malicious.${NC}"
            echo
        fi

        # Clean up temporary categorization files
        [[ -f "$crypto_high_file" ]] && rm -f "$crypto_high_file"
        [[ -f "$crypto_medium_file" ]] && rm -f "$crypto_medium_file"
    fi

    # Report git branches
    if [[ -s "$TEMP_DIR/git_branches.txt" ]]; then
        print_status "$YELLOW" "⚠️  MEDIUM RISK: Suspicious git branches:"
        while IFS= read -r entry; do
            local repo_path="${entry%%:*}"
            local branch_info="${entry#*:}"
            echo "   - Repository: $repo_path"
            echo "     $branch_info"
            echo -e "     ${BLUE}┌─ Git Investigation Commands:${NC}"
            echo -e "     ${BLUE}│${NC}  cd '$repo_path'"
            echo -e "     ${BLUE}│${NC}  git log --oneline -10 shai-hulud"
            echo -e "     ${BLUE}│${NC}  git show shai-hulud"
            echo -e "     ${BLUE}│${NC}  git diff main...shai-hulud"
            echo -e "     ${BLUE}└─${NC}"
            echo
            medium_risk=$((medium_risk+1))
        done < "$TEMP_DIR/git_branches.txt"
        echo -e "   ${YELLOW}NOTE: 'shai-hulud' branches may indicate compromise.${NC}"
        echo -e "   ${YELLOW}Use the commands above to investigate each branch.${NC}"
        echo
    fi

    # Report suspicious postinstall hooks
    if [[ -s "$TEMP_DIR/postinstall_hooks.txt" ]]; then
        print_status "$RED" "🚨 HIGH RISK: Suspicious postinstall hooks detected:"
        while IFS= read -r entry; do
            local file_path="${entry%:*}"
            local hook_info="${entry#*:}"
            echo "   - Hook: $hook_info"
            echo "     Found in: $file_path"
            show_file_preview "$file_path" "HIGH RISK: Contains suspicious postinstall hook: $hook_info"
            high_risk=$((high_risk+1))
        done < "$TEMP_DIR/postinstall_hooks.txt"
        echo -e "   ${YELLOW}NOTE: Postinstall hooks can execute arbitrary code during package installation.${NC}"
        echo -e "   ${YELLOW}Review these hooks carefully for malicious behavior.${NC}"
        echo
    fi

    # Report Trufflehog activity by risk level
    if [[ -s "$TEMP_DIR/trufflehog_activity.txt" ]]; then
        # Create temporary files for categorizing trufflehog findings by risk level
        local trufflehog_high_file="$TEMP_DIR/trufflehog_high_temp"
        local trufflehog_medium_file="$TEMP_DIR/trufflehog_medium_temp"

        # Categorize Trufflehog findings by risk level
        while IFS= read -r entry; do
            local file_path="${entry%%:*}"
            local risk_level="${entry#*:}"
            risk_level="${risk_level%%:*}"
            local activity_info="${entry#*:*:}"

            case "$risk_level" in
                "HIGH")
                    echo "$file_path:$activity_info" >> "$trufflehog_high_file"
                    ;;
                "MEDIUM")
                    echo "$file_path:$activity_info" >> "$trufflehog_medium_file"
                    ;;
                "LOW")
                    echo "Trufflehog pattern: $file_path:$activity_info" >> "$TEMP_DIR/low_risk_findings.txt"
                    ;;
            esac
        done < "$TEMP_DIR/trufflehog_activity.txt"

        # Report HIGH RISK Trufflehog activity
        if [[ -s "$trufflehog_high_file" ]]; then
            print_status "$RED" "🚨 HIGH RISK: Trufflehog/secret scanning activity detected:"
            while IFS= read -r entry; do
                local file_path="${entry%:*}"
                local activity_info="${entry#*:}"
                echo "   - Activity: $activity_info"
                echo "     Found in: $file_path"
                show_file_preview "$file_path" "HIGH RISK: $activity_info"
                high_risk=$((high_risk+1))
            done < "$trufflehog_high_file"
            echo -e "   ${RED}NOTE: These patterns indicate likely malicious credential harvesting.${NC}"
            echo -e "   ${RED}Immediate investigation and remediation required.${NC}"
            echo
        fi

        # Report MEDIUM RISK Trufflehog activity
        if [[ -s "$trufflehog_medium_file" ]]; then
            print_status "$YELLOW" "⚠️  MEDIUM RISK: Potentially suspicious secret scanning patterns:"
            while IFS= read -r entry; do
                local file_path="${entry%:*}"
                local activity_info="${entry#*:}"
                echo "   - Pattern: $activity_info"
                echo "     Found in: $file_path"
                show_file_preview "$file_path" "MEDIUM RISK: $activity_info"
                medium_risk=$((medium_risk+1))
            done < "$trufflehog_medium_file"
            echo -e "   ${YELLOW}NOTE: These may be legitimate security tools or framework code.${NC}"
            echo -e "   ${YELLOW}Manual review recommended to determine if they are malicious.${NC}"
            echo
        fi

        # Clean up temporary categorization files
        [[ -f "$trufflehog_high_file" ]] && rm -f "$trufflehog_high_file"
        [[ -f "$trufflehog_medium_file" ]] && rm -f "$trufflehog_medium_file"
    fi

    # Report Shai-Hulud repositories
    if [[ -s "$TEMP_DIR/shai_hulud_repos.txt" ]]; then
        print_status "$RED" "🚨 HIGH RISK: Shai-Hulud repositories detected:"
        while IFS= read -r entry; do
            local repo_path="${entry%:*}"
            local repo_info="${entry#*:}"
            echo "   - Repository: $repo_path"
            echo "     $repo_info"
            echo -e "     ${BLUE}┌─ Repository Investigation Commands:${NC}"
            echo -e "     ${BLUE}│${NC}  cd '$repo_path'"
            echo -e "     ${BLUE}│${NC}  git log --oneline -10"
            echo -e "     ${BLUE}│${NC}  git remote -v"
            echo -e "     ${BLUE}│${NC}  ls -la"
            echo -e "     ${BLUE}└─${NC}"
            echo
            high_risk=$((high_risk+1))
        done < "$TEMP_DIR/shai_hulud_repos.txt"
        echo -e "   ${YELLOW}NOTE: 'Shai-Hulud' repositories are created by the malware for exfiltration.${NC}"
        echo -e "   ${YELLOW}These should be deleted immediately after investigation.${NC}"
        echo
    fi

    # Store namespace warnings as LOW risk findings for later reporting
    if [[ -s "$TEMP_DIR/namespace_warnings.txt" ]]; then
        while IFS= read -r entry; do
            local file_path="${entry%%:*}"
            local namespace_info="${entry#*:}"
            echo "Namespace warning: $namespace_info (found in $(basename "$file_path"))" >> "$TEMP_DIR/low_risk_findings.txt"
        done < "$TEMP_DIR/namespace_warnings.txt"
    fi

    # Report package integrity issues
    if [[ -s "$TEMP_DIR/integrity_issues.txt" ]]; then
        print_status "$YELLOW" "⚠️  MEDIUM RISK: Package integrity issues detected:"
        while IFS= read -r entry; do
            local file_path="${entry%%:*}"
            local issue_info="${entry#*:}"
            echo "   - Issue: $issue_info"
            echo "     Found in: $file_path"
            show_file_preview "$file_path" "Package integrity issue: $issue_info"
            medium_risk=$((medium_risk+1))
        done < "$TEMP_DIR/integrity_issues.txt"
        echo -e "   ${YELLOW}NOTE: These issues may indicate tampering with package dependencies.${NC}"
        echo -e "   ${YELLOW}Verify package versions and regenerate lockfiles if necessary.${NC}"
        echo
    fi

    # Report typosquatting warnings (only in paranoid mode)
    if [[ "$paranoid_mode" == "true" && -s "$TEMP_DIR/typosquatting_warnings.txt" ]]; then
        print_status "$YELLOW" "⚠️  MEDIUM RISK (PARANOID): Potential typosquatting/homoglyph attacks detected:"
        local typo_count=0
        local total_typo_count
        total_typo_count=$(wc -l < "$TEMP_DIR/typosquatting_warnings.txt")

        while IFS= read -r entry && [[ $typo_count -lt 5 ]]; do
            local file_path="${entry%%:*}"
            local warning_info="${entry#*:}"
            echo "   - Warning: $warning_info"
            echo "     Found in: $file_path"
            show_file_preview "$file_path" "Potential typosquatting: $warning_info"
            medium_risk=$((medium_risk+1))
            typo_count=$((typo_count+1))
        done < "$TEMP_DIR/typosquatting_warnings.txt"

        if [[ $total_typo_count -gt 5 ]]; then
            echo "   - ... and $((total_typo_count - 5)) more typosquatting warnings (truncated for brevity)"
        fi
        echo -e "   ${YELLOW}NOTE: These packages may be impersonating legitimate packages.${NC}"
        echo -e "   ${YELLOW}Verify package names carefully and check if they should be legitimate packages.${NC}"
        echo
    fi

    # Report network exfiltration warnings (only in paranoid mode)
    if [[ "$paranoid_mode" == "true" && -s "$TEMP_DIR/network_exfiltration_warnings.txt" ]]; then
        print_status "$YELLOW" "⚠️  MEDIUM RISK (PARANOID): Network exfiltration patterns detected:"
        local net_count=0
        local total_net_count
        total_net_count=$(wc -l < "$TEMP_DIR/network_exfiltration_warnings.txt")

        while IFS= read -r entry && [[ $net_count -lt 5 ]]; do
            local file_path="${entry%%:*}"
            local warning_info="${entry#*:}"
            echo "   - Warning: $warning_info"
            echo "     Found in: $file_path"
            show_file_preview "$file_path" "Network exfiltration pattern: $warning_info"
            medium_risk=$((medium_risk+1))
            net_count=$((net_count+1))
        done < "$TEMP_DIR/network_exfiltration_warnings.txt"

        if [[ $total_net_count -gt 5 ]]; then
            echo "   - ... and $((total_net_count - 5)) more network warnings (truncated for brevity)"
        fi
        echo -e "   ${YELLOW}NOTE: These patterns may indicate data exfiltration or communication with C2 servers.${NC}"
        echo -e "   ${YELLOW}Review network connections and data flows carefully.${NC}"
        echo
    fi

    total_issues=$((high_risk + medium_risk))
    local low_risk_count=0
    if [[ -s "$TEMP_DIR/low_risk_findings.txt" ]]; then
        low_risk_count=$(wc -l < "$TEMP_DIR/low_risk_findings.txt" 2>/dev/null || echo "0")
    fi

    # Summary
    print_status "$BLUE" "=============================================="
    if [[ $total_issues -eq 0 ]]; then
        print_status "$GREEN" "✅ No indicators of Shai-Hulud compromise detected."
        print_status "$GREEN" "Your system appears clean from this specific attack."

        # Show low risk findings if any (informational only)
        if [[ $low_risk_count -gt 0 ]]; then
            echo
            print_status "$BLUE" "ℹ️  LOW RISK FINDINGS (informational only):"
            while IFS= read -r finding; do
                echo "   - $finding"
            done < "$TEMP_DIR/low_risk_findings.txt"
            echo -e "   ${BLUE}NOTE: These are likely legitimate framework code or dependencies.${NC}"
        fi
    else
        print_status "$RED" "   SUMMARY:"
        print_status "$RED" "   High Risk Issues: $high_risk"
        print_status "$YELLOW" "   Medium Risk Issues: $medium_risk"
        if [[ $low_risk_count -gt 0 ]]; then
            print_status "$BLUE" "   Low Risk (informational): $low_risk_count"
        fi
        print_status "$BLUE" "   Total Critical Issues: $total_issues"
        echo
        print_status "$YELLOW" "⚠️  IMPORTANT:"
        print_status "$YELLOW" "   - High risk issues likely indicate actual compromise"
        print_status "$YELLOW" "   - Medium risk issues require manual investigation"
        print_status "$YELLOW" "   - Low risk issues are likely false positives from legitimate code"
        if [[ "$paranoid_mode" == "true" ]]; then
            print_status "$YELLOW" "   - Issues marked (PARANOID) are general security checks, not Shai-Hulud specific"
        fi
        print_status "$YELLOW" "   - Consider running additional security scans"
        print_status "$YELLOW" "   - Review your npm audit logs and package history"

        if [[ $low_risk_count -gt 0 ]] && [[ $total_issues -lt 5 ]]; then
            echo
            print_status "$BLUE" "ℹ️  LOW RISK FINDINGS (likely false positives):"
            while IFS= read -r finding; do
                echo "   - $finding"
            done < "$TEMP_DIR/low_risk_findings.txt"
            echo -e "   ${BLUE}NOTE: These are typically legitimate framework patterns.${NC}"
        fi
    fi
    print_status "$BLUE" "=============================================="
}

# =============================================================================
# Bulk scan mode (--bulk): scan many projects in one run, write an aggregate report
# =============================================================================
# Implementation note: each project is scanned by re-invoking this script as a
# subprocess (one fresh process per project). That keeps every per-project scan
# isolated from the others' global state / temp dirs and lets us reuse the
# existing --save-log contract and exit codes verbatim instead of refactoring
# the whole scanner to be re-entrant.

# Function: _bulk_count_section
# Purpose: Count the non-empty entries in one section of a --save-log file.
# Args: $1 = path to a --save-log file, $2 = section name ("HIGH"|"MEDIUM"|"LOW")
# Output: number of flagged paths in that section (0 if file missing/empty)
_bulk_count_section() {
    [[ -f "$1" ]] || { echo 0; return 0; }
    awk -v want="$2" '
        $0 == "# HIGH"   { sec = "HIGH";   next }
        $0 == "# MEDIUM" { sec = "MEDIUM"; next }
        $0 == "# LOW"    { sec = "LOW";    next }
        sec == want && length($0) > 0 { c++ }
        END { print c + 0 }
    ' "$1"
}

# Function: _bulk_section_lines
# Purpose: Print the non-empty entries of one section of a --save-log file, one per line.
# Args: $1 = path to a --save-log file, $2 = section name ("HIGH"|"MEDIUM"|"LOW")
_bulk_section_lines() {
    [[ -f "$1" ]] || return 0
    awk -v want="$2" '
        $0 == "# HIGH"   { sec = "HIGH";   next }
        $0 == "# MEDIUM" { sec = "MEDIUM"; next }
        $0 == "# LOW"    { sec = "LOW";    next }
        sec == want && length($0) > 0 { print }
    ' "$1"
}

# Function: _bulk_is_in_output_dir
# Purpose: Hardening (b) — is the given absolute path the resolved --bulk-output
#          directory, or somewhere inside it? Used by discovery to refuse to scan
#          the bulk output directory if it happens to live inside a scan root.
# Args: $1 = absolute path to test
# Returns: 0 if equal to or inside BULK_OUTPUT_ABS, 1 otherwise
_bulk_is_in_output_dir() {
    local candidate="$1"
    [[ -z "$BULK_OUTPUT_ABS" ]] && return 1
    [[ "$candidate" == "$BULK_OUTPUT_ABS" ]] && return 0
    [[ "$candidate" == "$BULK_OUTPUT_ABS"/* ]] && return 0
    return 1
}

# Function: _bulk_resolve_abs
# Purpose: Resolve a (possibly non-existent) path to an absolute path, without
#          requiring the directory to exist yet. Used to resolve --bulk-output
#          *before* discovery runs so we can exclude it from the scan, even when
#          the output dir will only be created after discovery succeeds.
# Args: $1 = path (absolute or relative to PWD)
# Output: absolute path on stdout (no symlink/.. canonicalization beyond basic PWD prefixing)
_bulk_resolve_abs() {
    local p="$1"
    [[ -z "$p" ]] && return 0
    if [[ "$p" == /* ]]; then
        printf '%s\n' "$p"
    else
        printf '%s/%s\n' "$PWD" "$p"
    fi
}

# Function: _bulk_collect_unreadable
# Purpose: Hardening (a) — collect every directory the bulk run could not read.
#          Combines two sources:
#            * the stderr accumulator from `find` (covers the case where find
#              itself couldn't read a directory's contents — usually because a
#              parent has mode 000 / 600);
#            * a parallel ".cd" accumulator written by the discovery loop when
#              an individual child is visible to find but not readable/enterable
#              (the more common chmod-000-on-one-subdir case).
#          Output is one absolute path per line, sorted and de-duplicated.
# Args: $1 = path to the stderr log (the ".cd" accumulator is "$1.cd")
# Output: zero or more absolute paths to stdout
_bulk_collect_unreadable() {
    local log="$1"
    {
        if [[ -s "$log" ]]; then
            # find error formats we handle:
            #   macOS/BSD:  "find: /path: Permission denied"
            #   GNU/Linux:  "find: '/path': Permission denied"
            grep -E ": Permission denied$" "$log" 2>/dev/null | \
                sed -E -e 's/^find:[[:space:]]+//' \
                       -e "s/^['\"]//" \
                       -e "s/['\"]?: Permission denied$//"
        fi
        if [[ -s "$log.cd" ]]; then
            cat "$log.cd"
        fi
    } 2>/dev/null | LC_ALL=C sort -u
}

# Function: _bulk_dir_is_project
# Purpose: Heuristic — does this directory look like the root of a single project?
#          (a git checkout, or a directory holding a recognised package manifest/lockfile)
# Args: $1 = directory path
# Returns: 0 if it looks like a project root, 1 otherwise
_bulk_dir_is_project() {
    local d="$1" f
    [[ -e "$d/.git" ]] && return 0          # .git dir (normal checkout) or file (git worktree)
    for f in "$d"/package.json "$d"/package-lock.json "$d"/pnpm-lock.yaml "$d"/yarn.lock "$d"/npm-shrinkwrap.json "$d"/bun.lock \
             "$d"/pyproject.toml "$d"/setup.py "$d"/setup.cfg "$d"/Pipfile* "$d"/poetry.lock "$d"/uv.lock "$d"/requirements*.txt \
             "$d"/Cargo.toml "$d"/go.mod "$d"/composer.json "$d"/Gemfile "$d"/build.gradle* "$d"/pom.xml "$d"/Package.swift; do
        [[ -e "$f" ]] && return 0
    done
    return 1
}

# Function: _bulk_discover
# Purpose: Print, one absolute path per line, the scan targets found under $1.
#          A directory is taken as a single target if it looks like a project root
#          (so a monorepo is scanned whole), if it has no project anywhere beneath it
#          (a plain content folder, scanned as-is), or if the depth cap is reached.
#          Otherwise it is treated as a "bucket" and its children are descended into.
#          node_modules / vendor / build dirs / hidden dirs are never descended into.
# Args: $1 = directory, $2 = current depth (0 = a bulk root), $3 = max depth
# Returns: 0 if this subtree surfaced at least one project root; 1 if it was emitted as
#          a leaf (no project found). The caller uses this to decide if $1 is a bucket.
_bulk_discover() {
    local dir="$1" depth="$2" maxdepth="$3"

    # Hardening (b): never descend into the --bulk-output directory if it happens to
    # be inside one of the scan roots. Otherwise an output-inside-scan-root setup
    # would self-reference: previous run's report files become next run's scan targets.
    if [[ -n "$BULK_OUTPUT_ABS" ]] && _bulk_is_in_output_dir "$dir"; then
        return 1
    fi

    if _bulk_dir_is_project "$dir"; then
        printf '%s\n' "$dir"
        return 0
    fi
    if [[ "$depth" -ge "$maxdepth" ]]; then
        printf '%s\n' "$dir"          # depth cap: take as-is, but don't call it a project
        return 1
    fi

    # Child directories worth descending into (skip hidden + well-known noise dirs).
    # find's stderr is captured (not discarded) so permission-denied paths can be
    # surfaced at the end of the run — see hardening (a) in run_bulk_scan.
    local -a kids=()
    local k bn k_orig
    while IFS= read -r k; do
        [[ -d "$k" ]] || continue
        bn="$(basename "$k")"
        [[ "$bn" == .* ]] && continue                       # hidden dirs (.git, .cache, .venv, ...)
        [[ "$_BULK_NOISE_DIRS" == *" $bn "* ]] && continue  # node_modules / vendor / build / ...
        # Hardening (a): detect the common case of a chmod-000 (or chmod 700 owned by
        # someone else) subdirectory. find listed the directory entry but we can't
        # actually enter it, so log it and move on instead of silently dropping it.
        if ! [[ -r "$k" && -x "$k" ]]; then
            [[ -n "$BULK_UNREADABLE_LOG" ]] && printf '%s\n' "$k" >> "$BULK_UNREADABLE_LOG.cd"
            continue
        fi
        k_orig="$k"
        k="$(cd "$k" 2>/dev/null && pwd || true)"
        if [[ -z "$k" || ! -d "$k" ]]; then
            [[ -n "$BULK_UNREADABLE_LOG" ]] && printf '%s\n' "$k_orig" >> "$BULK_UNREADABLE_LOG.cd"
            continue
        fi
        # Skip the resolved output directory and anything inside it.
        [[ -n "$BULK_OUTPUT_ABS" ]] && _bulk_is_in_output_dir "$k" && continue
        kids+=("$k")
    done < <(find "$dir" -mindepth 1 -maxdepth 1 \( -type d -o -type l \) 2>>"${BULK_UNREADABLE_LOG:-/dev/null}" | LC_ALL=C sort)

    if [[ ${#kids[@]} -eq 0 ]]; then
        printf '%s\n' "$dir"          # nothing underneath — scan $dir as-is
        return 1
    fi

    # Descend; buffer what the children surface. If any of them surfaced a project, $dir
    # is a "bucket" → emit the children's targets. If none did, $dir is one content unit.
    local found_project=1 out_k buf=""             # found_project: 1 = no (shell truth), 0 = yes
    for k in "${kids[@]}"; do
        # `if` so `set -e` tolerates the non-zero "leaf" return while we capture both
        # the printed targets ($out_k) and the rc.
        if out_k="$(_bulk_discover "$k" "$((depth + 1))" "$maxdepth")"; then
            found_project=0
        fi
        buf+="$out_k"$'\n'
    done

    if [[ "$found_project" -eq 0 ]]; then
        printf '%s' "$buf"
        return 0
    fi
    printf '%s\n' "$dir"
    return 1
}

# Function: _bulk_write_report
# Purpose: Render the aggregate Markdown report from the per-project result rows.
# Args: $1  = report path
#       $2  = rows file (TSV: sev_key emoji label name path H M L rc findings_rel console_rel)
#       $3  = skipped file (TSV: name path)
#       $4  = unreadable-dirs file (one absolute path per line; may be empty)
#       $5  = comma-joined resolved scan roots
#       $6  = paranoid_mode ("true"/"false")
#       $7  = absolute path to this script
#       $8..$14 = n_total n_high n_error n_medium n_low n_clean n_skipped
#       $15..   = per-project child flags (e.g. --paranoid --parallelism 8)
# Modifies: writes $1
_bulk_write_report() {
    local report="$1" rows_file="$2" skipped_file="$3" unreadable_file="$4"
    local resolved_roots="$5"
    local paranoid_mode="$6" self_script="$7"
    local n_total="$8" n_high="$9" n_error="${10}" n_medium="${11}" n_low="${12}" n_clean="${13}" n_skipped="${14}"
    shift 14
    local child_flags_str="$*"
    local per_repo_dir; per_repo_dir="$(dirname "$report")/per-repo"
    local now; now="$(date '+%Y-%m-%d %H:%M:%S %Z' 2>/dev/null || date '+%Y-%m-%d %H:%M:%S' 2>/dev/null || date)"
    local mode_desc="standard checks"
    [[ "$paranoid_mode" == "true" ]] && mode_desc="paranoid (adds typosquatting + network-exfiltration checks)"

    {
        echo "# Shai-Hulud Bulk Scan — Aggregate Report"
        echo
        echo "| Field | Value |"
        echo "|---|---|"
        echo "| Generated | $now |"
        echo "| Detector | \`$self_script\` |"
        echo "| Mode | $mode_desc |"
        echo "| Per-project flags | \`$child_flags_str\` |"
        echo "| Scan roots | $resolved_roots |"
        echo "| Project discovery | descended up to ${BULK_DEPTH} level(s) below each root (monorepos scanned as one unit) |"
        echo "| Projects scanned | $n_total |"
        echo "| Projects skipped | $n_skipped |"
        echo
        echo "## Result summary"
        echo
        echo "| Outcome | Count |"
        echo "|---|---:|"
        echo "| 🔴 HIGH RISK | $n_high |"
        echo "| ⚠️ Scan errors | $n_error |"
        echo "| 🟡 MEDIUM RISK | $n_medium |"
        echo "| ℹ️ Clean (low-risk notes) | $n_low |"
        echo "| ✅ Clean | $n_clean |"
        echo "| ⏭️ Skipped | $n_skipped |"
        echo
        echo "Each project below was scanned with \`shai-hulud-detector.sh\`; the **Outcome** is"
        echo "that scan's exit status (\`1\` = high-risk indicators, \`2\` = medium-risk, \`0\` = clean)."
        echo "**High / Med / Low** count the distinct file paths the detector flagged at each"
        echo "severity (from its \`--save-log\` output). A *scan error* means the per-project scan"
        echo "did not run to completion — inspect that project's console log under \`per-repo/\`."
        if [[ "$n_high" -gt 0 ]]; then
            echo
            echo "> ⚠️ **$n_high project(s) flagged HIGH RISK.** Until you have ruled out compromise,"
            echo "> treat them accordingly: review the flagged files, rotate any credentials those"
            echo "> projects could reach, inspect \`git status\` / \`git log\` / installed lockfiles for"
            echo "> the indicators described in the detector README, and avoid running \`npm install\`"
            echo "> / \`bun install\` in them again until cleared."
        fi
        echo
        echo "## Per-project results"
        echo
        echo "| Outcome | Project | Path | High | Med | Low | Logs |"
        echo "|---|---|---|---:|---:|---:|---|"
        if [[ -s "$rows_file" ]]; then
            while IFS=$'\t' read -r sev emoji label name path h m l rc flog clog; do
                printf '| %s %s | `%s` | `%s` | %s | %s | %s | [findings](%s) · [console](%s) |\n' \
                    "$emoji" "$label" "$name" "$path" "$h" "$m" "$l" "$flog" "$clog"
            done < <(LC_ALL=C sort -t$'\t' -k1,1n -k4,4 "$rows_file")
        fi
        echo
        echo "## Findings detail"
        echo
        if [[ $((n_high + n_medium + n_error)) -eq 0 ]]; then
            echo "_No high-, medium- or error-level results — see “Clean projects” below._"
            echo
        fi
        if [[ -s "$rows_file" ]]; then
            while IFS=$'\t' read -r sev emoji label name path h m l rc flog clog; do
                [[ "$sev" -ge 4 ]] && continue   # clean projects: summarised in their own section
                echo "### $emoji \`$name\` — $label"
                echo
                echo "- **Path:** \`$path\`"
                echo "- **Detector exit code:** \`$rc\`"
                echo "- **Flagged paths:** $h high · $m medium · $l low"
                echo "- **Logs:** [\`$flog\`]($flog) · [\`$clog\`]($clog)"
                echo
                local _section _count _abs_flog _abs_clog
                _abs_flog="$per_repo_dir/$(basename "$flog")"
                _abs_clog="$per_repo_dir/$(basename "$clog")"
                for _section in HIGH MEDIUM LOW; do
                    _count=$(_bulk_count_section "$_abs_flog" "$_section")
                    [[ "$_count" -gt 0 ]] || continue
                    echo "**$_section — $_count flagged path(s):**"
                    echo
                    echo '```'
                    _bulk_section_lines "$_abs_flog" "$_section"
                    echo '```'
                    echo
                done
                if [[ -f "$_abs_clog" ]]; then
                    echo "<details><summary>Detector console output for <code>$name</code></summary>"
                    echo
                    echo '```text'
                    if [[ "$sev" -eq 1 ]]; then
                        # scan error / unusual exit: the tail is where the failure shows up
                        tail -n 80 "$_abs_clog"
                    else
                        # the report section (banner -> end of output), capped
                        awk '
                            /SHAI-HULUD.*REPORT/ { found = 1 }
                            found {
                                print; n++
                                if (n >= 400) { print "... (truncated — see per-repo console log) ..."; exit }
                            }
                        ' "$_abs_clog"
                    fi
                    echo '```'
                    echo
                    echo "</details>"
                    echo
                fi
            done < <(LC_ALL=C sort -t$'\t' -k1,1n -k4,4 "$rows_file")
        fi
        echo "## Clean projects"
        echo
        echo "No high- or medium-risk indicators. Any low-risk informational matches are noted"
        echo "in parentheses and detailed in that project's \`per-repo/\` log (low-risk matches are"
        echo "typically legitimate framework patterns, not compromise)."
        echo
        local _printed_clean=0
        if [[ -s "$rows_file" ]]; then
            while IFS=$'\t' read -r sev emoji label name path h m l rc flog clog; do
                [[ "$sev" -eq 3 || "$sev" -eq 4 ]] || continue
                _printed_clean=1
                if [[ "$l" -gt 0 ]]; then
                    echo "- ✅ \`$name\` — clean ($l low-risk note(s); see [\`$clog\`]($clog))"
                else
                    echo "- ✅ \`$name\`"
                fi
            done < <(LC_ALL=C sort -t$'\t' -k4,4 "$rows_file")
        fi
        [[ "$_printed_clean" -eq 1 ]] || echo "_(none)_"
        if [[ -s "$skipped_file" ]]; then
            echo
            echo "## Skipped"
            echo
            while IFS=$'\t' read -r sname spath; do
                echo "- \`$sname\` — \`$spath\`"
                echo "  Skipped automatically: this is the Shai-Hulud detector's own repository — its"
                echo "  \`test-cases/\` directory and \`compromised-packages.txt\` contain intentional"
                echo "  malicious fixtures that would otherwise dominate the report. To scan it anyway,"
                echo "  run \`./shai-hulud-detector.sh .\` from inside it."
            done < "$skipped_file"
        fi
        # Hardening (a): list directories that `find` couldn't read during discovery.
        # These are NOT silent skips — a real audit should know which directories were
        # invisible to it. The scan exit code is unaffected; this is informational only.
        if [[ -n "$unreadable_file" && -s "$unreadable_file" ]]; then
            local _n_unread
            _n_unread="$(wc -l < "$unreadable_file" 2>/dev/null | tr -d ' ')"
            echo
            echo "## Unreadable directories ($_n_unread)"
            echo
            echo "These directories were encountered during discovery but could not be read by the"
            echo "scanning user (permission denied). They were skipped entirely — none of their"
            echo "contents were examined for compromised packages or attack indicators. If any of"
            echo "them might contain projects you intended to audit, re-run the scan with the"
            echo "appropriate read access (or as the directory owner)."
            echo
            while IFS= read -r _u; do
                [[ -n "$_u" ]] && echo "- \`$_u\`"
            done < "$unreadable_file"
        fi
        echo
        echo "## Re-running this scan"
        echo
        echo '```sh'
        echo "$self_script --bulk --bulk-depth $BULK_DEPTH $child_flags_str <parent-dir> [more-parent-dirs ...]"
        echo '```'
        echo
        echo "Bulk exit codes: \`1\` = at least one project HIGH RISK · \`2\` = at least one MEDIUM RISK ·"
        echo "\`3\` = at least one scan errored · \`0\` = all clean."
        echo
        echo "_Generated by \`shai-hulud-detector.sh --bulk\`._"
    } > "$report"
}

# Function: run_bulk_scan
# Purpose: --bulk implementation. For each parent directory, scan every immediate
#          (non-hidden) subdirectory by re-invoking this script, then write per-project
#          logs plus a single aggregate Markdown report.
# Args: $1 = paranoid_mode ("true"/"false")
#       $2 = output directory ("" => ./shai-hulud-bulk-report-<timestamp>)
#       $3.. = parent directories whose immediate subdirectories each get scanned
# Returns: 1 if any project HIGH RISK; else 2 if any MEDIUM; else 3 if any scan errored;
#          else 0. (Mirrors the single-scan convention, with 3 added for scan errors.)
run_bulk_scan() {
    local paranoid_mode="$1"; shift
    local out_dir="$1"; shift
    local roots=("$@")

    if [[ ${#roots[@]} -eq 0 ]]; then
        print_status "$RED" "Error: --bulk requires at least one parent directory to scan."
        usage
    fi

    # Absolute path to this script — re-invocation must work regardless of CWD.
    local self_script="$SCRIPT_DIR/$(basename "${BASH_SOURCE[0]}")"
    [[ -f "$self_script" ]] || self_script="${BASH_SOURCE[0]}"
    # Re-invoke through the *same* bash that is running us (we already passed the Bash 5
    # check), not via the #! line, so per-project scans don't fall back to an old /bin/bash.
    local self_bash="${BASH:-bash}"
    local self_repo=""
    [[ -d "$SCRIPT_DIR" ]] && self_repo="$(cd "$SCRIPT_DIR" 2>/dev/null && pwd || true)"

    # Flags propagated to every per-project scan.
    local child_flags=()
    [[ "$paranoid_mode" == "true" ]] && child_flags+=("--paranoid")
    [[ "$CHECK_SEMVER_RANGES" == "true" ]] && child_flags+=("--check-semver-ranges")
    [[ -n "$ECOSYSTEM_OVERRIDE" ]] && child_flags+=("--ecosystem" "$ECOSYSTEM_OVERRIDE")
    child_flags+=("--parallelism" "$PARALLELISM")
    case "$GREP_TOOL" in
        git-grep) child_flags+=("--use-git-grep") ;;
        ripgrep)  child_flags+=("--use-ripgrep")  ;;
        grep)     child_flags+=("--use-grep")     ;;
    esac

    # Hardening (b): resolve --bulk-output to an absolute path BEFORE discovery so
    # _bulk_discover can refuse to descend into it. The directory itself is created
    # later (only once we've confirmed there is work to do); resolution here just
    # gives us a stable path to compare candidates against.
    local _bulk_out_input="$out_dir"
    [[ -n "$_bulk_out_input" ]] || _bulk_out_input="shai-hulud-bulk-report-$(date +%Y%m%d-%H%M%S)"
    BULK_OUTPUT_ABS="$(_bulk_resolve_abs "$_bulk_out_input")"

    # Hardening (a): set up two accumulators so permission-denied directories
    # surfaced during discovery can be reported instead of silently dropped.
    # The .log file collects find's stderr (for cases where find itself can't
    # read a directory); the .log.cd file collects entries that are visible to
    # find but fail at our subsequent `cd`/readability check.
    BULK_UNREADABLE_LOG="$TEMP_DIR/bulk_unreadable.log"
    : > "$BULK_UNREADABLE_LOG"
    : > "$BULK_UNREADABLE_LOG.cd"

    # Discover scan targets under each --bulk parent. The parent itself is always treated
    # as a bucket: we look at its immediate children and let _bulk_discover() decide, per
    # child, whether to take it whole (a project / a monorepo / a plain folder) or descend
    # further (a sub-bucket like ~/dev/apps/). BULK_DEPTH caps how deep that descent goes.
    [[ "$BULK_LIST" == "true" ]] || print_status "$ORANGE" "Discovering projects under ${#roots[@]} root(s) (max depth ${BULK_DEPTH})..."
    local targets=()
    declare -A _seen=()
    local root child child_bn discovered tgt
    for root in "${roots[@]}"; do
        if [[ ! -d "$root" ]]; then
            print_status "$YELLOW" "⚠️  Skipping parent '$root' — not a directory."
            continue
        fi
        root="$(cd "$root" && pwd)"
        local _child_orig
        while IFS= read -r child; do
            [[ -d "$child" ]] || continue                       # follows symlinks; drops broken links
            child_bn="$(basename "$child")"
            [[ "$child_bn" == .* ]] && continue                 # hidden dirs
            [[ "$_BULK_NOISE_DIRS" == *" $child_bn "* ]] && continue
            # Hardening (a): record dirs we can't read/enter instead of silently dropping.
            if ! [[ -r "$child" && -x "$child" ]]; then
                [[ -n "$BULK_UNREADABLE_LOG" ]] && printf '%s\n' "$child" >> "$BULK_UNREADABLE_LOG.cd"
                continue
            fi
            _child_orig="$child"
            child="$(cd "$child" 2>/dev/null && pwd || true)"   # canonicalise; skip if unreadable
            if [[ -z "$child" || ! -d "$child" ]]; then
                [[ -n "$BULK_UNREADABLE_LOG" ]] && printf '%s\n' "$_child_orig" >> "$BULK_UNREADABLE_LOG.cd"
                continue
            fi
            # Hardening (b): skip the resolved output dir / anything inside it.
            _bulk_is_in_output_dir "$child" && continue
            discovered="$(_bulk_discover "$child" 1 "$BULK_DEPTH" || true)"   # one abs path per line; rc informational
            while IFS= read -r tgt; do
                [[ -n "$tgt" ]] || continue
                [[ -n "${_seen[$tgt]:-}" ]] && continue
                _seen["$tgt"]=1
                targets+=("$tgt")
            done <<< "$discovered"
        done < <(find "${root%/}/" -mindepth 1 -maxdepth 1 \( -type d -o -type l \) 2>>"$BULK_UNREADABLE_LOG" | LC_ALL=C sort)
    done

    # Hardening (a): collect the list of paths that find couldn't read so we can
    # surface them after the bulk run (and so --bulk-list can print them too).
    local -a unreadable_dirs=()
    local _u
    while IFS= read -r _u; do
        [[ -n "$_u" ]] && unreadable_dirs+=("$_u")
    done < <(_bulk_collect_unreadable "$BULK_UNREADABLE_LOG")

    if [[ ${#targets[@]} -eq 0 ]]; then
        print_status "$YELLOW" "No projects found under: ${roots[*]} — nothing to do."
        # Hardening (a): still warn if some directories were unreadable, since that
        # is exactly the kind of run where the user might wrongly conclude there's
        # nothing to scan when in fact projects existed behind locked permissions.
        if [[ ${#unreadable_dirs[@]} -gt 0 ]]; then
            print_status "$YELLOW" "⚠️  Skipped ${#unreadable_dirs[@]} director$([[ ${#unreadable_dirs[@]} -eq 1 ]] && echo "y" || echo "ies") during discovery (permission denied):"
            for _u in "${unreadable_dirs[@]}"; do
                print_status "$YELLOW" "   - $_u"
            done
            print_status "$YELLOW" "   Re-run with read access to include them, or skip this warning by running as the directory owner."
        fi
        exit 0
    fi

    # Stable, predictable ordering for the run and the report (independent of root order).
    local _sorted; _sorted="$(printf '%s\n' "${targets[@]}" | LC_ALL=C sort)"
    targets=()
    while IFS= read -r tgt; do [[ -n "$tgt" ]] && targets+=("$tgt"); done <<< "$_sorted"

    # --bulk-list: just report what would be scanned (after the same self-repo skip) and stop.
    # Hardening (a): if `find` couldn't read any directory during discovery, surface
    # those paths on stderr so the user sees what was missed before kicking off a
    # full bulk scan against the same tree.
    if [[ "$BULK_LIST" == "true" ]]; then
        for tgt in "${targets[@]}"; do
            [[ -n "$self_repo" && "$tgt" == "$self_repo" ]] && continue
            printf '%s\n' "$tgt"
        done
        if [[ ${#unreadable_dirs[@]} -gt 0 ]]; then
            printf '\nSkipped %d director%s during discovery (permission denied):\n' \
                "${#unreadable_dirs[@]}" "$([[ ${#unreadable_dirs[@]} -eq 1 ]] && echo "y" || echo "ies")" >&2
            for _u in "${unreadable_dirs[@]}"; do
                printf '  - %s\n' "$_u" >&2
            done
        fi
        exit 0
    fi

    # Now that we know there is work to do, create the output directory.
    [[ -n "$out_dir" ]] || out_dir="shai-hulud-bulk-report-$(date +%Y%m%d-%H%M%S)"
    # Resolve to an absolute path for error messages (the default is CWD-relative).
    local _out_abs="$out_dir"
    [[ "$_out_abs" == /* ]] || _out_abs="$PWD/$_out_abs"
    if ! mkdir -p "$out_dir" 2>/dev/null; then
        print_status "$RED" "Error: cannot create bulk output directory: $_out_abs"
        exit 1
    fi
    out_dir="$(cd "$out_dir" 2>/dev/null && pwd)" || {
        print_status "$RED" "Error: bulk output directory is not accessible: $_out_abs"
        exit 1
    }
    local per_repo_dir="$out_dir/per-repo"
    mkdir -p "$per_repo_dir"
    local report="$out_dir/aggregate-report.md"

    # Pretty-printed roots for the report header.
    local resolved_roots="" r
    for r in "${roots[@]}"; do
        [[ -d "$r" ]] || continue
        resolved_roots+="${resolved_roots:+, }$(cd "$r" && pwd)"
    done

    print_status "$GREEN" "Bulk scan: ${#targets[@]} project director$([[ ${#targets[@]} -eq 1 ]] && echo "y" || echo "ies") to process."
    print_status "$BLUE"  "Roots:             $resolved_roots"
    print_status "$BLUE"  "Per-project flags: ${child_flags[*]}"
    print_status "$BLUE"  "Output directory:  $out_dir"
    echo

    local rows_file="$TEMP_DIR/bulk_rows.tsv"
    local skipped_file="$TEMP_DIR/bulk_skipped.tsv"
    local raw_tmp="$TEMP_DIR/bulk_console_raw.txt"
    : > "$rows_file"
    : > "$skipped_file"

    local n_total=0 n_high=0 n_error=0 n_medium=0 n_low=0 n_clean=0 n_skipped=0
    local idx=0 t name repo_log console_log rc h m l sev emoji label color

    for t in "${targets[@]}"; do
        idx=$((idx + 1))
        name="$(basename "$t")"

        # The detector's own repo is full of intentional malicious fixtures — skip it.
        if [[ -n "$self_repo" && "$t" == "$self_repo" ]]; then
            printf '%b[%2d/%d]%b %bSKIP%b  %s — detector self-repo (intentional test fixtures)\n' \
                "$BLUE" "$idx" "${#targets[@]}" "$NC" "$YELLOW" "$NC" "$name"
            n_skipped=$((n_skipped + 1))
            printf '%s\t%s\n' "$name" "$t" >> "$skipped_file"
            continue
        fi

        repo_log="$per_repo_dir/$name.findings.log"
        console_log="$per_repo_dir/$name.console.txt"
        if [[ -e "$repo_log" || -e "$console_log" ]]; then
            repo_log="$per_repo_dir/${idx}-$name.findings.log"
            console_log="$per_repo_dir/${idx}-$name.console.txt"
        fi

        printf '%b[%2d/%d]%b SCAN  %s ... ' "$BLUE" "$idx" "${#targets[@]}" "$NC" "$name"

        rc=0
        "$self_bash" "$self_script" "${child_flags[@]}" --save-log "$repo_log" "$t" > "$raw_tmp" 2>&1 || rc=$?
        # Strip ANSI colour codes so the saved console log is plain text.
        # In plain mode, the icons go too, using the same filter as the console.
        if [[ "$PLAIN_OUTPUT" == "true" ]]; then
            plain_output_filter < "$raw_tmp" > "$console_log" 2>/dev/null || cp "$raw_tmp" "$console_log" 2>/dev/null || true
        else
            sed $'s/\x1b[^m]*m//g' "$raw_tmp" > "$console_log" 2>/dev/null || cp "$raw_tmp" "$console_log" 2>/dev/null || true
        fi

        h=$(_bulk_count_section "$repo_log" "HIGH")
        m=$(_bulk_count_section "$repo_log" "MEDIUM")
        l=$(_bulk_count_section "$repo_log" "LOW")
        n_total=$((n_total + 1))

        if [[ -f "$repo_log" ]] && grep -q "SHAI-HULUD.*REPORT" "$console_log" 2>/dev/null; then
            case "$rc" in
                1) sev=0; emoji="🔴"; label="HIGH RISK";   color="$RED";    n_high=$((n_high + 1)) ;;
                2) sev=2; emoji="🟡"; label="MEDIUM RISK"; color="$YELLOW"; n_medium=$((n_medium + 1)) ;;
                0) if [[ "$l" -gt 0 ]]; then
                       sev=3; emoji="ℹ️"; label="clean (low-risk notes)"; color="$BLUE"; n_low=$((n_low + 1))
                   else
                       sev=4; emoji="✅"; label="clean"; color="$GREEN"; n_clean=$((n_clean + 1))
                   fi ;;
                *) sev=1; emoji="⚠️"; label="completed, exit $rc"; color="$YELLOW"; n_error=$((n_error + 1)) ;;
            esac
        else
            sev=1; emoji="⚠️"; label="SCAN ERROR (exit $rc)"; color="$RED"; n_error=$((n_error + 1))
        fi

        printf '%b%s %s%b  (H:%s M:%s L:%s)\n' "$color" "$emoji" "$label" "$NC" "$h" "$m" "$l"

        printf '%d\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
            "$sev" "$emoji" "$label" "$name" "$t" "$h" "$m" "$l" "$rc" \
            "per-repo/$(basename "$repo_log")" "per-repo/$(basename "$console_log")" >> "$rows_file"
    done

    # Hardening (a): persist the unreadable directories to a file the report writer
    # can include in the aggregate Markdown.
    local unreadable_file="$TEMP_DIR/bulk_unreadable_dirs.txt"
    : > "$unreadable_file"
    if [[ ${#unreadable_dirs[@]} -gt 0 ]]; then
        for _u in "${unreadable_dirs[@]}"; do
            printf '%s\n' "$_u" >> "$unreadable_file"
        done
    fi

    echo
    print_status "$GREEN" "All scans complete — writing aggregate report..."
    _bulk_write_report "$report" "$rows_file" "$skipped_file" "$unreadable_file" "$resolved_roots" "$paranoid_mode" "$self_script" \
        "$n_total" "$n_high" "$n_error" "$n_medium" "$n_low" "$n_clean" "$n_skipped" "${child_flags[@]}"
    # Plain mode covers the aggregate report too. Every icon in it sits before a text
    # label, so removing the icons loses no information.
    if [[ "$PLAIN_OUTPUT" == "true" && -f "$report" ]]; then
        plain_output_filter < "$report" > "$report.plain" && mv "$report.plain" "$report" || rm -f "$report.plain"
    fi

    echo
    print_status "$BLUE"  "============================================================"
    print_status "$BLUE"  "  BULK SCAN SUMMARY"
    print_status "$BLUE"  "============================================================"
    print_status "$BLUE"  "  Scanned: $n_total      Skipped: $n_skipped"
    if [[ "$n_high"   -gt 0 ]]; then print_status "$RED"    "  🔴 HIGH RISK ............. $n_high";   else print_status "$GREEN" "  🔴 HIGH RISK ............. 0"; fi
    if [[ "$n_error"  -gt 0 ]]; then print_status "$YELLOW" "  ⚠️  Scan errors .......... $n_error"; else print_status "$GREEN" "  ⚠️  Scan errors .......... 0"; fi
    if [[ "$n_medium" -gt 0 ]]; then print_status "$YELLOW" "  🟡 MEDIUM RISK ........... $n_medium"; else print_status "$GREEN" "  🟡 MEDIUM RISK ........... 0"; fi
    print_status "$BLUE"  "  ℹ️  Clean (low-risk notes) $n_low"
    print_status "$GREEN" "  ✅ Clean ................. $n_clean"
    # Hardening (a): tell the user how many directories were unreadable during
    # discovery (and therefore not scanned). The full list is in the aggregate report.
    if [[ ${#unreadable_dirs[@]} -gt 0 ]]; then
        print_status "$YELLOW" "  ⚠️  Unreadable (permission denied): ${#unreadable_dirs[@]}"
        for _u in "${unreadable_dirs[@]}"; do
            print_status "$YELLOW" "        - $_u"
        done
        print_status "$YELLOW" "     Listed under \"Unreadable directories\" in the aggregate report."
    fi
    print_status "$BLUE"  "============================================================"
    print_status "$GREEN" "  📄 Aggregate report: $report"
    print_status "$BLUE"  "  📁 Per-project logs: $per_repo_dir/"
    print_status "$BLUE"  "============================================================"
    echo

    if   [[ "$n_high"   -gt 0 ]]; then return 1
    elif [[ "$n_medium" -gt 0 ]]; then return 2
    elif [[ "$n_error"  -gt 0 ]]; then return 3
    else return 0
    fi
}

# Function: main
# Purpose: Main entry point - parse arguments, load data, run all checks, generate report
# Args: Command line arguments (--paranoid, --help, --parallelism N, directory_path)
# Modifies: All global arrays via detection functions
# Returns: Exit code 0 for clean, 1 for high-risk findings, 2 for medium-risk findings
main() {
    local paranoid_mode=false
    local check_host=false
    local scan_dir=""
    local save_log=""
    local json_out=""

    # Load compromised packages from external file
    load_compromised_packages

    # Create temporary directory for file-based findings storage
    create_temp_dir

    # Set up signal handling for clean termination of background processes
    trap 'cleanup_and_exit' INT TERM

    # Parse arguments
    while [[ $# -gt 0 ]]; do
        case $1 in
            --paranoid)
                paranoid_mode=true
                ;;
            --check-host)
                check_host=true
                ;;
            --ecosystem)
                if [[ -z "$2" || "$2" == -* ]]; then
                    echo "${RED}error: --ecosystem requires a value (npm, pypi, all, or comma-separated list)${NC}" >&2
                    usage
                fi
                ECOSYSTEM_OVERRIDE="$2"
                shift
                ;;
            --ecosystem=*)
                ECOSYSTEM_OVERRIDE="${1#--ecosystem=}"
                if [[ -z "$ECOSYSTEM_OVERRIDE" ]]; then
                    echo "${RED}error: --ecosystem= requires a value${NC}" >&2
                    usage
                fi
                ;;
            --check-semver-ranges)
                CHECK_SEMVER_RANGES=true
                ;;
            --plain)
                # Handled at startup: the script has already re-run itself through
                # plain_output_filter by the time arguments are parsed here.
                ;;
            --help|-h)
                usage
                ;;
            --parallelism)
                re='^[0-9]+$'
                if ! [[ $2 =~ $re ]] ; then
                    echo "${RED}error: Not a number${NC}" >&2;
                    usage
                fi
                PARALLELISM=$2
                shift
                ;;
            --save-log)
                if [[ -z "$2" || "$2" == -* ]]; then
                    echo "${RED}error: --save-log requires a file path${NC}" >&2;
                    usage
                fi
                save_log="$2"
                shift
                ;;
            --json)
                if [[ -z "$2" || "$2" == -* ]]; then
                    echo "${RED}error: --json requires a file path${NC}" >&2;
                    usage
                fi
                if ! command -v jq >/dev/null 2>&1; then
                    echo "${RED}error: --json requires 'jq' to be installed (the default text output has no such dependency)${NC}" >&2
                    exit 1
                fi
                json_out="$2"
                shift
                ;;
            --bulk)
                BULK_MODE=true
                ;;
            --bulk-depth)
                re='^[1-9][0-9]*$'
                if ! [[ $2 =~ $re ]]; then
                    echo "${RED}error: --bulk-depth requires a positive integer${NC}" >&2
                    usage
                fi
                BULK_DEPTH=$2
                shift
                ;;
            --bulk-depth=*)
                BULK_DEPTH="${1#--bulk-depth=}"
                if ! [[ $BULK_DEPTH =~ ^[1-9][0-9]*$ ]]; then
                    echo "${RED}error: --bulk-depth= requires a positive integer${NC}" >&2
                    usage
                fi
                ;;
            --bulk-list)
                BULK_LIST=true
                ;;
            --bulk-output)
                if [[ -z "$2" || "$2" == -* ]]; then
                    echo "${RED}error: --bulk-output requires a directory path${NC}" >&2;
                    usage
                fi
                BULK_OUTPUT="$2"
                shift
                ;;
            --bulk-output=*)
                BULK_OUTPUT="${1#--bulk-output=}"
                if [[ -z "$BULK_OUTPUT" ]]; then
                    echo "${RED}error: --bulk-output= requires a directory path${NC}" >&2
                    usage
                fi
                ;;
            --use-git-grep)
                if [[ "$HAS_GIT_GREP" != "true" ]]; then
                    echo "${RED}Error: --use-git-grep specified but git is not installed${NC}" >&2
                    exit 1
                fi
                GREP_TOOL="git-grep"
                ;;
            --use-ripgrep)
                if [[ "$HAS_RIPGREP" != "true" ]]; then
                    echo "${RED}Error: --use-ripgrep specified but ripgrep (rg) is not installed${NC}" >&2
                    exit 1
                fi
                GREP_TOOL="ripgrep"
                ;;
            --use-grep)
                GREP_TOOL="grep"
                ;;
            -*)
                echo "Unknown option: $1"
                usage
                ;;
            *)
                if [[ -z "$scan_dir" ]]; then
                    scan_dir="$1"
                    BULK_ROOTS+=("$1")
                elif [[ "$BULK_MODE" == "true" ]]; then
                    # In --bulk mode every positional argument is another parent directory.
                    BULK_ROOTS+=("$1")
                else
                    echo "Too many arguments"
                    usage
                fi
                ;;
        esac
        shift
    done

    if [[ -z "$scan_dir" ]]; then
        usage
    fi

    # --bulk: enumerate each parent directory's immediate subdirectories, scan each as
    # its own project, and write an aggregate report. run_bulk_scan re-invokes this
    # script once per subdirectory so every per-repo scan gets a clean state.
    if [[ "$BULK_MODE" == "true" ]]; then
        run_bulk_scan "$paranoid_mode" "$BULK_OUTPUT" "${BULK_ROOTS[@]}"
        exit $?
    fi

    if [[ ! -d "$scan_dir" ]]; then
        print_status "$RED" "Error: Directory '$scan_dir' does not exist."
        exit 1
    fi

    # Convert to an absolute path, keeping it LOGICAL (default `pwd`, not `pwd -P`) so
    # every report, --save-log and --json path is the path the user actually passed.
    #
    # The symlink hazard is handled at the `find` calls instead: `find` does not descend
    # a start path that is itself a symlink, so scanning `/work` (a symlink to
    # /Volumes/Work) collected ZERO files and reported "No indicators of Shai-Hulud
    # compromise detected" — a clean bill of health for a tree that was never opened.
    # A TRAILING SLASH makes find resolve the link while still printing the path as
    # given, so the collectors below use "${scan_dir%/}/" and paths stay logical.
    #
    # Symlinked scan roots are ordinary: /work -> /Volumes/Work, /opt/<x> -> elsewhere,
    # macOS /tmp -> /private/tmp, and any bind-mount-style layout.
    if ! scan_dir=$(cd "$scan_dir" && pwd); then
        print_status "$RED" "Error: Unable to access directory '$scan_dir' or convert to absolute path."
        exit 1
    fi

    # Anchor the fast_grep_* helpers at the resolved scan root. Must happen before
    # select_grep_tool so the git-grep probe and every later search share one base.
    set_grep_base "$scan_dir"

    # Select grep tool (auto-detect or use flag override)
    select_grep_tool

    # Initialize timing
    SCAN_START_TIME=$(date +%s%N 2>/dev/null || echo "$(date +%s)000000000")

    print_status "$GREEN" "Starting Shai-Hulud detection scan..."
    if [[ "$paranoid_mode" == "true" ]]; then
        print_status "$BLUE" "Scanning directory: $scan_dir (with paranoid mode enabled)"
    else
        print_status "$BLUE" "Scanning directory: $scan_dir"
    fi
    echo

    # Collect all files in a single pass for performance optimization
    print_status "$ORANGE" "[Stage 1/6] Collecting file inventory for analysis"
    collect_all_files "$scan_dir"

    # Show summary of collected files
    local total_files=$(wc -l < "$TEMP_DIR/all_files_raw.txt" 2>/dev/null || echo "0")
    print_stage_complete "File collection ($total_files files)"

    # Auto-detect (or honor override of) active ecosystems for ecosystem-specific checks.
    # npm checks always run; ecosystem detection only gates additive checks like PyPI.
    detect_ecosystems
    ecosystem_banner

    # Run core Shai-Hulud detection checks (sequential for reliability).
    # Ecosystem-specific checks are dispatched via the ECOSYSTEM_CHECK_FUNCTIONS
    # table so adding a new ecosystem requires zero changes in main(). Auto-detect
    # mode always activates "npm" when any package.json / npm lockfile exists in
    # the tree, preserving the prior CI/CD contract for bare invocations.
    # Explicit --ecosystem=<list> respects the user's choice. Content-pattern
    # checks below (workflows, hashes, postinstall hooks, mini-shai-hulud, axios,
    # sandworm, etc.) always run regardless of ecosystem - they target attack
    # artifacts, not packages.
    print_status "$ORANGE" "[Stage 2/6] Core detection (workflows, hashes, packages, hooks)"
    check_workflow_files "$scan_dir"
    check_file_hashes "$scan_dir"
    local _eco _fn
    for _eco in "${ACTIVE_ECOSYSTEMS[@]}"; do
        # ${!arr[@]} -> keys; -v test on the assoc array
        if [[ -v ECOSYSTEM_CHECK_FUNCTIONS[$_eco] ]]; then
            for _fn in ${ECOSYSTEM_CHECK_FUNCTIONS[$_eco]}; do
                "$_fn" "$scan_dir"
            done
        fi
    done
    check_postinstall_hooks "$scan_dir"
    print_stage_complete "Core detection"

    # Content analysis
    print_status "$ORANGE" "[Stage 3/6] Content analysis (patterns, crypto, trufflehog, git)"
    check_content "$scan_dir"
    check_crypto_theft_patterns "$scan_dir"
    check_trufflehog_activity "$scan_dir"
    check_git_branches "$scan_dir"
    print_stage_complete "Content analysis"

    # Repository analysis
    print_status "$ORANGE" "[Stage 4/6] Repository analysis (repos, integrity, bun, workflows)"
    check_shai_hulud_repos "$scan_dir"
    check_package_integrity "$scan_dir"
    check_bun_attack_files "$scan_dir"
    check_new_workflow_patterns "$scan_dir"
    print_stage_complete "Repository analysis"

    # Advanced pattern detection
    print_status "$ORANGE" "[Stage 5/6] Advanced detection (discussions, sandworm, axios, mini-shai-hulud, megalodon, web3-mcp, trapdoor, laravel-lang, node-ipc, bitwarden, nx-console, ai-droppers, runners, destructive)"
    check_discussion_workflows "$scan_dir"
    check_sandworm_mode_workflows "$scan_dir"
    check_axios_attack_indicators "$scan_dir"
    check_mini_shai_hulud_indicators "$scan_dir" "$check_host"
    check_megalodon_indicators "$scan_dir"
    check_web3_mcp_indicators "$scan_dir"
    check_polymarket_indicators "$scan_dir"
    check_sl4x0_indicators "$scan_dir"
    check_art_template_indicators "$scan_dir"
    check_durabletask_indicators "$scan_dir"
    check_hades_miasma_indicators "$scan_dir"
    check_easy_day_js_indicators "$scan_dir"
    check_oct_2026_indicators "$scan_dir" "$check_host"
    check_nov_2026_indicators "$scan_dir" "$check_host"
    check_keyv_indicators "$scan_dir"
    check_trapdoor_indicators "$scan_dir"
    check_laravel_lang_indicators "$scan_dir"
    check_node_ipc_indicators "$scan_dir"
    check_bitwarden_indicators "$scan_dir"
    check_nx_console_indicators "$scan_dir" "$check_host"
    check_ai_assistant_dropper "$scan_dir" "$check_host"
    check_github_runners "$scan_dir"
    check_destructive_patterns "$scan_dir"
    check_preinstall_bun_patterns "$scan_dir"
    print_stage_complete "Advanced detection"

    # Final checks
    print_status "$ORANGE" "[Stage 6/6] Final checks (actions runner, malicious repo descriptions)"
    check_github_actions_runner "$scan_dir"
    check_malicious_repo_descriptions "$scan_dir"
    print_stage_complete "Final checks"

    # Run additional security checks only in paranoid mode
    if [[ "$paranoid_mode" == "true" ]]; then
        print_status "$BLUE" "[Paranoid] Running extra security checks..."
        check_typosquatting "$scan_dir"
        check_network_exfiltration "$scan_dir"
        print_stage_complete "Paranoid mode checks"
    fi

    # Generate report
    print_status "$BLUE" "Generating report..."
    generate_report "$paranoid_mode"

    # Write log file if requested
    if [[ -n "$save_log" ]]; then
        write_log_file "$save_log"
    fi

    # Write JSON report if requested
    if [[ -n "$json_out" ]]; then
        write_json_file "$json_out" "$scan_dir"
    fi

    print_stage_complete "Total scan time"

    # Return appropriate exit code based on findings
    if [[ $high_risk -gt 0 ]]; then
        exit 1  # High risk findings detected
    elif [[ $medium_risk -gt 0 ]]; then
        exit 2  # Medium risk findings detected
    else
        exit 0  # Clean - no significant findings
    fi
}

# Run main function with all arguments
main "$@"
