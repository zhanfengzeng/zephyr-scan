#!/usr/bin/env bash
#
# Link each agent's skills directory to the shared .skills/ folder.
#
# .skills/ is the single source of truth. Every agent (.claude, .cursor,
# .workbuddy, .agents) reads from it through a link, so a skill added once is
# visible to all of them.
#
# Usage:
#   ./scripts/setup-skills.sh
#
# Idempotent — safe to re-run. Run this once after a fresh clone.

set -euo pipefail

# Resolve the repo root from this script's location.
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
SKILLS_DIR="${REPO_ROOT}/.skills"

AGENTS=(.agents .claude .cursor .workbuddy)

if [ ! -d "${SKILLS_DIR}" ]; then
    echo "error: ${SKILLS_DIR} does not exist" >&2
    exit 1
fi

cd "${REPO_ROOT}"

link_count=0
for agent in "${AGENTS[@]}"; do
    target="${REPO_ROOT}/${agent}/skills"

    mkdir -p "${REPO_ROOT}/${agent}"

    # Remove any existing link or directory so we start clean.
    if [ -L "${target}" ] || [ -e "${target}" ]; then
        rm -rf "${target}"
    fi

    case "$(uname -s)" in
        MINGW*|MSYS*|CYGWIN*)
            # Windows: directory junctions work without administrator rights.
            # `ln -s` does not — it silently creates a copy.
            if cmd //c "mklink /J ${agent}\\skills .skills" >/dev/null 2>&1; then
                echo "  ${agent}/skills -> .skills (junction)"
                link_count=$((link_count + 1))
            else
                echo "  ${agent}/skills -> FAILED" >&2
            fi
            ;;
        *)
            # Unix: a relative symlink keeps the repo relocatable.
            if ln -s "../.skills" "${target}" 2>/dev/null; then
                echo "  ${agent}/skills -> .skills (symlink)"
                link_count=$((link_count + 1))
            else
                echo "  ${agent}/skills -> FAILED" >&2
            fi
            ;;
    esac
done

echo
echo "linked ${link_count}/${#AGENTS[@]} agent directories"

if [ "${link_count}" -ne "${#AGENTS[@]}" ]; then
    echo "error: some links failed" >&2
    exit 1
fi

echo
echo "skills available:"
ls -1 "${SKILLS_DIR}" | sed 's/^/  /'
