#!/usr/bin/env bash
# Role-attack suite (WP 2.3). The checks live in attack.mjs so they run the same on Windows,
# macOS and Linux; this wrapper keeps the name the plan and the runbook use.
#   ./scripts/attack.sh [base-url]
exec node "$(dirname "$0")/attack.mjs" "$@"
