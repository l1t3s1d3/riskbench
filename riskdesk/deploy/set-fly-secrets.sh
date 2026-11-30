#!/usr/bin/env bash
# Push the key/values from a local env file into Fly.io's secret store.
#
# Usage:
#   deploy/set-fly-secrets.sh .env.production
#
# The file format is the usual KEY=value, one per line. Blank lines and
# lines starting with '#' are skipped. Values with spaces / special
# characters should be wrapped in single or double quotes -- we strip
# them before handing the value to `fly secrets set`.
#
# This batches every key into a single `fly secrets set` call so Fly
# only restarts the machine once. Rerun whenever you rotate a key.
set -euo pipefail

ENV_FILE="${1:-.env.production}"

if [[ ! -f "$ENV_FILE" ]]; then
  echo "Error: $ENV_FILE not found." >&2
  echo "Copy riskdesk/.env.production.example to .env.production (at the repo" >&2
  echo "root, next to fly.toml), fill in the secrets, and rerun this script." >&2
  exit 1
fi

if ! command -v fly >/dev/null 2>&1; then
  echo "Error: the 'fly' CLI is not installed." >&2
  echo "Install it from https://fly.io/docs/flyctl/install/ and run 'fly auth login' first." >&2
  exit 1
fi

args=()
loaded=0
while IFS= read -r raw || [[ -n "$raw" ]]; do
  line="${raw%%$'\r'}"                            # strip CR
  trimmed="$(echo -n "$line" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')"
  [[ -z "$trimmed" ]] && continue
  [[ "$trimmed" == \#* ]] && continue
  key="${trimmed%%=*}"
  value="${trimmed#*=}"
  # Strip surrounding single or double quotes if present.
  if [[ "$value" == \"*\" ]] || [[ "$value" == \'*\' ]]; then
    value="${value:1:-1}"
  fi
  [[ -z "$key" ]] && continue
  args+=("$key=$value")
  loaded=$((loaded + 1))
done < "$ENV_FILE"

if [[ "$loaded" -eq 0 ]]; then
  echo "No secrets found in $ENV_FILE. Nothing to upload." >&2
  exit 1
fi

echo "Uploading $loaded secret(s) from $ENV_FILE ..."
fly secrets set "${args[@]}"
echo "Done. Fly will roll the machine so the new values take effect."
