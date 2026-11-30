#!/usr/bin/env bash
# Enforce the 2026-11-30 branch policy: main is hardening/fixes only and must
# not contain the ARC-only SRD-DYN research module or its docs.
set -euo pipefail

branch="$(git rev-parse --abbrev-ref HEAD 2>/dev/null || true)"
case "$branch" in
  main)
    bad="$(git ls-files \
      'internal/srddyn/*' \
      'docs/1-current/whitepapers/SRD-DYN.md' \
      'docs/2-experiments/SRD_DYN_TOPOLOGY_VALIDATION_*' 2>/dev/null || true)"
    if [ -n "$bad" ]; then
      echo "BRANCH_POLICY_VIOLATION: SRD-DYN is ARC-only; found on main:" >&2
      echo "$bad" >&2
      exit 1
    fi
    echo "BRANCH_POLICY_OK: main contains no SRD-DYN files"
    ;;
  ASSCOR-Research-Core)
    echo "BRANCH_POLICY_OK: ARC may contain SRD-DYN (feature branch)"
    ;;
  *)
    echo "BRANCH_POLICY_SKIP: branch '$branch' is not main/ARC" >&2
    ;;
esac
