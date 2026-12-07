#!/usr/bin/env bash
# pr-order-guard.sh — fail when another open pull request carries the same order id.
#
# Inputs (arguments or environment; arguments win):
#   $1 PR_NUMBER   $2 PR_HEAD_REF   $3 PR_TITLE
#   PR_LIST_FILE   JSON listing of open PRs (number, title, headRefName); when unset the live
#                  listing is read with `gh pr list`.
#   ORDER_ID_PREFIXES  space-separated order-id prefixes, default "asy" (matches ASY-123).
#
# Order ids are `<prefix>-<digits>` and full `eric-req-<token>[-<token>...]` request ids, matched
# case-insensitively as whole tokens (ASY-09 never matches ASY-099, eric-req-886 never matches
# eric-req-886-rebound-bracket). Ids come from the PR's head branch and title; they are compared
# against the branch and title of every OTHER open PR — never its body, where other orders are
# routinely mentioned (follow-ups, supersedes) without that PR owning them. Exit 1 names the clash.
set -euo pipefail

pr_number="${1:-${PR_NUMBER:-}}"
head_ref="${2:-${PR_HEAD_REF:-}}"
title="${3:-${PR_TITLE:-}}"
prefixes="${ORDER_ID_PREFIXES:-asy}"

if [ -z "$pr_number" ]; then
  echo "pr-order-guard: PR number required" >&2
  exit 2
fi

if [ -n "${PR_LIST_FILE:-}" ]; then
  listing="$(cat "$PR_LIST_FILE")"
else
  listing="$(gh pr list --state open --limit 500 --json number,title,headRefName)"
fi

alt="$(printf '%s' "$prefixes" | tr -s ' ,' '||' | tr 'A-Z' 'a-z')"
re="(?<![a-z0-9])(?:(?:${alt})-[0-9]+|eric-req-[a-z0-9]+(?:-[a-z0-9]+)*)(?![a-z0-9])"

own_ids="$(jq -rn --arg re "$re" --arg a "$head_ref" --arg b "$title" \
  '[($a, $b) | ascii_downcase | match($re; "g").string] | unique | .[]')"

if [ -z "$own_ids" ]; then
  echo "pr-order-guard: no order id in branch or title of #$pr_number; nothing to check."
  exit 0
fi

clashes="$(jq -r --arg re "$re" --arg self "$pr_number" --argjson ids \
  "$(printf '%s\n' "$own_ids" | jq -R . | jq -s .)" '
  .[] | select((.number | tostring) != $self)
  | . as $pr
  | ([($pr.headRefName // ""), ($pr.title // "")]
      | map(ascii_downcase | [match($re; "g").string]) | add | unique) as $theirs
  | ($ids - ($ids - $theirs)) as $shared
  | select($shared | length > 0)
  | "#\($pr.number) (\($pr.headRefName)) already carries \($shared | join(", "))"' <<<"$listing")"

if [ -n "$clashes" ]; then
  echo "pr-order-guard: #$pr_number duplicates an order that already has an open PR:" >&2
  printf '  %s\n' "$clashes" >&2
  echo "Push your changes to the existing PR's branch and close this PR (docs/peer-pr-checklist.md)." >&2
  exit 1
fi
echo "pr-order-guard: no other open PR carries $(printf '%s' "$own_ids" | paste -sd, -)."
