# Peer pull request checklist

## One pull request per order

Each order (an id such as `ASY-123`, or an `eric-req-…` request id) gets exactly one open pull
request. The `one-pr-per-order` check runs in CI on every pull request (opened, reopened, edited,
pushed to) and fails when another open PR already carries the same id in its branch name, title or
body. The PR itself is never compared with itself, and a PR with no order id passes.

If the check fails:

1. Push your changes to the existing PR's branch (the failure names it).
2. Close the new PR.

To re-run the check locally: `PR_LIST_FILE=<listing.json> scripts/pr-order-guard.sh <number> <branch> <title>`,
or without `PR_LIST_FILE` to read the live open PRs through `gh`.
