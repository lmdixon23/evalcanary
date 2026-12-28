# ReplayDocket 0.2.1

Two fixes make frozen evaluator comparisons easier to verify. Neither changes
trial counts, thresholds, policy outcomes, or exit codes.

- **A contract could not run, and the validator rejected the report.**
  A missing evaluator trial can produce `NOT_COMPARABLE` with contract status
  `NOT_EVALUATED`. The v1 report schema now accepts that status. If you cache
  the schema, refresh it from `replaydocket schema report` even if you key
  the cache by URN. Revalidate the original report without editing it.
- **A rule counted new statuses but left its case list empty.**
  `new_status_count` now identifies each contributing case once, in sorted
  order. Two newly abstaining trials in one case still count as two. Incomplete
  pairing still yields a missing result. To recover IDs for old counts, rerun
  the same input and contract into a fresh directory. Keep each report with
  its own queue because corrected evidence changes their identities.

Use Python 3.11 through 3.14. Verify the wheel against the supplied
`SHA256SUMS.txt`, then run these commands in a fresh, active environment
from the directory containing the wheel.

```console
python -m pip install --no-deps ./replaydocket-0.2.1-py3-none-any.whl
python -m pip check
replaydocket --version
python -m evalcanary schema report
```

Expect `ReplayDocket 0.2.1` and `NOT_EVALUATED` among the contract statuses.
The `evalcanary` import and CLI alias, assurance-engine identifier, and schema
URNs remain stable. When replacing the historical `evalcanary` distribution,
uninstall it first. It shares import files with `replaydocket`.

ReplayDocket documents where evaluators disagree. Deciding which judgment
is correct still requires a reference or human review.
