# GitHub CI setup

The workflows here run on pull requests targeting `main` and on every push to `main`. I've added them to this worktree, but they haven't passed on GitHub and aren't required by a ruleset yet.

## What the workflows check

- Affected-area reporting always selects the full suite. It never skips required coverage.
- Ruff applies safe fixes and formatting in the disposable checkout, shows the diff, and fails if anything changed. It never commits or pushes.
- Six OS/architecture lanes run the complete pytest suite with exact Python and skip accounting.
- Separate jobs cover security, bug checks, dependency review, and signed Brave checksum verification.
- Seventeen lanes run real Chrome, Edge, or Brave probes. Edge Linux ARM64 has a separate upstream-availability report and is not counted as a browser pass.
- `All Required Checks` rejects failed, cancelled, skipped, missing, or malformed job results.

GitHub's managed CodeQL default setup is already active for the repository. I still need to verify its exact check name and behaviour on same-repository PRs, fork PRs, and Main pushes. Don't add a duplicate advanced CodeQL workflow just to fill that gap.

## Enable protection after a successful test PR

You need a real test PR before changing the required rules. Use these steps after it passes:

1. Push this work to a test branch and open a pull request targeting `main`. Wait for the workflows and inspect their actual results and sanitised summaries.
2. Confirm that all six core lanes and all 17 browser lanes ran. Check the Edge Linux ARM64 report separately; it is not a browser pass.
3. Note the exact displayed names for `All Required Checks`, `Dependency Review`, and the managed CodeQL result. Don't require every matrix child individually.
4. In **Settings → Rules → Rulesets**, edit the Main ruleset to require a pull request before merging and require branches to be up to date. Require `All Required Checks` and `Dependency Review` first.
5. Add the managed CodeQL check only after its displayed name and PR/fork/Main coverage are verified. If a required CodeQL result never appears, keep it out of the required list and review the repository's managed setup instead of adding a duplicate blindly.
6. Block force pushes and branch deletion. You don't need a self-approval requirement for the sole maintainer.
7. Enable secret scanning and secret push protection in the repository's security settings. Push protection can stop supported secrets before they land; a later scan cannot do that.
8. Open another test PR to confirm that a failing check blocks merging and a passing one allows it. Keep the full Main push workflow as post-merge verification, not as the control that prevented the merge.

GitHub documents required checks in its [ruleset guidance](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/available-rules-for-rulesets#require-status-checks-to-pass-before-merging) and explains skipped/pending checks in its [troubleshooting guidance](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/troubleshooting-rules#troubleshooting-required-status-checks).

## Maintenance limits

I use full commit SHAs for actions. Review a new release and verify its commit before changing a pin. uv remains at the approved `0.11.13` pin; I don't adopt a newer release automatically.

Chrome and Edge versions are rolling compatibility inputs. Brave installs use the pinned `v1.101.63` release, signed checksum sidecars, and native publisher checks. Revisit these pins through a reviewed change, not a silent update.

If Microsoft publishes a non-empty Edge Linux ARM64 package index, the availability job fails for review. Don't mark that combination unavailable or passed without checking the new upstream evidence.

Browser success is compatibility evidence, not an automatic support claim. The workflows don't upload raw JUnit, browser profiles, CDP traces, crash dumps, environment dumps, or probe stdout/stderr.

See `tests/README.md` for the rule that adds and updates tests with each feature.
