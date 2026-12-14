# Test maintenance

When you add a feature, you need tests for its behaviour and for the ways it can fail. I keep the current suites here:

- `tests/contracts`: shared models and canonical JSON. It also checks schemas and examples at contract boundaries.
- `tests/platform-security`: local transport, sessions, paths, resource limits, and browser helpers.
- `tests/ci`: affected-area reporting, required gates, workflow structure, skip accounting, and browser evidence.

Right now, `tests/ci` has 174 tests and `tests/contracts` has 301. `tests/platform-security` has 642 cases, including the two privilege skips.

The simulation engine is not built yet. When you add it, test deterministic random seeds and population boundaries. Cover event order and state transitions. Check pause/resume and time advancement. Prove save/load and crash recovery. Include adversarial inputs with the feature, not in a later test-only change. Those cases do not exist in the current CI setup claim.

## Add or change a feature test

1. Choose the suite that owns the behaviour. If a new module needs its own directory, add that suite to `pyproject.toml`.
2. Write top-level `test_*` functions. The current JUnit reader turns pytest's class names into exact node IDs. It rejects class-based test nodes rather than guessing their paths.
3. Update `EXPECTED_SUITE_COUNTS` in `.github/scripts/ci_policy.py` in the same change. The full suite runs on every lane, so a missing or extra test fails the count check.
4. Cover malformed input and boundaries. Add failure cases that check recovery where it matters. A happy-path test alone does not prove a security or engine boundary.
5. Don't use `xfail`, `xpass`, skipped bugs, or a smaller test set to make a lane green.

I treat a platform-not-applicable case differently from a missing privilege. You may register an operating-system boundary in `NOT_APPLICABLE_NON_WINDOWS` only when it genuinely cannot run on that lane. Include its exact node ID and evidence. A Windows privilege skip is not pre-approved and fails the hosted lane. Discuss that failure before changing the registry.

`test_paths.py` and `test_windows_acl.py` cover a deliberately Windows-only production boundary. They use module-level skips before fixtures on other systems. `NOT_APPLICABLE_MODULES_NON_WINDOWS` lists those modules, and the JUnit validator requires every exact test node in them to be marked not-applicable. The rest of the suite still runs, except for separately registered OS boundaries.

To inspect collection before changing the registry, run:

```bash
uv run --no-sync python -m pytest --collect-only -q
```

Review the counts for each suite. Don't copy a total from an older change or another operating system.

## Evidence and support

The six OS lanes and 17 real browser combinations are compatibility checks. Edge Linux ARM64 has a separate upstream-availability report and is not counted as a browser pass. Green results do not automatically make a platform supported. Review the runner image and actual architecture. Compare browser versions and test counts, then inspect every skip or failure before changing support documents.

Don't use real provider keys, private files, or external provider requests in tests. Browser tests use isolated profiles, fixed local dummy routes, and synthetic data only.
