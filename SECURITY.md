# Security policy

I want security reports to reach me without putting private data at risk. This policy explains how to report a vulnerability, what happens next, and which parts of the project are in scope.

## Supported versions

| Version | Status |
| --- | --- |
| Unreleased development work | No supported release yet |

I'll update this table when supported releases exist. Security fixes currently land in the development worktree before release.

## Report a vulnerability

Please use [GitHub private vulnerability reporting](https://github.com/brainige/Collatral-Dynamics/security) after it has been enabled for the repository. If it is not enabled, you may open a public issue only to ask for a private contact. Do not include any vulnerability details in that issue.

Do not include API keys, private files, personal information, or usable credentials in a report.

Please include:

- A description of the problem and its likely impact
- The affected version or commit
- Steps to reproduce it and a proof of concept, if safe to share
- Your Windows and browser versions, when relevant
- The provider name and model ID for a provider failure, never its API key
- A suggested fix, if you have one

For a file problem, provide only the extension and approximate size. Do not send private contents.

## Response and disclosure

I'm the sole maintainer, and I'll acknowledge your report within **14 days**.

I'll triage the report and use a CVSS score when that helps explain severity. I'll investigate, prepare a fix, and coordinate a release and disclosure date with you. I can't guarantee a fix timeline.

## Scope

In scope:

- The local web server and five configurable provider slots
- Internet research and imported content
- World files and exports
- Checkpoints and restore paths
- Dependencies used by the project

Out of scope:

- Social engineering or attacks against third-party services
- Denial of service against a provider or another external host
- Issues already published or previously reported

## Researcher treatment

I won't take legal action against good-faith researchers. I'll credit you for a report unless you'd rather stay anonymous. I don't currently offer a bug bounty.

## Development status

The loopback HTTP and WebSocket boundaries and route-aware streaming checks exist in the development worktree. Path controls, secret controls, egress controls, inert artifact handling, and production routes remain unfinished, so do not treat this worktree as a supported deployment.

## Design boundaries

Web pages, attached files, imported worlds, and model output are data, not instructions. The code must enforce provider and engine permissions. Model tool arguments need schema validation. Fetched content must never grant a tool permission.

Six-character checkpoint IDs are display handles, not passwords. Restore operations require local session authorisation and full-digest verification.

## Dependency automation

I use exact dependency pins and a local pre-commit hook to scan staged content for common secret patterns. The hook isn't committed. I also run Ruff's security rules and pip-audit locally. The locked runtime audit found no known vulnerabilities on 2026-12-11. This result does not prove that dependencies are free of all defects.

I haven't enabled Dependabot. GitHub's managed CodeQL default setup is active, but its exact check name and PR/fork/Main coverage still need a real test PR. This worktree adds dependency review, locked runtime/development audits, and a signed Brave checksum job; those checks have not run on GitHub yet. Secret scanning and secret push protection still need to be enabled in the repository settings.

The workflows use read-only repository permissions, full action SHAs, and sanitised summaries. They do not use bot commits, deployment credentials, or production secrets. See the [CI setup guide](.github/CI.md) for the remaining owner steps.
