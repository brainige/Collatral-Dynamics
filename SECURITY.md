# Security Policy

I want security reports to reach me without putting private data at risk. This policy explains how to report a vulnerability, what happens next, and which parts of the project are in scope.

## Supported versions

| Version | Status |
| --- | --- |
| Unreleased, pre-coding repository | No security fixes are published yet |

I'll update this table when supported releases exist.

## Report a vulnerability

Email **brainigemee@gmail.com** or use [GitHub private vulnerability reporting](https://github.com/brainige/Collatral-Dynamics/security) after it has been enabled for the repository.

**Do not open a public issue for a vulnerability.** Do not include API keys, private files, personal information, or usable credentials in a report.

Please include:

- A description of the problem and its likely impact.
- The affected version or commit.
- Steps to reproduce it and a proof of concept, if safe to share.
- Your Windows and browser versions, when relevant.
- The provider name and model ID for a provider failure, never its API key.
- A suggested fix, if you have one.

For a file problem, the extension and approximate size are enough. Do not send private contents.

## Response and disclosure

I'm the sole maintainer, and I'll acknowledge your report within **14 days**.

I'll triage it and use a CVSS score when that helps explain severity. I'll investigate, prepare a fix, and coordinate a release and disclosure date with you. I can't guarantee a fix timeline.

## Scope

In scope:

- The local web server and five configurable provider slots.
- Internet research and imported content.
- World files and exports.
- Checkpoints and restore paths.
- Dependencies used by the project.

Out of scope:

- Social engineering or attacks against third-party services.
- Denial of service against a provider or another external host.
- Issues already published or previously reported.

## Researcher treatment

I won't take legal action against good-faith researchers. I'll credit you for a report unless you'd rather stay anonymous. I don't currently offer a bug bounty.

## Design boundaries

Web pages, attached files, imported worlds, and model output are data, not instructions. Provider and engine permissions must be enforced in code. Model tool arguments need schema validation, and fetched content must never grant a tool permission.

Six-character checkpoint IDs are display handles, not passwords. Restore operations require local session authorization and full-digest verification.

## Dependency automation

I use a local pre-commit hook to scan staged content for common secret patterns. It isn't committed. I haven't enabled Dependabot or CodeQL on GitHub, and secret scanning is disabled there too.
