# Collatral Dynamics

Collatral Dynamics is a local-first simulation engine for studying ideas and running living fictional worlds. I'm building it for people who want to test decisions, examine social behaviour, or enter a story as one character.

> **Status:** I'm building the backend. Shared contracts and localhost security slices exist, but there's no runnable end-user app, frontend, or release yet.

## Contents

- [About the project](#about-the-project)
- [Tech stack](#tech-stack)
- [Installation and usage](#installation-and-usage)
- [Configuration](#configuration)
- [Project structure](#project-structure)
- [Testing](#testing)
- [Roadmap](#roadmap)
- [Deployment](#deployment)
- [FAQ](#faq)
- [Community and support](#community-and-support)
- [Licence](#licence)

## About the project

Two modes are planned:

- **Research Sandbox:** Test an idea against cited information and repeated simulations. Follow changes in daily reports and examine the evidence behind the final scorecard.
- **Story Simulation:** Describe a world and answer an interview with the Strong AI. Enter that world as one character. Other people keep their own memories and judgements. Their relationships and work can change without your approval.

The interface will use original top-down pixel art. The camera will follow your character. The app will run on your computer and open in your browser through `localhost`.

## Tech stack

The current backend uses Python 3.14.10, Pydantic 2.14.4, FastAPI 0.165.0, Uvicorn 0.55.0, and websockets 17.4. `pyproject.toml` and `uv.lock` pin the runtime and local verification tools.

Local checks use pytest 9.2.0, Hypothesis 6.170.17, jsonschema 4.26.0, Ruff 0.17.6, and pip-audit 2.10.1.

## Installation and usage

End-user installation is not available yet. The simulation modes and frontend are not built, so there's no app to run.

I haven't tested setup from a fresh clone on Windows. I won't publish installation commands until those exact steps pass.

## Configuration

The included `.env.example` shows five optional model-provider slots. Each slot contains a URL, key field, model name, and requests-per-minute limit.

To configure a provider:

1. Copy `.env.example` to `.env`.
2. Fill in only the slots you use.
3. Keep `.env` out of Git. Never paste API keys into an issue.

The template is for planned provider integration. The current backend has no provider client and makes no provider requests. When provider support arrives, a configured cloud slot will permit automatic provider requests. Provider quotas may still be shared across keys.

## Project structure

```text
├── backend/
│   └── security/            Loopback transport and security boundaries
├── contracts/               Shared models, schemas, examples, and API contracts
├── tests/
│   ├── contracts/           Contract tests and example-generation helpers
│   └── platform-security/   Security tests and local acceptance helpers
│                            
├── .github/
│   └── ISSUE_TEMPLATE/
├── .editorconfig
├── .env.example
├── .gitattributes
├── .gitignore
├── CHANGELOG.md
├── CODE_OF_CONDUCT.md
├── LICENSE
├── README.md
├── SECURITY.md
├── pyproject.toml
└── uv.lock
```

I've built contracts and security foundations in the backend, but not the simulation engine. Test sources live in `tests/`. Generated test output and caches stay outside the repository. `.gitattributes` and `.editorconfig` keep file handling consistent.

## Testing

I've included the contract and platform-security tests in this repository. Worlds, saves, checkpoints, caches, exports, test output, and personal files stay out of Git.

Once you've set up the pinned development environment, run this command from the repository root:

```bash
uv run --no-sync --python .venv/Scripts/python.exe -m pytest -q --basetemp ../local-tests/.tmp/pytest
```

On 2026-12-12, the current WT passed 941 tests. Two symlink cases skipped in the ordinary run, and both passed in a separate administrator run. Ruff lint and formatting, bytecode compilation, the lockfile check, and Git whitespace checks also passed. The suite reports one upstream FastAPI/OpenTelemetry deprecation warning.

I use a local pre-commit hook to scan staged content for secrets. There isn't a public CI workflow, and the local result doesn't prove that every remaining feature works.

## Roadmap

- [x] Create the initial repository structure and community documents.
- [x] Build shared contracts and initial localhost security slices.
- [ ] Complete Platform Security paths, secrets, egress, inert artifacts, and production routes.
- [ ] Build the animated frontend demo.
- [ ] Connect the simulation engine and working modes.

This roadmap lists plans, not finished features.

## Deployment

No deployment guide or hosted service exists. I intend the release to run locally rather than on a public server.

## FAQ

### Can I try the app now?

Not yet. I haven't built the working demo.

### Where will my worlds be saved?

You will choose a folder outside the repository. The suggested default will be your Documents folder.

### Where are the tests?

You'll find them under `tests/contracts` and `tests/platform-security`. Browser helpers read executable paths and reviewed versions from a local JSON file supplied with `--config`. Keep that file outside Git.

## Community and support

If you find a bug or have an idea, [open an issue](https://github.com/brainige/Collatral-Dynamics/issues) and tell me about it. Please don't include private files or API keys.

Read the [Code of Conduct](CODE_OF_CONDUCT.md), the [Security Policy](SECURITY.md), and the [Changelog](CHANGELOG.md).

The Code of Conduct is adapted from [Contributor Covenant 3.0](https://www.contributor-covenant.org/version/3/0/).

## Licence

Collatral Dynamics is licensed under **AGPL-3.0-only**. See [LICENSE](LICENSE).

Version 3 of the GNU Affero General Public License applies to this project, not a later version. Section 13 requires modified versions that interact with users over a network to offer those users the corresponding source code.
