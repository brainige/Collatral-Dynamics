# Collatral Dynamics

Collatral Dynamics is a local-first simulation engine for studying ideas and running living fictional worlds. I'm building it for people who want to test decisions, examine social behaviour, or enter a story as one character.

> **Status:** Pre-coding. There is no runnable application, screenshot, or release yet.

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

I haven't installed or finalised any application dependencies. I have used only Git for the current repository setup.

I'll list exact runtime and framework versions before the first working build. I won't guess prerequisites for this README.

## Installation and usage

Installation is not available yet. I haven't built the application, so there's nothing to run.

I'll add setup and usage commands after testing them from a fresh clone on Windows.

## Configuration

The included `.env.example` shows five optional model-provider slots. Each slot contains a URL, key field, model name, and requests-per-minute limit.

To configure a provider:

1. Copy `.env.example` to `.env`.
2. Fill in only the slots you use.
3. Keep `.env` out of Git. Never paste API keys into an issue.

A configured cloud slot permits automatic provider requests. Provider quotas may still be shared across keys.

## Project structure

```text
├──.editorconfig
├──.env.example
├──.gitattributes
├──.gitignore
├──.github/
│ └── ISSUE_TEMPLATE/
├── CHANGELOG.md
├── CODE_OF_CONDUCT.md
├── LICENSE
├── README.md
└── SECURITY.md
```

`.gitattributes` keeps Git line endings and binary-file handling consistent. `.editorconfig` gives editors shared indentation and encoding rules. Neither file affects how the future app runs.

## Testing

I don't publish a public test suite. I keep test files local by choice. Worlds and saves stay out of Git. Checkpoints and caches stay out too. Keep exports and personal files outside the repository.

This repository currently contains only documentation and configuration. I use a local pre-commit hook to scan for secrets. During setup, I checked the ignore rules, file integrity, and whitespace manually. There isn't a public CI workflow.

## Roadmap

- [x] Create the initial repository structure and community documents.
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

I keep test files local and don't publish them in this repository.

## Community and support

If you find a bug or have an idea, [open an issue](https://github.com/brainige/Collatral-Dynamics/issues) and tell me about it. Please don't include private files or API keys.

Read the [Code of Conduct](CODE_OF_CONDUCT.md), the [Security Policy](SECURITY.md), and the [Changelog](CHANGELOG.md).

The Code of Conduct is adapted from [Contributor Covenant 3.0](https://www.contributor-covenant.org/version/3/0/).

## Licence

Collatral Dynamics is licensed under **AGPL-3.0**. See [LICENSE](LICENSE).

Version 3 of the GNU Affero General Public License applies to this project, not a later version. Section 13 requires modified versions that interact with users over a network to offer those users the corresponding source code.
