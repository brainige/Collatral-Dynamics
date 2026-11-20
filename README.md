# Collatral Dynamics

I'm building Collatral Dynamics as a local-first simulation engine for studying ideas and running living fictional worlds. I'm making it for people who want to test decisions, examine social behaviour, or enter a story as one character.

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
- [License](#license)

## About the project

Two modes are planned:

- **Research Sandbox:** test an idea against cited information and repeated simulations. Follow changes in daily reports and read the evidence behind the final scorecard.
- **Story Simulation:** describe a world and answer an interview with the Strong AI. Enter that world as one character. Other people keep their own memories and judgments, and their relationships and work can change without your approval.

The interface will use original top-down pixel art with a character-following camera. The app will run on your computer and open in your browser through `localhost`.

## Tech stack

I haven't installed or finalized any application dependencies. Git is the only tool I've used for the current repository setup.

I'll list exact runtime and framework versions before the first working build. I'm not guessing a prerequisite for this README.

## Installation and usage

Installation is not available yet. I haven't built the application, so there's nothing to run.

I'll add setup and usage commands only after they have been tested from a fresh clone on Windows.

## Configuration

The included `.env.example` shows five optional model-provider slots. Each slot contains a URL, key field, model name, and requests-per-minute limit.

When you're ready to configure a provider:

1. Copy `.env.example` to `.env`.
2. Fill in only the slots you use.
3. Keep `.env` out of Git and never paste API keys into an issue.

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

I don't publish a public test suite. I keep test files local by choice. Worlds and saves stay out of Git, along with checkpoints and caches. Keep exports and personal files outside the repository.

Right now, you'll find only documentation and configuration here. I use a local pre-commit hook to scan for secrets. During setup, I checked the ignore rules and file integrity manually. I also checked for whitespace problems. There isn't a public CI workflow.

## Roadmap

- [x] Create the initial repository structure and community documents.
- [ ] Build the premium animated frontend demo.
- [ ] Connect the simulation engine and working modes.

This is what I'm planning, not a list of finished features.

## Deployment

There isn't a deployment guide or hosted service. I intend the release to run locally rather than on a public server.

## FAQ

### Can I try the app now?

Not yet. I haven't built the working demo.

### Where will my worlds be saved?

In a folder you choose outside the repository. The suggested default will be your Documents folder.

### Where are the tests?

I keep test files local and don't publish them in this repository.

## Community and support

If you find a bug or have an idea, [open an issue](https://github.com/brainige/Collatral-Dynamics/issues) and tell me about it. Please don't include private files or API keys.

You can also read the [Code of Conduct](CODE_OF_CONDUCT.md), the [Security Policy](SECURITY.md), and the [Changelog](CHANGELOG.md).

The Code of Conduct is adapted from [Contributor Covenant 3.0](https://www.contributor-covenant.org/version/3/0/).

## License

Collatral Dynamics is licensed under **AGPL-3.0-only**. See [LICENSE](LICENSE).

Version 3 of the GNU Affero General Public License applies to this project, not a later version. Section 13 requires modified versions that interact with users over a network to offer those users the corresponding source code.
