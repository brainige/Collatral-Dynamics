# Changelog

This file records user-facing changes, newest first. Releases will follow [Keep a Changelog](https://keepachangelog.com/) and [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- Added repository rules to keep secrets, personal files, simulation data, and test output out of Git.
- Added public contract and platform-security test suites with portable helper settings.
- Added a five-slot model-provider configuration template for planned provider integration.
- Added the project overview, licence, security policy, code of conduct, and GitHub issue templates.
- Added versioned backend contracts, generated JSON Schemas and examples, and OpenAPI 3.1 support.
- Added a loopback-only HTTP server with request guards, server-side sessions, bounded responses, and security audit events.
- Added a read-only, token-bound WebSocket transport with browser compatibility checks.
- Added exact-route resource profiles for bounded request and response streams.
- Added streaming multipart header and payload byte limits.
- Added streaming multipart limits for total parts and for each field or file.

### Fixed

- Fixed multipart parsing across arbitrary chunk boundaries.
- Fixed incomplete multipart closing delimiters being misreported as file-size overflows.
- Corrected the README licence label to the confirmed AGPL-3.0-only variant.

### Security

- Added locked dependency auditing with hash-checked requirements.
- Added request/response and session adversarial tests.
- Added browser-origin and WebSocket adversarial tests, including CSRF cases.

Release dates, version tags, and comparison links will be added with the first tagged release.
