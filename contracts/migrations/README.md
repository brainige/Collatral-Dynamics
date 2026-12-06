# Contract migrations

The initial contract version is `1.0.0`; there are no earlier persisted payloads to migrate.

A future model change must include:

1. The source and target semantic versions.
2. An explicit, deterministic migration step for each supported path.
3. Valid and invalid examples at both versions.
4. Replay, checkpoint, export, and privacy impact notes.
5. Local tests that prove no unsupported future-major payload is accepted.

The current migration entry point accepts only an identical `1.0.0` source and target after validating the payload. Any other path fails closed until an explicit migration exists.
