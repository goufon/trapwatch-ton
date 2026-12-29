# Security Policy

## Supported Versions

Security fixes are applied to the latest commit on the `main` branch.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Report vulnerabilities privately through **GitHub Private Vulnerability Reporting**
(**Security -> Advisories -> Report a vulnerability** on this repository).

Please include:

- A clear description of the vulnerability and its impact.
- Reproduction steps or a minimal proof-of-concept.
- Any affected modules, parsers, detectors, or alert sinks.

## Security Model & Trust Boundaries

`trapwatch-ton` is a **strictly read-only** TON blockchain threat scanner:

- **No wallet custody or signing:** `trapwatch-ton` never requests, stores, or accepts private keys, mnemonics, or transaction-signing credentials. It cannot sign or broadcast transactions.
- **Untrusted on-chain input:** every transfer comment, NFT/jetton name, description, and `.ton` domain is treated as hostile data. Text is stripped of invisible control characters, truncated, flagged, and quarantined before reaching reports or optional LLM explainers.
- **Secrets handling:** optional API keys (`TONCENTER_API_KEY` and future sink/explainer keys) are loaded from environment variables or local `.env` (git-ignored) and redacted from error messages, logs, and object representations.
- **Registry integrity:** open-source contract bytecode (`code_hash`) proves only *which program runs*, never *who controls it*. Marketplace and token identity require human-verified storage/address registry entries.
- **No "safe" guarantees:** `trapwatch-ton` reports concrete risk findings with on-chain evidence (full addresses, trace/tx hashes, exit codes). Absence of findings never guarantees that a contract or transaction is safe.
