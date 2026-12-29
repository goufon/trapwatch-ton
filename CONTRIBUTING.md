# Contributing to trapwatch-ton

Thank you for helping improve `trapwatch-ton`! This guide keeps git history, pull requests, detectors, and verified registries clean and reliable.

---

## Branch Naming

Always branch off `main` using a short, descriptive lowercase slug:

- `feat/<topic>` — new detector, decoder, sink, or CLI capability
- `fix/<topic>` — bug fix or edge-case correction
- `docs/<topic>` — documentation, README, or threat-model updates
- `refactor/<topic>` — internal restructuring without behavior change
- `test/<topic>` — unit tests or golden mainnet trace fixtures
- `chore/<topic>` — tooling, CI, dependencies, or repository housekeeping

Delete local and remote branches after squash-merging into `main`.

---

## Commit Messages (Conventional Commits)

Follow [Conventional Commits 1.0.0](https://www.conventionalcommits.org/):

```text
<type>(<optional-scope>): <short imperative summary>
```

Allowed types: `feat`, `fix`, `docs`, `refactor`, `test`, `perf`, `chore`.

Rules:
- Use imperative mood (`add`, `fix`, `reject`, not `added`/`fixes`).
- Keep the subject line at or under 72 characters with no trailing period.
- Explain *why* in the commit body when non-obvious.

---

## Pull Requests

- Use Conventional Commits for the **PR title**.
- Fill out [.github/PULL_REQUEST_TEMPLATE.md](.github/PULL_REQUEST_TEMPLATE.md).
- Keep PRs focused on one logical change.

### Required Checks Before Merging
1. Unit tests pass: `.venv/bin/pytest`
2. Lint checks pass: `.venv/bin/ruff check src tests scripts`
3. Repository hygiene & secret guard passes: `.venv/bin/python scripts/check_repo_hygiene.py`
4. Never commit secrets (`.env`, API keys), local databases (`*.sqlite3`), or machine-specific paths.
5. **Registry & detector additions:** every new entry in `src/trapwatch_ton/registry/*.json` and every new detector must cite verified on-chain proof (full `EQ…`/`UQ…` contract address, trace/tx hash, or verified BoC layout — never infer marketplace identity from open-source bytecode alone).

---

## Issues

- Use `.github/ISSUE_TEMPLATE/` for bug reports and feature/detector requests.
- Always include **full TON addresses** (`EQ…`/`UQ…` or `0:…`), relevant `mc_seqno` or `trace_id`/`tx_hash`, and expected vs. actual behavior.
