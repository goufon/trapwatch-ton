# trapwatch-ton

**Open-source, strictly read-only real-time TON blockchain threat, honeypot, and exploit scanner.**

[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Read-Only Chain](https://img.shields.io/badge/blockchain-strictly%20read--only-brightgreen.svg)](#security--design-principles)

---

## Why trapwatch-ton?

TON's asynchronous actor model and open-source contract templates (marketplace sales, auctions, escrow, jettons) make it easy for attackers to deploy lookalike traps: phantom NFT listings without escrow custody (`exit=216`), hidden Teleitem auction locks (`exit=214`), fake marketplace clones, custom jetton honeypots, NFT transfer traps, comment phishing, and wallet drainers.

`trapwatch-ton` monitors TON masterchain blocks and execution traces continuously using **two complementary detection contours**:

1. **Signature & Storage BoC Detectors** — verify known exploit patterns and inspect raw contract storage BoCs (`pytoniq-core`) against human-verified registries (`code_hash`, marketplace fee wallets, factories, trusted token masters) rather than trusting open-source bytecode or UI labels.
2. **Behavioral Anomaly Detectors** — catch **unknown and zero-day exploits** by checking universal TVM/value invariants across any trace (e.g. buyer lost TON after a child execution failure/bounce, multi-asset wallet drain in a single trace, deployer/dust bursts, and funding-graph links to known attacker clusters).

Core architectural rule: **deterministic Python fetches, decodes, proves, and scores; optional LLM explainers only summarize verified JSON facts.**

---

## Architecture

```mermaid
flowchart LR
    TON["TON Mainnet<br/>(Toncenter v3 Free Tier)"] --> Ingest["Block & Trace<br/>Ingestion Engine"]
    Ingest --> Parser["Pure Trace &<br/>Account Parser"]
    Parser --> Context["ScanContext<br/>(Lazy Batched BoC Loader)"]
    Registry["Verified Registries<br/>(codes, markets, tokens, clusters)"] --> Context
    Context --> Sig["Signature Detectors<br/>(BoC & Known Exploits)"]
    Context --> Anom["Behavioral Anomalies<br/>(Unknown Exploits)"]
    Sig --> Emu["Optional Selective<br/>TVM Emulator Hook"]
    Anom --> Emu
    Emu --> Score["Deterministic<br/>Scoring Engine (0-100)"]
    Score --> Store[("SQLite WAL Store<br/>Cursor, Dedup, Graph")]
    Store --> Explain["Deterministic / Optional<br/>LLM Explainer"]
    Explain --> Sinks["Alert Sinks<br/>(Console, JSONL, Telegram)"]
```

---

## Quick Start

### 1. Install
Requires **Python 3.11+**.

```bash
git clone https://github.com/goufon/trapwatch-ton.git
cd trapwatch-ton
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

### 2. Configure Environment
```bash
cp .env.example .env
```

- `TONCENTER_API_KEY` — optional free Toncenter v3 API key (10 req/s; works at 1 req/s without a key).
- Zero private keys, zero seed phrases, zero paid APIs required.

### 3. Run Locally
```bash
# Inspect scanner state, cursor, and registered detectors
trapwatch status
trapwatch detectors

# Scan a specific masterchain block
trapwatch scan-block 45000000

# Inspect a specific trace or transaction hash
trapwatch check-trace <TRACE_OR_TX_HASH>

# Inspect a contract against verified registries
trapwatch check-contract <TON_ADDRESS>

# Run continuous live block monitoring (Ctrl+C for graceful checkpoint shutdown)
trapwatch watch --once

# Re-run the configured explainer (deterministic or free-tier LLM failover) on a saved finding
trapwatch explain <FINGERPRINT_OR_PREFIX>

# Process Telegram pre-moderation callbacks (Publish / Skip / False Positive)
trapwatch moderate --once
```

---

## Security & Design Principles

- **Strictly Read-Only:** zero wallet keys, zero signing, zero on-chain broadcasting.
- **Idempotent & Crash-Safe:** SQLite WAL mode with atomic masterchain cursor checkpointing and SHA-256 finding deduplication (`fingerprint`).
- **Deterministic Math & Ratings:** all TON amounts use exact integer nanoTON arithmetic; risk scores (`0–100`) and severities are computed deterministically with an explicit score breakdown.
- **Untrusted On-Chain Text Quarantine:** comments, NFT names, descriptions, and domains are sanitized and quarantined to neutralize prompt injection and invisible Unicode tricks.
- **Never "Safe" Guarantees:** outputs report concrete on-chain risk signals and evidence hashes — never a blanket safety certification.

See [SECURITY.md](SECURITY.md) for the full threat model and private vulnerability reporting.

---

## Built-In Detectors

### Signature & Storage BoC Detectors
- **`sig_sale_storage_audit`** — block-batched decoder for raw TVM storage BoCs of fixed-price sale contracts (`v2`–`v4r1`, `gift_v1`), `NftItem`, and `Teleitem` contracts (`pytoniq-core`) detecting phantom listings (`phantom_nft_listing`), hidden Teleitem Fragment auction locks (`hidden_auction_lock`), untrusted/self-owned marketplace admins or fee wallets (`fake_marketplace_storage`), and invalid workchain targets (`invalid_workchain_storage`).
- **`sig_nft_honeypot_hit`** — detects executed NFT honeypot hits directly in block traces where buyer TON is paid out to the seller while downstream TEP-62 `nft_transfer` (`0x5fcc3d14`) fails (`exit=216` `err::forbidden_transfer`, `exit=214` `err::forbidden_not_stake`, `exit=401`/`403`/`413`/`132`, or uninitialized NFT target).
- **`sig_nft_trap`** — detects NFT transfer traps that report a successful `nft_transfer`, leave ownership unchanged, and siphon or retain attached TON.
- **`sig_comment_phishing`** — detects dust TON and unverified/dust Jetton comment phishing campaigns (financial lures, fake balance notifications, external links, mixed-script homoglyphs, and multi-recipient spam blasts) with strict untrusted text quarantine.
- **`sig_address_poisoning`** — tracks legitimate non-dust counterparties in a bounded SQLite sliding window and detects vanity dust or zero-value transfers matching `>= 32` bits of `UQ`/`EQ` prefix+suffix entropy against a victim's recent counterparties.
- **`sig_drainer_sweep`** — detects high-confidence atomic TON Connect / Wallet v4–v5R1 drainer batches sweeping multiple distinct assets (TON + Jettons/NFTs) to a single unverified collector while excluding DeFi/DEX/staking/marketplace flows and CEX batch payouts.
- **`sig_suspicious_jetton`** — block-batched TEP-74 Jetton Master & Wallet audit detecting counterfeit token impersonation (`fake_token_impersonation`, including Cyrillic/Greek homoglyphs and unindexed on-chain TEP-64 BoCs) and malicious non-standard Jetton wallets (`suspicious_jetton_wallet`: silent blackholes, hidden TON siphons, custom sell-locks, and scam-flagged masters).

### Behavioral Anomaly Detectors (Unknown / Zero-Day Exploits)
- **`anom_value_loss_on_failure`** — code-agnostic per-branch heuristic catching unknown honeypots where an initiator sends `>= 2 TON` along an outbound branch, a downstream contract fails (compute error, action error, or bounce), no verified/non-dust asset delivery occurs, and `>= 70%` of the branch's TON remains unreturned.
- **`anom_multi_asset_drain`** — code-agnostic behavioral heuristic catching atomic multi-asset wallet drains across both single-collector and split-collector evasion batches (`>= 2` asset classes routed to `1–2` unverified collectors with balance wipe or no inbound asset return).
- **`anom_taint_cluster`** — dynamic attacker cluster funding & deployment graph (`actor_edges` + `watched_actors`) tracking outbound contract deploys, fresh-wallet seed funding (`>= 0.2 TON`), and large seed outflows with a strict 2-hop depth cap and anti-explosion hub/infrastructure exclusions.
- **`anom_unknown_contract_trap`** — code-agnostic multi-block detector catching brand-new unknown-bytecode contracts that trap TON across `>= 2` callers on failed calls or forward `>= 80%` of multi-victim payments to unverified payout wallets with zero asset returns.

---

## Stage 5: Confirmed Victim Impact, Blind-Spot Shadow Discovery & Read-Only Getters

- **Exploit Impact & Confirmed-Victim Tracker (`pipeline/impact.py`, SQLite v3 `tracked_traps` + `victim_hits`):** Every finding carries a deterministic `impact` status (`PRE_EXPLOIT`, `ATTEMPTED`, or `CONFIRMED_VICTIM`). Detected traps (phantom NFT sales, address-poisoning vanity wallets, phishing collectors, malicious Jettons, unknown traps) are automatically monitored on subsequent blocks with zero extra RPC calls; when a real victim later sends non-dust TON/Jettons/NFTs into a tracked trap, TrapWatch records confirmed victims/losses, computes scanner **lead time** (`detected Xm before first victim`), updates the finding, and emits a `confirmed_victim_hit` escalation (`trapwatch impact`).
- **Shadow Blind-Spot Discovery (`pipeline/shadow.py`, `shadow_candidates`, `trapwatch shadow-audit`):** Optional quiet recall collector recording unflagged borderline events (active-contract failures with TON loss, failed NFT/marketplace actions, newly funded unknown contracts, unflagged dust comment lures, rare custom exit codes) so operators can discover novel attack patterns and convert them into new detectors.
- **Selective Read-Only `runGetMethod` (`ton/client.py`, `decoders/get_method_decoders.py`):** Strict allowlist (`get_sale_data`, `get_nft_data`, `get_authority_address`, `get_jetton_data`, `get_wallet_data`) with per-block call budgets allowing `sig_sale_storage_audit` and `check-contract` to inspect unknown-bytecode NFT sale contracts and unindexed NFTs without needing local TVM binaries.

---

## Optional Stage 4 Integrations (All Free-Tier & Strictly Read-Only)

- **Free-Tier LLM Explainer (`explainer/llm.py`):** OpenAI-compatible HTTP client (`httpx`, zero extra SDKs) supporting presets for **NVIDIA NIM (`nvidia`, default ordered failover `nvidia/nemotron-3-ultra-550b-a55b` -> `nvidia/nemotron-3.5-super-vl-120b-a12b`)**, **Groq (`groq`)**, **Google AI Studio (`gemini`)**, **OpenRouter (`openrouter`)**, and local **Ollama (`ollama`)**, plus automatic fallback to `DeterministicExplainer`. Always tries the stronger primary model first, transparently reporting when a backup model is active, while keeping `score`/`severity` strictly deterministic and quarantining `untrusted_text`.
- **Telegram Pre-Moderation Sink (`sinks/telegram.py`):** Human-in-the-loop workflow (`Publish` / `Skip` / `False Positive` inline buttons in a private admin chat) backed by atomic SQLite CAS (`pending -> publishing -> published`), strict `admin_chat_id` + `admin_user_ids` authorization, full HTML escaping, and URL defanging (`hxxps://`, `t[.]me/`). Public channel posts never auto-publish and never include raw untrusted strings.
- **Selective Acton TVM Emulator (`emulator/acton.py`):** Optional read-only `acton rpc trace` / `acton retrace` hook with strict input validation, hard per-block call budgets, subprocess timeouts (`shell=False`), and graceful fallback to `NoopEmulator` when `acton` is not installed.

---

## Verification

```bash
# Offline unit tests
.venv/bin/pytest

# Frozen golden regression dataset (positive exploits + benign controls)
.venv/bin/python scripts/dataset_check.py

# Static lint & security checks
.venv/bin/ruff check src tests scripts

# Repository hygiene & secret guard
.venv/bin/python scripts/check_repo_hygiene.py
```

---

## Project Layout

- `src/trapwatch_ton/ton/` — TON address validation/formatting, hardened Toncenter v3 HTTP client, untrusted text quarantine.
- `src/trapwatch_ton/chain/` — pure Toncenter v3 trace & account-state parsers.
- `src/trapwatch_ton/decoders/` — pure TVM storage BoC decoders.
- `src/trapwatch_ton/registry/` — human-verified registries (`contract_codes.json`, `marketplaces.json`, `trusted_tokens.json`, `infrastructure.json`, `attacker_clusters.json`).
- `src/trapwatch_ton/detectors/` — pluggable `signatures/` and `anomalies/` detector framework.
- `src/trapwatch_ton/emulator/` — optional selective TVM emulation hook.
- `src/trapwatch_ton/scoring/` — deterministic severity & score engine (`0–100`).
- `src/trapwatch_ton/storage/` — crash-safe SQLite WAL store (cursor, findings dedup, watched actor graph, alert delivery log).
- `src/trapwatch_ton/explainer/` — deterministic explainer and optional free-tier OpenAI-compatible LLM failover (`nvidia`, `groq`, `gemini`, `openrouter`, `ollama`).
- `src/trapwatch_ton/sinks/` — pluggable alert sinks (`console`, `jsonl`, `telegram_moderation`).
- `src/trapwatch_ton/pipeline/` — block-scanning orchestration loop with graceful shutdown.
- `scripts/check_repo_hygiene.py` — offline secret and hygiene scanner.

---

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for branch conventions, Conventional Commits, verification checklists, and rules for adding verified registry entries or detectors.

## License

[MIT](LICENSE)
