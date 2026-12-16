# OrbitGuard-x402: Bounded Soroban Agent Wallet, 3-Oracle Price Guard & x402/MPP Indexer

SPDX-License-Identifier: Apache-2.0

**OrbitGuard-x402** is an open-source **Soroban Smart-Account Agent Policy Vault + 3-Oracle Median Dispersion Guard + `x402` / `MPP` (`HTTP 402 Payment Required`) Micropayment Facilitator & Indexer Dashboard** built for **Stellar Hacks: Full Orbit**. It lets autonomous AI agents pay for `x402` APIs and `MPP` metered token streams using a delegated session key without ever exposing the owner's cold treasury key, exceeding per-call or rolling 24-hour budgets, or overpaying on stale/manipulated oracle prices.

![OrbitGuard-x402 Architecture](docs/ARCHITECTURE_DIAGRAM.svg)

## Live Stellar Testnet Deployment (`soroban-testnet.stellar.org`)

- **Soroban Vault Contract ID**: `CC4XKNO3EC7QSHVKTNOFMB7NM2EWJU2SL5AA2VUWOMA3NE4EKNNU43HA`
- **Explorer Link**: `https://stellar.expert/explorer/testnet/contract/CC4XKNO3EC7QSHVKTNOFMB7NM2EWJU2SL5AA2VUWOMA3NE4EKNNU43HA`
- **Native XLM SAC Contract ID**: `CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC`
- **Optimized WASM (`18339` B) On-Chain Hash**: `4acdd54abedc86a3dc1ed016025ab0041d842e5181cfe01c94a0ef5713c2fe78`
- **8 Verified On-Chain Testnet Transactions**:
- `1_deploy_vault_contract`: `98bd2da98d2d51bef210e679236928af8f27a17d4fea44c7bbec1a64b04872ae`
- `2_init_vault_policy`: `caca8fb8581a581197ee9c8e689377f425a710083cb60f9e0adbbe28f35d2dd8`
- `3_fund_vault_25_xlm_sac`: `fb14a0629d3410ece696371c453a9b0c39dd05b6078112fbe27c1b2ce4a4251c`
- `4_push_3_oracle_quotes`: `392e112f35e780e9e390b99da7c9a0d768a366a152eb71a5091e24b82e8e90f4`
- `5_approve_x402_merchant`: `2715dde954cbff07809106fd7fe013c98ab0208815d4ed580fcc91d62199a451`
- `6_settle_x402_usd_invoice_084`: `35e3df192c0aa885cd84b05ccb0143941da63cdac04293054c5a9c2f61e48df6`
- `7_settle_mpp_stream_invoice_021`: `77799382efb9b7838fdfaff602d497141c3458c1772ceff22b093422d5279fe5`
- `8_refresh_3_oracle_heartbeat`: `c7ad459eec975ed09fecca349843f6fcf6cbf4183060205fc9dddaa77e1d9c92`

## How to run

No secrets, private keys, environment variables, or third-party `pip` packages are required (`Python 3.10+` standard library; optional `cargo` + `stellar-cli 30.x` to rebuild the Rust Soroban contract from source).

```sh
# 1. One-command end-to-end demo: spins up local HTTP 402 (x402 + MPP) server, settles 3 agent
#    payments, blocks 6/6 adversarial attacks, and exports static HTML/SVG indexer dashboard
python3 -B scripts/orbitguard_demo.py --mode offline-e2e --out-dir /tmp/orbitguard_demo_out

# 2. Verify cryptographic StrKey CRC16-XModem & SHA-256 seal of pinned Stellar Testnet proofs
python3 -B scripts/orbitguard_demo.py --verify-proofs docs/testnet_deployment_proofs.json

# 3. Query live Stellar Testnet Soroban RPC to confirm all 8 on-chain transaction hashes == SUCCESS
python3 -B scripts/orbitguard_demo.py --mode live-testnet-rpc

# 4. Launch interactive local dashboard & HTTP 402 facilitator on http://127.0.0.1:18402/
python3 -B scripts/orbitguard_demo.py --mode serve --host 127.0.0.1 --port 18402

# 5. Run the 14-test zero-skip Python certification suite & 9-test native Rust Soroban suite
PYTHONDONTWRITEBYTECODE=1 PYTHONWARNINGS=error python3 -B -m unittest discover -s tests -p "test_*.py" -v
cargo test
```

## Repository Structure (`14` Pure-ASCII Files, `Apache-2.0` `200-line` canonical text)
- `contracts/orbitguard_vault/src/lib.rs`: `#![no_std]` `#![deny(warnings)]` Soroban smart contract (`soroban-sdk = "29"`).
- `contracts/orbitguard_vault/src/test.rs`: `9` native Rust Soroban unit & adversarial tests (`cargo test`).
- `src/orbitguard_x402.py`: Integer-exact Soroban policy mirror, `x402`/`MPP` HTTP `402` server, autonomous agent client, and HTML/SVG indexer exporter.
- `src/orbitguard_security.py`: Stellar StrKey CRC16-XModem validator, `S...` secret-seed blocker, atomic `O_EXCL` `0o644` I/O, and redirect-free HTTPS:443 allowlisted SSRF guard.
- `scripts/orbitguard_demo.py`: One-command runnable demo, proof verifier, live Testnet RPC auditor, and loopback dashboard server.
- `docs/testnet_deployment_proofs.json`: Sealed live Stellar Testnet contract ID, WASM hash, and `8` transaction hashes.
- `docs/DORAHACKS_SUBMISSION_BUIDL.md`: DoraHacks BUIDL architectural overview and rubric mapping.
- `tests/test_orbitguard_x402.py`: `14`-test zero-skip offline certification suite.

## Pinned Source & Proof SHA-256 Digests
- `contracts/orbitguard_vault/src/lib.rs` (`18032` B): `376604c75dffb3fb65d500e51d01e2b9567ad6fc2daecd2e1aec59afe7188680`
- `docs/testnet_deployment_proofs.json` (`4412` B): `55e3df7dd8c9199f12e7b614ad725c60c7e7266fc1e3a6365a0ad8f1c9e14e9c`
- `scripts/orbitguard_demo.py` (`12987` B): `8c80b2f0ca0616f6992cb690249c2da9968c015d522c7a7833b3403b2deba4b4`
- `src/orbitguard_security.py` (`16907` B): `52c1cc69027f56f347fb5f3bc200c4518d536733ff72959e7593eab205797325`
- `src/orbitguard_x402.py` (`35353` B): `2149ca01737ef2935823b7adc0654679540251a97ea701d85987223d400a4738`
