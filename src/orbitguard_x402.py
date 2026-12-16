#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""OrbitGuard-x402: Bounded Soroban Agent Policy Engine, 3-Oracle Guard, x402/MPP HTTP 402 Server & Indexer."""

import base64
import hashlib
import hmac
import html
import http.server
import json
import pathlib
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field

from orbitguard_security import (
    OrbitGuardSecurityError,
    atomic_write_bytes,
    enforce_pure_ascii_and_no_secrets,
    fail_closed,
    validate_input_file,
    validate_output_dir,
    validate_stellar_strkey,
)

STROOPS_PER_XLM = 10_000_000
BPS_SCALE = 10_000
SECONDS_PER_DAY = 86_400

# Exact Soroban OrbitError numeric parity with contracts/orbitguard_vault/src/lib.rs
ORBIT_ERRORS = {
    1: "AlreadyInitialized",
    2: "NotInitialized",
    3: "ContractPaused",
    4: "InvalidPolicyBounds",
    5: "MerchantNotApproved",
    6: "MerchantTxCapExceeded",
    7: "PerTxCapExceeded",
    8: "DailyCapExceeded",
    9: "InvoiceExpired",
    10: "InvoiceReplay",
    11: "OracleNotConfigured",
    12: "OracleStale",
    13: "OracleDeviationExceeded",
    14: "OracleInvalidPrice",
    15: "SlippageExceeded",
}


class OrbitContractError(RuntimeError):
    def __init__(self, code: int, detail: str = ""):
        self.code = int(code)
        self.name = ORBIT_ERRORS.get(self.code, "UnknownOrbitError")
        msg = f"OrbitError({self.code}:{self.name})"
        if detail:
            msg = f"{msg}: {detail}"
        super().__init__(msg)


def median_and_spread_bps(p0: int, p1: int, p2: int) -> tuple[int, int]:
    if not all(isinstance(x, int) and not isinstance(x, bool) for x in (p0, p1, p2)):
        raise OrbitContractError(14, "oracle prices must be integers")
    if p0 <= 0 or p1 <= 0 or p2 <= 0:
        raise OrbitContractError(14, "oracle prices must be positive micro-USD")
    ordered = sorted((p0, p1, p2))
    med = ordered[1]
    spread_bps = ((ordered[2] - ordered[0]) * BPS_SCALE) // med
    return med, spread_bps


def ceiling_usd_to_stroops(usd_micro: int, median_usd_micro: int) -> int:
    if not isinstance(usd_micro, int) or isinstance(usd_micro, bool) or usd_micro <= 0:
        raise OrbitContractError(4, "usd_micro must be a positive integer")
    if not isinstance(median_usd_micro, int) or isinstance(median_usd_micro, bool) or median_usd_micro <= 0:
        raise OrbitContractError(14, "median_usd_micro must be a positive integer")
    return ((usd_micro * STROOPS_PER_XLM) + median_usd_micro - 1) // median_usd_micro


@dataclass
class MerchantPolicyState:
    approved: bool
    max_per_call_stroops: int
    total_received_stroops: int = 0
    settlement_count: int = 0


@dataclass
class SorobanPolicyMirror:
    """Bit-exact integer-arithmetic mirror of contracts/orbitguard_vault/src/lib.rs."""

    owner: str
    agent: str
    oracle_updater: str
    contract_id: str
    daily_cap_stroops: int
    per_tx_cap_stroops: int
    max_oracle_staleness_sec: int = 120
    max_oracle_deviation_bps: int = 250
    vault_balance_stroops: int = 250_000_000
    ledger_seq: int = 6_268_300
    now_sec: int = 1_797_364_800
    paused: bool = False
    oracle_snapshot: dict | None = None
    merchants: dict[str, MerchantPolicyState] = field(default_factory=dict)
    merchant_balances: dict[str, int] = field(default_factory=dict)
    receipts_by_invoice: dict[str, dict] = field(default_factory=dict)
    receipts_by_seq: list[dict] = field(default_factory=list)
    blocked_attempts: list[dict] = field(default_factory=list)
    day_epoch: int = 0
    day_spent_stroops: int = 0
    total_settled_stroops: int = 0
    total_settled_usd_micro: int = 0
    x402_count: int = 0
    mpp_count: int = 0

    def __post_init__(self) -> None:
        validate_stellar_strkey(self.owner, "account")
        validate_stellar_strkey(self.agent, "account")
        validate_stellar_strkey(self.oracle_updater, "account")
        validate_stellar_strkey(self.contract_id, "contract")
        if (
            self.daily_cap_stroops <= 0
            or self.per_tx_cap_stroops <= 0
            or self.per_tx_cap_stroops > self.daily_cap_stroops
            or self.max_oracle_staleness_sec <= 0
            or self.max_oracle_deviation_bps <= 0
            or self.max_oracle_deviation_bps > 5_000
        ):
            raise OrbitContractError(4, "invalid vault policy bounds")
        self.day_epoch = self.now_sec // SECONDS_PER_DAY

    def set_paused(self, paused: bool) -> None:
        self.paused = bool(paused)

    def set_merchant(self, merchant: str, max_per_call_stroops: int, approved: bool) -> MerchantPolicyState:
        validate_stellar_strkey(merchant, "account")
        if approved and (max_per_call_stroops <= 0 or max_per_call_stroops > self.per_tx_cap_stroops):
            raise OrbitContractError(4, "merchant cap exceeds per_tx_cap_stroops")
        cur = self.merchants.get(merchant)
        if cur is None:
            pol = MerchantPolicyState(approved=bool(approved), max_per_call_stroops=int(max_per_call_stroops))
        else:
            pol = MerchantPolicyState(
                approved=bool(approved),
                max_per_call_stroops=int(max_per_call_stroops),
                total_received_stroops=cur.total_received_stroops,
                settlement_count=cur.settlement_count,
            )
        self.merchants[merchant] = pol
        return pol

    def push_oracle_quotes(self, reflector_usd_micro: int, redstone_usd_micro: int, chainlink_usd_micro: int) -> dict:
        med, spread = median_and_spread_bps(reflector_usd_micro, redstone_usd_micro, chainlink_usd_micro)
        if spread > self.max_oracle_deviation_bps:
            self.blocked_attempts.append({"reason": "OracleDeviationExceeded", "spread_bps": spread})
            raise OrbitContractError(13, f"spread {spread} bps > {self.max_oracle_deviation_bps} bps")
        snap = {
            "reflector_usd_micro": reflector_usd_micro,
            "redstone_usd_micro": redstone_usd_micro,
            "chainlink_usd_micro": chainlink_usd_micro,
            "median_usd_micro": med,
            "spread_bps": spread,
            "updated_at_sec": self.now_sec,
        }
        self.oracle_snapshot = snap
        return snap

    def quote_usd_to_stroops(self, usd_micro: int) -> int:
        if self.oracle_snapshot is None:
            raise OrbitContractError(11, "oracle snapshot not configured")
        age = self.now_sec - int(self.oracle_snapshot["updated_at_sec"])
        if age < 0 or age > self.max_oracle_staleness_sec:
            raise OrbitContractError(12, f"oracle age {age}s > {self.max_oracle_staleness_sec}s")
        if int(self.oracle_snapshot["spread_bps"]) > self.max_oracle_deviation_bps:
            raise OrbitContractError(13, "oracle spread exceeds cap")
        return ceiling_usd_to_stroops(usd_micro, int(self.oracle_snapshot["median_usd_micro"]))

    def settle_payment(
        self,
        signer: str,
        merchant: str,
        invoice_id_hex: str,
        usd_micro: int,
        max_slippage_stroops: int,
        expires_ledger: int,
        rail_mode: int,
    ) -> dict:
        try:
            if self.paused:
                raise OrbitContractError(3, "vault paused by owner")
            if signer != self.agent:
                raise OrbitContractError(4, "unauthorized non-agent session signer")
            if not isinstance(invoice_id_hex, str) or len(invoice_id_hex) != 64 or any(
                c not in "0123456789abcdef" for c in invoice_id_hex
            ):
                raise OrbitContractError(4, "invoice_id must be 64 lowercase hex chars")
            if self.ledger_seq > expires_ledger:
                raise OrbitContractError(9, f"current ledger {self.ledger_seq} > expires {expires_ledger}")
            if invoice_id_hex in self.receipts_by_invoice:
                raise OrbitContractError(10, f"duplicate invoice_id {invoice_id_hex[:12]}")

            pol = self.merchants.get(merchant)
            if pol is None or not pol.approved:
                raise OrbitContractError(5, f"merchant {merchant[:10]} not approved")

            stroops = self.quote_usd_to_stroops(usd_micro)
            if stroops > max_slippage_stroops:
                raise OrbitContractError(15, f"stroops {stroops} > max_slippage {max_slippage_stroops}")
            if stroops > pol.max_per_call_stroops:
                raise OrbitContractError(6, f"stroops {stroops} > merchant cap {pol.max_per_call_stroops}")
            if stroops > self.per_tx_cap_stroops:
                raise OrbitContractError(7, f"stroops {stroops} > per-tx cap {self.per_tx_cap_stroops}")

            cur_day = self.now_sec // SECONDS_PER_DAY
            if cur_day != self.day_epoch:
                self.day_epoch = cur_day
                self.day_spent_stroops = 0
            if self.day_spent_stroops + stroops > self.daily_cap_stroops:
                raise OrbitContractError(8, "daily spend budget exhausted")
            if stroops > self.vault_balance_stroops:
                raise OrbitContractError(8, "insufficient vault SAC balance")

            self.vault_balance_stroops -= stroops
            self.merchant_balances[merchant] = self.merchant_balances.get(merchant, 0) + stroops
            self.day_spent_stroops += stroops
            self.total_settled_stroops += stroops
            self.total_settled_usd_micro += usd_micro
            if rail_mode == 1:
                self.mpp_count += 1
            else:
                self.x402_count += 1
            pol.total_received_stroops += stroops
            pol.settlement_count += 1

            seq = self.x402_count + self.mpp_count
            snap = self.oracle_snapshot or {"median_usd_micro": 0, "spread_bps": 0}
            receipt = {
                "receipt_seq": seq,
                "invoice_id": invoice_id_hex,
                "merchant": merchant,
                "rail": "mpp" if rail_mode == 1 else "x402",
                "rail_mode": 1 if rail_mode == 1 else 0,
                "usd_micro": usd_micro,
                "settled_stroops": stroops,
                "oracle_median_usd_micro": int(snap["median_usd_micro"]),
                "oracle_spread_bps": int(snap["spread_bps"]),
                "ledger_seq": self.ledger_seq,
                "timestamp_sec": self.now_sec,
            }
            self.receipts_by_invoice[invoice_id_hex] = receipt
            self.receipts_by_seq.append(receipt)
            return receipt
        except OrbitContractError as exc:
            self.blocked_attempts.append(
                {
                    "code": exc.code,
                    "error": exc.name,
                    "merchant": merchant,
                    "invoice_id": invoice_id_hex[:16] if isinstance(invoice_id_hex, str) else "invalid",
                    "usd_micro": usd_micro,
                    "timestamp_sec": self.now_sec,
                }
            )
            raise

    def get_metrics(self) -> dict:
        cur_day = self.now_sec // SECONDS_PER_DAY
        spent = self.day_spent_stroops if cur_day == self.day_epoch else 0
        return {
            "total_settled_stroops": self.total_settled_stroops,
            "total_settled_usd_micro": self.total_settled_usd_micro,
            "x402_count": self.x402_count,
            "mpp_count": self.mpp_count,
            "blocked_attempts_count": len(self.blocked_attempts),
            "current_day_epoch": cur_day,
            "current_day_spent_stroops": spent,
            "daily_remaining_stroops": self.daily_cap_stroops - spent,
            "vault_balance_stroops": self.vault_balance_stroops,
        }


def _reject_nan_constant(val: str):
    raise fail_closed(f"non-finite JSON constant rejected: {val}")


def verify_testnet_proofs(raw_json_path) -> dict:
    p = validate_input_file(raw_json_path, max_bytes=4 * 1024 * 1024)
    try:
        txt = p.read_text(encoding="ascii")
    except UnicodeDecodeError as exc:
        raise fail_closed(f"testnet proofs not Pure ASCII: {exc}") from exc
    enforce_pure_ascii_and_no_secrets(txt, label="testnet_deployment_proofs")
    try:
        doc = json.loads(txt, parse_constant=_reject_nan_constant)
    except (ValueError, TypeError) as exc:
        raise fail_closed(f"invalid JSON in testnet proofs: {exc}") from exc
    if not isinstance(doc, dict):
        raise fail_closed("proofs root must be a JSON object")

    claimed_sha = doc.get("report_integrity_sha256")
    if not isinstance(claimed_sha, str) or len(claimed_sha) != 64:
        raise fail_closed("missing or malformed report_integrity_sha256")
    core = {k: v for k, v in doc.items() if k != "report_integrity_sha256"}
    try:
        canon = json.dumps(core, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")
    except (ValueError, TypeError) as exc:
        raise fail_closed(f"non-canonical JSON values: {exc}") from exc
    actual_sha = hashlib.sha256(canon).hexdigest()
    if actual_sha != claimed_sha:
        raise fail_closed(f"report_integrity_sha256 mismatch: expected {claimed_sha}, got {actual_sha}")

    if doc.get("schema_version") != "orbitguard_x402_testnet_v1.0":
        raise fail_closed("unexpected schema_version")
    if doc.get("network") != "testnet" or doc.get("network_passphrase") != "Test SDF Network ; September 2015":
        raise fail_closed("unexpected Stellar network metadata")

    validate_stellar_strkey(doc.get("contract_id", ""), "contract")
    validate_stellar_strkey(doc.get("native_xlm_sac_contract_id", ""), "contract")

    idents = doc.get("public_identities")
    if not isinstance(idents, dict) or idents.get("ephemeral_keys_wiped_after_deploy") is not True:
        raise fail_closed("missing ephemeral_keys_wiped_after_deploy confirmation")
    for pk_field in ("owner_public_key", "agent_session_public_key", "merchant_public_key"):
        validate_stellar_strkey(idents.get(pk_field, ""), "account")
    if len({idents["owner_public_key"], idents["agent_session_public_key"], idents["merchant_public_key"]}) != 3:
        raise fail_closed("owner, agent, and merchant public keys must be distinct")

    for h_field in ("wasm_sha256", "wasm_hash_onchain"):
        hv = doc.get(h_field)
        if not isinstance(hv, str) or len(hv) != 64 or any(c not in "0123456789abcdef" for c in hv):
            raise fail_closed(f"invalid 64-hex {h_field}")
    wsz = doc.get("wasm_size_bytes")
    if not isinstance(wsz, int) or isinstance(wsz, bool) or wsz < 512 or wsz > 262_144:
        raise fail_closed("invalid wasm_size_bytes")

    txs = doc.get("transactions")
    if not isinstance(txs, list) or len(txs) != 8:
        raise fail_closed("expected exact 8 live Stellar Testnet transactions")
    seen_tx = set()
    for entry in txs:
        if not isinstance(entry, dict):
            raise fail_closed("transaction entry must be an object")
        th = entry.get("tx_hash")
        if not isinstance(th, str) or len(th) != 64 or any(c not in "0123456789abcdef" for c in th):
            raise fail_closed(f"invalid tx_hash in {entry.get('step')}")
        if th in seen_tx:
            raise fail_closed(f"duplicate tx_hash {th}")
        seen_tx.add(th)

    onchain_met = doc.get("onchain_metrics_readback")
    if not isinstance(onchain_met, dict):
        raise fail_closed("missing onchain_metrics_readback")
    if int(onchain_met.get("x402_count", 0)) != 1 or int(onchain_met.get("mpp_count", 0)) != 1:
        raise fail_closed("onchain_metrics_readback x402/mpp counts mismatch")
    if int(onchain_met.get("total_settled_stroops", 0)) != 25_000_000:
        raise fail_closed("onchain_metrics_readback total_settled_stroops must equal 25,000,000 (2.5 XLM)")
    return doc


def render_telemetry_svg(summary: dict) -> str:
    cid = html.escape(str(summary["testnet_contract_id"]))
    met = summary["vault_metrics"]
    snap = summary["oracle_snapshot"]
    x402_n = int(met["x402_count"])
    mpp_n = int(met["mpp_count"])
    blk_n = int(met["blocked_attempts_count"])
    tot_xlm = met["total_settled_stroops"] / STROOPS_PER_XLM
    rem_xlm = met["daily_remaining_stroops"] / STROOPS_PER_XLM
    med_usd = snap["median_usd_micro"] / 1_000_000.0
    sp_bps = int(snap["spread_bps"])
    return f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 960 360" width="960" height="360">
  <rect width="960" height="360" rx="16" fill="#0b1220"/>
  <rect x="20" y="20" width="920" height="64" rx="10" fill="#131f36" stroke="#2a3f66"/>
  <text x="40" y="48" fill="#f8fafc" font-family="monospace" font-size="18" font-weight="bold">OrbitGuard-x402 // Stellar Soroban Agent Policy Vault &amp; x402/MPP Indexer</text>
  <text x="40" y="70" fill="#38bdf8" font-family="monospace" font-size="12">Testnet Contract: {cid}</text>
  <rect x="20" y="104" width="292" height="110" rx="10" fill="#131f36" stroke="#1e3a5f"/>
  <text x="38" y="132" fill="#94a3b8" font-family="monospace" font-size="12">SETTLED VOLUME (XLM / RAILS)</text>
  <text x="38" y="166" fill="#22c55e" font-family="monospace" font-size="24" font-weight="bold">{tot_xlm:.4f} XLM</text>
  <text x="38" y="194" fill="#cbd5e1" font-family="monospace" font-size="13">x402: {x402_n} | MPP Stream: {mpp_n}</text>
  <rect x="334" y="104" width="292" height="110" rx="10" fill="#131f36" stroke="#1e3a5f"/>
  <text x="352" y="132" fill="#94a3b8" font-family="monospace" font-size="12">3-ORACLE MEDIAN GUARD</text>
  <text x="352" y="166" fill="#38bdf8" font-family="monospace" font-size="24" font-weight="bold">${med_usd:.4f} / XLM</text>
  <text x="352" y="194" fill="#cbd5e1" font-family="monospace" font-size="13">Spread: {sp_bps} bps (cap 250 bps)</text>
  <rect x="648" y="104" width="292" height="110" rx="10" fill="#131f36" stroke="#1e3a5f"/>
  <text x="666" y="132" fill="#94a3b8" font-family="monospace" font-size="12">POLICY &amp; RED-TEAM SHIELD</text>
  <text x="666" y="166" fill="#f59e0b" font-family="monospace" font-size="24" font-weight="bold">{blk_n} Blocked</text>
  <text x="666" y="194" fill="#cbd5e1" font-family="monospace" font-size="13">Daily Remaining: {rem_xlm:.2f} XLM</text>
  <rect x="20" y="234" width="920" height="106" rx="10" fill="#111a2e" stroke="#243554"/>
  <text x="38" y="262" fill="#e2e8f0" font-family="monospace" font-size="13" font-weight="bold">Execution Flow: AI Agent -&gt; HTTP 402 Challenge -&gt; 3-Oracle Median + Daily Cap -&gt; SAC Transfer -&gt; HTTP 200</text>
  <text x="38" y="288" fill="#94a3b8" font-family="monospace" font-size="12">Oracles: Reflector + RedStone + Chainlink | Auth: Delegated Session Key (Cold Owner Key Offline)</text>
  <text x="38" y="314" fill="#94a3b8" font-family="monospace" font-size="12">Verified On-Chain Testnet Txs: {len(summary["testnet_transactions"])} | Replay &amp; Slippage Protection: ACTIVE</text>
</svg>
"""


def render_dashboard_html(summary: dict, svg_markup: str) -> str:
    cid = html.escape(str(summary["testnet_contract_id"]))
    sac = html.escape(str(summary["native_xlm_sac_contract_id"]))
    tx_rows = []
    for tx in summary["testnet_transactions"]:
        st_lbl = html.escape(str(tx["step"]))
        th = html.escape(str(tx["tx_hash"]))
        tx_rows.append(f"<tr><td>{st_lbl}</td><td><code>{th}</code></td></tr>")
    rec_rows = []
    for r in summary["local_settlements"]:
        rec_rows.append(
            f"<tr><td>#{int(r['receipt_seq'])}</td><td>{html.escape(r['rail'].upper())}</td>"
            f"<td><code>{html.escape(r['invoice_id'][:16])}...</code></td>"
            f"<td>${r['usd_micro']/1_000_000.0:.4f}</td>"
            f"<td>{r['settled_stroops']/STROOPS_PER_XLM:.7f} XLM</td></tr>"
        )
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>OrbitGuard-x402 Stellar Indexer Dashboard</title>
  <style>
    body {{ background: #070d19; color: #e2e8f0; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; margin: 24px; }}
    .wrap {{ max-width: 980px; margin: 0 auto; }}
    h1 {{ font-size: 22px; color: #f8fafc; margin-bottom: 6px; }}
    h2 {{ font-size: 16px; color: #38bdf8; margin-top: 24px; }}
    table {{ width: 100%; border-collapse: collapse; background: #0f172a; border: 1px solid #1e293b; margin-top: 8px; }}
    th, td {{ text-align: left; padding: 8px 10px; border-bottom: 1px solid #1e293b; font-size: 12px; }}
    th {{ color: #94a3b8; background: #131f36; }}
    code {{ color: #7dd3fc; }}
  </style>
</head>
<body>
  <div class="wrap">
    <h1>OrbitGuard-x402: Bounded Soroban Agent Wallet &amp; x402/MPP Indexer</h1>
    <p>Stellar Testnet Contract: <code>{cid}</code><br>Native XLM SAC: <code>{sac}</code></p>
    {svg_markup}
    <h2>Verified Stellar Testnet On-Chain Transactions ({len(summary["testnet_transactions"])})</h2>
    <table>
      <thead><tr><th>Lifecycle Step</th><th>Stellar Testnet Transaction Hash</th></tr></thead>
      <tbody>{''.join(tx_rows)}</tbody>
    </table>
    <h2>Indexed x402 &amp; MPP Agent Micropayment Settlements ({len(summary["local_settlements"])})</h2>
    <table>
      <thead><tr><th>Seq</th><th>Rail</th><th>Invoice ID</th><th>USD</th><th>Settled XLM</th></tr></thead>
      <tbody>{''.join(rec_rows)}</tbody>
    </table>
  </div>
</body>
</html>
"""


class OrbitGuardX402Facilitator:
    """Local HTTP 402 (x402 + MPP) Facilitator backed by SorobanPolicyMirror + HMAC session proof."""

    def __init__(self, vault: SorobanPolicyMirror, proofs_doc: dict, hmac_secret: bytes):
        self.vault = vault
        self.proofs_doc = proofs_doc
        self._hmac_secret = bytes(hmac_secret)
        self._lock = threading.Lock()
        self.merchant_address = proofs_doc["public_identities"]["merchant_public_key"]

    def sign_agent_proof(self, payload_dict: dict) -> str:
        canon = json.dumps(payload_dict, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")
        sig = hmac.new(self._hmac_secret, canon, hashlib.sha256).hexdigest()
        envelope = {"payload": payload_dict, "agent_hmac": sig}
        raw = json.dumps(envelope, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")
        return base64.urlsafe_b64encode(raw).decode("ascii")

    def build_challenge(self, resource_path: str, usd_micro: int, rail_mode: int) -> dict:
        with self._lock:
            quoted_stroops = self.vault.quote_usd_to_stroops(usd_micro)
            seed_str = f"{resource_path}:{usd_micro}:{rail_mode}:{self.vault.ledger_seq}:{len(self.vault.receipts_by_seq)}"
            inv_hex = hashlib.sha256(seed_str.encode("ascii")).hexdigest()
            return {
                "x402_version": "1.0",
                "network": "stellar:testnet",
                "rail": "mpp" if rail_mode == 1 else "x402",
                "rail_mode": rail_mode,
                "contract_id": self.vault.contract_id,
                "merchant": self.merchant_address,
                "resource": resource_path,
                "usd_micro": usd_micro,
                "quoted_stroops": quoted_stroops,
                "invoice_id": inv_hex,
                "expires_ledger": self.vault.ledger_seq + 120,
            }

    def verify_and_settle_header(self, proof_header: str, expected_resource: str, expected_usd_micro: int, expected_rail: int) -> dict:
        if not isinstance(proof_header, str) or len(proof_header) < 16 or len(proof_header) > 4096:
            raise OrbitContractError(4, "malformed X-Payment-Proof length")
        try:
            padded = proof_header + ("=" * ((4 - len(proof_header) % 4) % 4))
            decoded = base64.urlsafe_b64decode(padded.encode("ascii"))
            envelope = json.loads(decoded.decode("ascii"))
        except Exception as exc:
            raise OrbitContractError(4, f"invalid base64/JSON in X-Payment-Proof: {exc}") from exc
        if not isinstance(envelope, dict):
            raise OrbitContractError(4, "proof envelope must be an object")
        payload = envelope.get("payload")
        claimed_hmac = envelope.get("agent_hmac")
        if not isinstance(payload, dict) or not isinstance(claimed_hmac, str):
            raise OrbitContractError(4, "missing payload or agent_hmac")
        canon = json.dumps(payload, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")
        expected_hmac = hmac.new(self._hmac_secret, canon, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(claimed_hmac, expected_hmac):
            with self._lock:
                self.vault.blocked_attempts.append({"code": 4, "error": "InvalidAgentSignature"})
            raise OrbitContractError(4, "agent session HMAC verification failed")

        if payload.get("resource") != expected_resource or int(payload.get("usd_micro", -1)) != expected_usd_micro:
            raise OrbitContractError(4, "resource or amount mismatch in proof")
        if int(payload.get("rail_mode", -1)) != expected_rail:
            raise OrbitContractError(4, "rail_mode mismatch in proof")

        with self._lock:
            return self.vault.settle_payment(
                signer=str(payload.get("signer", "")),
                merchant=str(payload.get("merchant", "")),
                invoice_id_hex=str(payload.get("invoice_id", "")),
                usd_micro=int(payload["usd_micro"]),
                max_slippage_stroops=int(payload.get("max_slippage_stroops", 0)),
                expires_ledger=int(payload.get("expires_ledger", 0)),
                rail_mode=expected_rail,
            )

    def summary_snapshot(self) -> dict:
        with self._lock:
            return {
                "schema_version": "orbitguard_indexer_v1.0",
                "testnet_contract_id": self.proofs_doc["contract_id"],
                "native_xlm_sac_contract_id": self.proofs_doc["native_xlm_sac_contract_id"],
                "explorer_contract_url": self.proofs_doc["explorer_contract_url"],
                "oracle_snapshot": dict(self.vault.oracle_snapshot or {}),
                "vault_metrics": self.vault.get_metrics(),
                "local_settlements": list(self.vault.receipts_by_seq),
                "blocked_attempts": list(self.vault.blocked_attempts),
                "testnet_transactions": self.proofs_doc["transactions"],
                "testnet_onchain_metrics": self.proofs_doc["onchain_metrics_readback"],
            }


def make_http_handler(facilitator: OrbitGuardX402Facilitator):
    class _Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            return

        def _send_bytes(self, status: int, content_type: str, body: bytes, extra_headers: dict | None = None) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:")
            if extra_headers:
                for hk, hv in extra_headers.items():
                    self.send_header(hk, hv)
            self.end_headers()
            self.wfile.write(body)

        def _send_json(self, status: int, obj: dict, extra_headers: dict | None = None) -> None:
            raw = (json.dumps(obj, sort_keys=True, indent=2, allow_nan=False) + "\n").encode("ascii")
            self._send_bytes(status, "application/json; charset=ascii", raw, extra_headers)

        def do_GET(self) -> None:
            if self.path == "/healthz":
                self._send_json(200, {"ok": True, "service": "orbitguard-x402-facilitator"})
                return
            if self.path == "/v1/indexer/summary":
                self._send_json(200, facilitator.summary_snapshot())
                return
            if self.path == "/":
                snap = facilitator.summary_snapshot()
                svg = render_telemetry_svg(snap)
                page = render_dashboard_html(snap, svg).encode("ascii")
                self._send_bytes(200, "text/html; charset=utf-8", page)
                return
            if self.path in ("/v1/x402/intelligence", "/v1/mpp/token-stream"):
                rail_mode = 1 if self.path.startswith("/v1/mpp/") else 0
                usd_micro = 210_000 if rail_mode == 1 else 840_000
                proof_hdr = self.headers.get("X-Payment-Proof")
                if not proof_hdr:
                    try:
                        chal = facilitator.build_challenge(self.path, usd_micro, rail_mode)
                    except OrbitContractError as exc:
                        self._send_json(503, {"ok": False, "error": exc.name, "code": exc.code})
                        return
                    b64_chal = base64.urlsafe_b64encode(
                        json.dumps(chal, sort_keys=True, separators=(",", ":")).encode("ascii")
                    ).decode("ascii")
                    self._send_json(
                        402,
                        {"status": 402, "message": "Payment Required", "challenge": chal},
                        extra_headers={
                            "X-Payment-Required": b64_chal,
                            "WWW-Authenticate": f'x402 network="stellar:testnet", contract="{facilitator.vault.contract_id}"',
                        },
                    )
                    return
                try:
                    receipt = facilitator.verify_and_settle_header(proof_hdr, self.path, usd_micro, rail_mode)
                except OrbitContractError as exc:
                    self._send_json(403, {"ok": False, "error": exc.name, "code": exc.code, "detail": str(exc)})
                    return
                result_data = (
                    {
                        "stream_tokens": 1024,
                        "meter_unit": "mpp_1k_tokens",
                        "stellar_mixtape_signal": "Protocol 29/30 Soroban MPP metered AI inference stream settled",
                    }
                    if rail_mode == 1
                    else {
                        "oracle_consensus": "Reflector/RedStone/Chainlink median healthy",
                        "stellar_mixtape_signal": "x402 instant Soroban smart-account settlement verified",
                    }
                )
                self._send_json(200, {"ok": True, "receipt": receipt, "data": result_data})
                return
            self._send_json(404, {"ok": False, "error": "not_found"})

    return _Handler


def socketpair_http_get(
    facilitator: OrbitGuardX402Facilitator,
    path: str,
    headers: dict | None = None,
):
    """Kernel socketpair HTTP/1.1 transport so BaseHTTPRequestHandler works even in unshare -n with lo DOWN."""
    import http.client
    import socket

    c_sock, s_sock = socket.socketpair()
    handler_cls = make_http_handler(facilitator)
    dummy_srv = type("_LocalServer", (), {"server_name": "127.0.0.1", "server_port": 0})()

    def _serve_once() -> None:
        try:
            handler_cls(s_sock, ("127.0.0.1", 0), dummy_srv)
        finally:
            try:
                s_sock.close()
            except OSError as exc_close:
                _ = exc_close

    th = threading.Thread(target=_serve_once, daemon=True)
    th.start()
    try:
        hdr_lines = [f"GET {path} HTTP/1.1", "Host: 127.0.0.1", "Connection: close"]
        if headers:
            for hk, hv in headers.items():
                hdr_lines.append(f"{hk}: {hv}")
        c_sock.sendall(("\r\n".join(hdr_lines) + "\r\n\r\n").encode("ascii"))
        resp = http.client.HTTPResponse(c_sock)
        resp.begin()
        body = resp.read()
        return resp.status, resp.headers, body
    finally:
        c_sock.close()
        th.join(timeout=5.0)


def local_http_get(
    facilitator: OrbitGuardX402Facilitator,
    base_url: str | None,
    path: str,
    headers: dict | None = None,
):
    """Issue GET over 127.0.0.1 TCP loopback, falling back seamlessly to kernel socketpair when unshare -n leaves lo DOWN."""
    if base_url:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        url = base_url.rstrip("/") + path
        req = urllib.request.Request(url, headers=dict(headers or {}), method="GET")
        try:
            with opener.open(req, timeout=10) as resp:
                return resp.status, resp.headers, resp.read()
        except urllib.error.HTTPError as err:
            return err.code, err.headers, err.read()
        except (urllib.error.URLError, OSError):
            return socketpair_http_get(facilitator, path, headers=headers)
    return socketpair_http_get(facilitator, path, headers=headers)


class OrbitGuardAgentClient:
    """Autonomous AI agent client negotiating HTTP 402 challenges within its Soroban budget policy."""

    def __init__(self, facilitator: OrbitGuardX402Facilitator, agent_address: str, max_slippage_bps: int = 100):
        self.facilitator = facilitator
        self.agent_address = agent_address
        self.max_slippage_bps = max_slippage_bps

    def call_paid_endpoint(
        self,
        base_url: str | None,
        path: str,
        invoice_override: str | None = None,
        merchant_override: str | None = None,
    ) -> tuple[int, dict]:
        st1, _hdr1, raw1 = local_http_get(self.facilitator, base_url, path)
        doc1 = json.loads(raw1.decode("ascii"))
        if st1 != 402:
            return st1, doc1
        chal_doc = doc1["challenge"]

        quoted = int(chal_doc["quoted_stroops"])
        max_slip = (quoted * (BPS_SCALE + self.max_slippage_bps)) // BPS_SCALE
        proof_payload = {
            "signer": self.agent_address,
            "merchant": merchant_override or chal_doc["merchant"],
            "resource": path,
            "invoice_id": invoice_override or chal_doc["invoice_id"],
            "usd_micro": int(chal_doc["usd_micro"]),
            "max_slippage_stroops": max_slip,
            "expires_ledger": int(chal_doc["expires_ledger"]),
            "rail_mode": int(chal_doc["rail_mode"]),
        }
        hdr = self.facilitator.sign_agent_proof(proof_payload)
        st2, _hdr2, raw2 = local_http_get(self.facilitator, base_url, path, headers={"X-Payment-Proof": hdr})
        return st2, json.loads(raw2.decode("ascii"))


def export_dashboard_bundle(facilitator: OrbitGuardX402Facilitator, raw_out_dir) -> dict:
    out_dir = validate_output_dir(raw_out_dir, check_tmpdir=True)
    snap = facilitator.summary_snapshot()
    svg_txt = render_telemetry_svg(snap)
    html_txt = render_dashboard_html(snap, svg_txt)
    json_txt = json.dumps(snap, indent=2, sort_keys=True, allow_nan=False) + "\n"

    for lbl, content in (("svg", svg_txt), ("html", html_txt), ("json", json_txt)):
        enforce_pure_ascii_and_no_secrets(content, label=lbl)

    p_svg = atomic_write_bytes(out_dir / "orbitguard_telemetry.svg", svg_txt.encode("ascii"), mode=0o644)
    p_html = atomic_write_bytes(out_dir / "index.html", html_txt.encode("ascii"), mode=0o644)
    p_json = atomic_write_bytes(out_dir / "x402_indexer_summary.json", json_txt.encode("ascii"), mode=0o644)
    return {
        "out_dir": str(out_dir),
        "files": [p_html.name, p_svg.name, p_json.name],
    }
