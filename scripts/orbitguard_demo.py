#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""One-command runnable CLI for OrbitGuard-x402: offline E2E HTTP 402 demo, live Testnet RPC check, & dashboard."""

import argparse
import hashlib
import http.server
import json
import pathlib
import sys
import threading

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from orbitguard_security import (
    FAIL_PREFIX,
    OrbitGuardSecurityError,
    atomic_write_bytes,
    enforce_pure_ascii_and_no_secrets,
    fail_closed,
    post_allowlisted_json_rpc,
    validate_output_dir,
    validate_tmpdir_if_set,
)
from orbitguard_x402 import (
    OrbitContractError,
    OrbitGuardAgentClient,
    OrbitGuardX402Facilitator,
    SorobanPolicyMirror,
    export_dashboard_bundle,
    local_http_get,
    verify_testnet_proofs,
)

DEFAULT_PROOFS_PATH = REPO_ROOT / "docs" / "testnet_deployment_proofs.json"


def run_offline_e2e(proofs_path, out_dir=None) -> dict:
    validate_tmpdir_if_set()
    proofs = verify_testnet_proofs(proofs_path)
    idents = proofs["public_identities"]

    vault = SorobanPolicyMirror(
        owner=idents["owner_public_key"],
        agent=idents["agent_session_public_key"],
        oracle_updater=idents["owner_public_key"],
        contract_id=proofs["contract_id"],
        daily_cap_stroops=50_000_000,   # 5.0 XLM daily budget for E2E cap test
        per_tx_cap_stroops=30_000_000,  # 3.0 XLM per-tx cap
        max_oracle_staleness_sec=120,
        max_oracle_deviation_bps=250,
        vault_balance_stroops=250_000_000,
    )
    vault.push_oracle_quotes(420_000, 421_200, 419_400)
    vault.set_merchant(idents["merchant_public_key"], 25_000_000, True)

    ephemeral_hmac = hashlib.sha256(b"orbitguard-ephemeral-local-demo-session").digest()
    facilitator = OrbitGuardX402Facilitator(vault, proofs, ephemeral_hmac)
    agent = OrbitGuardAgentClient(facilitator, idents["agent_session_public_key"])

    server = None
    base_url = None
    try:
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _make_handler_safe(facilitator))
        port = server.server_address[1]
        base_url = f"http://127.0.0.1:{port}"
        th = threading.Thread(target=server.serve_forever, daemon=True)
        th.start()
    except OSError:
        server = None
        base_url = None
    try:
        # 1. Happy-path x402 ($0.84 -> 2.0 XLM = 20,000,000 stroops)
        st1, r1 = agent.call_paid_endpoint(base_url, "/v1/x402/intelligence")
        if st1 != 200 or not r1.get("ok"):
            raise fail_closed(f"x402 happy path failed: status={st1} body={r1}")
        first_inv = r1["receipt"]["invoice_id"]

        # 2. Happy-path MPP metered token stream ($0.21 -> 0.5 XLM = 5,000,000 stroops)
        st2, r2 = agent.call_paid_endpoint(base_url, "/v1/mpp/token-stream")
        if st2 != 200 or not r2.get("ok"):
            raise fail_closed(f"MPP stream happy path failed: status={st2} body={r2}")

        # 3. Second x402 payment ($0.84 -> 2.0 XLM; cumulative = 4.5 XLM <= 5.0 XLM daily cap)
        st3, r3 = agent.call_paid_endpoint(base_url, "/v1/x402/intelligence")
        if st3 != 200 or not r3.get("ok"):
            raise fail_closed(f"second x402 payment failed: status={st3} body={r3}")

        # 4. 6-Vector Red-Team Attack Battery (all 6 must fail closed!)
        attacks_blocked = []

        # Attack 1: Replay first invoice_id
        st_rep, b_rep = agent.call_paid_endpoint(base_url, "/v1/x402/intelligence", invoice_override=first_inv)
        if st_rep != 403 or b_rep.get("error") != "InvoiceReplay":
            raise fail_closed(f"Attack 1 (InvoiceReplay) not blocked: {st_rep} {b_rep}")
        attacks_blocked.append("InvoiceReplay")

        # Attack 2: Rogue unapproved merchant (owner address is not an approved merchant)
        st_rog, b_rog = agent.call_paid_endpoint(
            base_url, "/v1/mpp/token-stream", merchant_override=idents["owner_public_key"]
        )
        if st_rog != 403 or b_rog.get("error") != "MerchantNotApproved":
            raise fail_closed(f"Attack 2 (MerchantNotApproved) not blocked: {st_rog} {b_rog}")
        attacks_blocked.append("MerchantNotApproved")

        # Attack 3: Daily budget exhaustion (4.5 XLM spent + 2.0 XLM = 6.5 XLM > 5.0 XLM daily cap!)
        st_cap, b_cap = agent.call_paid_endpoint(base_url, "/v1/x402/intelligence")
        if st_cap != 403 or b_cap.get("error") != "DailyCapExceeded":
            raise fail_closed(f"Attack 3 (DailyCapExceeded) not blocked: {st_cap} {b_cap}")
        attacks_blocked.append("DailyCapExceeded")

        # Attack 4: Tampered agent session signature
        st_tmp, _hdr_tmp, _raw_tmp = local_http_get(
            facilitator, base_url, "/v1/mpp/token-stream", headers={"X-Payment-Proof": "dGFtcGVyZWQ="}
        )
        if st_tmp != 403:
            raise fail_closed(f"Attack 4 (TamperedProof) expected 403, got {st_tmp}")
        attacks_blocked.append("TamperedAgentSignature")

        # Attack 5: Divergent manipulated oracle (> 250 bps spread)
        oracle_blocked = False
        try:
            vault.push_oracle_quotes(420_000, 420_500, 460_000)
        except OrbitContractError as exc:
            if exc.code == 13:
                oracle_blocked = True
        if not oracle_blocked:
            raise fail_closed("Attack 5 (OracleDeviationExceeded) not blocked")
        attacks_blocked.append("OracleDeviationExceeded")

        # Attack 6: Stale oracle (> 120s old -> HTTP 503 fail-closed challenge refusal)
        vault.now_sec += 125
        st_stl, _hdr_stl, _raw_stl = local_http_get(facilitator, base_url, "/v1/mpp/token-stream")
        if st_stl != 503:
            raise fail_closed(f"Attack 6 (OracleStale) expected 503, got {st_stl}")
        attacks_blocked.append("OracleStale")
        vault.now_sec -= 125

        exported = None
        if out_dir is not None:
            exported = export_dashboard_bundle(facilitator, out_dir)
            receipt_obj = {
                "ok": True,
                "mode": "offline-e2e",
                "testnet_contract_id": proofs["contract_id"],
                "settled_payments": 3,
                "settled_stroops_total": 45_000_000,
                "attacks_blocked": attacks_blocked,
                "dashboard_files": exported["files"],
            }
            rec_txt = json.dumps(receipt_obj, indent=2, sort_keys=True, allow_nan=False) + "\n"
            enforce_pure_ascii_and_no_secrets(rec_txt, label="e2e_receipt")
            atomic_write_bytes(pathlib.Path(exported["out_dir"]) / "e2e_verification_receipt.json", rec_txt.encode("ascii"), mode=0o644)

        return {
            "ok": True,
            "testnet_contract_id": proofs["contract_id"],
            "testnet_tx_count": len(proofs["transactions"]),
            "local_settled_count": 3,
            "local_settled_stroops": 45_000_000,
            "attacks_blocked_count": len(attacks_blocked),
            "attacks_blocked": attacks_blocked,
            "exported": exported,
        }
    finally:
        if server is not None:
            server.shutdown()
            server.server_close()


def _make_handler_safe(facilitator):
    from orbitguard_x402 import make_http_handler

    return make_http_handler(facilitator)


def _no_proxy_opener():
    import urllib.request

    return urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _http_req(url: str, headers: dict):
    import urllib.request

    return urllib.request.Request(url, headers=headers, method="GET")


def _expect_http_err(opener, req) -> int:
    import urllib.error

    try:
        with opener.open(req, timeout=10) as resp:
            return resp.status
    except urllib.error.HTTPError as err:
        _ = err.read()
        return err.code


def run_live_testnet_rpc_check(proofs_path) -> dict:
    proofs = verify_testnet_proofs(proofs_path)
    rpc_url = proofs["rpc_url"]
    health = post_allowlisted_json_rpc(rpc_url, {"jsonrpc": "2.0", "id": 1, "method": "getHealth"})
    status = (health.get("result") or {}).get("status")
    if status != "healthy":
        raise fail_closed(f"Stellar Testnet RPC unhealthy: {health}")

    verified_txs = []
    for item in proofs["transactions"]:
        tx_h = item["tx_hash"]
        res = post_allowlisted_json_rpc(
            rpc_url,
            {"jsonrpc": "2.0", "id": 2, "method": "getTransaction", "params": {"hash": tx_h}},
        )
        tx_status = (res.get("result") or {}).get("status")
        if tx_status != "SUCCESS":
            raise fail_closed(f"Testnet tx {tx_h} ({item['step']}) status={tx_status!r} != 'SUCCESS'")
        verified_txs.append({"step": item["step"], "tx_hash": tx_h, "ledger": (res.get("result") or {}).get("ledger")})
    return {
        "ok": True,
        "rpc_status": status,
        "contract_id": proofs["contract_id"],
        "verified_onchain_transactions": len(verified_txs),
        "transactions": verified_txs,
    }


def run_interactive_server(proofs_path, host: str, port: int) -> int:
    if host != "127.0.0.1":
        raise fail_closed("interactive demo server binds strictly to 127.0.0.1 loopback by default")
    if port < 1024 or port > 65535:
        raise fail_closed("port must be in 1024..65535")
    proofs = verify_testnet_proofs(proofs_path)
    idents = proofs["public_identities"]
    vault = SorobanPolicyMirror(
        owner=idents["owner_public_key"],
        agent=idents["agent_session_public_key"],
        oracle_updater=idents["owner_public_key"],
        contract_id=proofs["contract_id"],
        daily_cap_stroops=500_000_000,
        per_tx_cap_stroops=100_000_000,
    )
    vault.push_oracle_quotes(420_000, 421_200, 419_400)
    vault.set_merchant(idents["merchant_public_key"], 50_000_000, True)
    facilitator = OrbitGuardX402Facilitator(
        vault, proofs, hashlib.sha256(b"orbitguard-local-interactive").digest()
    )
    srv = http.server.ThreadingHTTPServer((host, port), _make_handler_safe(facilitator))
    print(f"ORBITGUARD_SERVER_LISTENING: http://{host}:{port}/")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        sys.stdout.write("ORBITGUARD_SERVER_STOPPED\n")
    finally:
        srv.server_close()
    return 0


def _build_parser() -> argparse.ArgumentParser:
    class _Parser(argparse.ArgumentParser):
        def error(self, message):
            raise fail_closed(f"CLI argument error: {message}")

    ap = _Parser(description=__doc__)
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--verify-proofs", metavar="JSON_PATH", help="verify pinned Stellar Testnet deployment proofs")
    g.add_argument(
        "--mode",
        choices=("offline-e2e", "live-testnet-rpc", "serve"),
        help="run offline E2E x402/MPP + 6-attack demo, live Stellar Testnet RPC check, or 127.0.0.1 dashboard",
    )
    ap.add_argument("--proofs", default=str(DEFAULT_PROOFS_PATH), help="path to testnet_deployment_proofs.json")
    ap.add_argument("--out-dir", metavar="DIR", help="optional directory to export dashboard HTML/SVG/JSON")
    ap.add_argument("--host", default="127.0.0.1", help="loopback bind address for --mode serve")
    ap.add_argument("--port", type=int, default=18402, help="TCP port for --mode serve (1024..65535)")
    return ap


def main(argv=None) -> int:
    try:
        ap = _build_parser()
        args = ap.parse_args(argv)
        if args.verify_proofs is not None:
            if args.out_dir is not None:
                raise fail_closed("--out-dir cannot be combined with --verify-proofs")
            doc = verify_testnet_proofs(args.verify_proofs)
            print(f"ORBITGUARD_PROOFS_VERIFIED_OK: contract_id={doc['contract_id']} txs={len(doc['transactions'])}")
            return 0
        if args.mode == "offline-e2e":
            res = run_offline_e2e(args.proofs, out_dir=args.out_dir)
            print(json.dumps(res, sort_keys=True))
            return 0
        if args.mode == "live-testnet-rpc":
            if args.out_dir is not None:
                validate_output_dir(args.out_dir, check_tmpdir=True)
            res = run_live_testnet_rpc_check(args.proofs)
            if args.out_dir is not None:
                raw = (json.dumps(res, indent=2, sort_keys=True) + "\n").encode("ascii")
                atomic_write_bytes(pathlib.Path(args.out_dir) / "live_testnet_rpc_receipt.json", raw, mode=0o644)
            print(json.dumps(res, sort_keys=True))
            return 0
        if args.mode == "serve":
            return run_interactive_server(args.proofs, args.host, args.port)
        raise fail_closed("unsupported execution mode")
    except OrbitGuardSecurityError as exc:
        sys.stderr.write(f"{exc}\n")
        return 2
    except Exception as exc:
        sys.stderr.write(f"{FAIL_PREFIX} unexpected error: {exc}\n")
        return 2


if __name__ == "__main__":
    sys.exit(main())
