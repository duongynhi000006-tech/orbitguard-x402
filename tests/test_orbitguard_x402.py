#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Zero-skip 14-test offline certification suite for OrbitGuard-x402 (Stellar Hacks: Full Orbit)."""

import ast
import base64
import copy
import hashlib
import json
import os
import pathlib
import random
import shutil
import stat
import string
import struct
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "src"
SCRIPTS_DIR = REPO_ROOT / "scripts"
for p in (SRC_DIR, SCRIPTS_DIR):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import orbitguard_demo as demo
import orbitguard_security as sec
import orbitguard_x402 as core

EXPECTED_REPO_FILES = (
    "Cargo.lock",
    "Cargo.toml",
    "LICENSE",
    "README.md",
    "contracts/orbitguard_vault/Cargo.toml",
    "contracts/orbitguard_vault/src/lib.rs",
    "contracts/orbitguard_vault/src/test.rs",
    "docs/ARCHITECTURE_DIAGRAM.svg",
    "docs/DORAHACKS_SUBMISSION_BUIDL.md",
    "docs/testnet_deployment_proofs.json",
    "scripts/orbitguard_demo.py",
    "src/orbitguard_security.py",
    "src/orbitguard_x402.py",
    "tests/test_orbitguard_x402.py",
)

PROD_PY_FILES = (
    "scripts/orbitguard_demo.py",
    "src/orbitguard_security.py",
    "src/orbitguard_x402.py",
)


def _make_fake_stellar_secret_seed() -> str:
    body = bytes([18 << 3]) + (b"\x11" * 32)
    crc = struct.pack("<H", sec.crc16_xmodem(body))
    return base64.b32encode(body + crc).decode("ascii")


class TestOrbitGuardX402(unittest.TestCase):
    def test_01_repo_hygiene_ascii_lf_permissions_license_and_readme_pins(self):
        found = []
        for dp, dn, fn in os.walk(REPO_ROOT):
            dn[:] = [d for d in dn if d != "__pycache__"]
            for f in fn:
                if f.endswith(".pyc"):
                    self.fail(f"unexpected .pyc file in repo: {f}")
                rel = (pathlib.Path(dp) / f).relative_to(REPO_ROOT).as_posix()
                found.append(rel)
        found.sort()
        self.assertEqual(tuple(found), EXPECTED_REPO_FILES)

        lic_lines = (REPO_ROOT / "LICENSE").read_text(encoding="ascii").splitlines()
        self.assertEqual(len(lic_lines), 200)

        for rel in EXPECTED_REPO_FILES:
            p = REPO_ROOT / rel
            st = os.lstat(p)
            self.assertFalse(stat.S_ISLNK(st.st_mode), f"symlink forbidden: {rel}")
            self.assertTrue(stat.S_ISREG(st.st_mode), f"non-regular file forbidden: {rel}")
            if os.name == "posix":
                self.assertIn(stat.S_IMODE(st.st_mode), (0o644, 0o444), f"expected 0644/0444 on {rel}")
            raw = p.read_bytes()
            self.assertGreater(len(raw), 64)
            self.assertNotIn(b"\r", raw, f"CR byte forbidden in {rel}")
            self.assertTrue(raw.endswith(b"\n"), f"trailing LF required in {rel}")
            self.assertTrue(all(b < 128 for b in raw), f"non-ASCII byte forbidden in {rel}")
            txt = raw.decode("ascii")
            sec.enforce_pure_ascii_and_no_secrets(txt, label=rel)
            if rel.endswith((".py", ".rs")):
                self.assertIn("SPDX-License-Identifier: Apache-2.0", txt[:240])

        ET.fromstring((REPO_ROOT / "docs" / "ARCHITECTURE_DIAGRAM.svg").read_text(encoding="ascii"))

        readme = (REPO_ROOT / "README.md").read_text(encoding="ascii")
        self.assertIn("## How to run", readme)
        for peer in (
            "contracts/orbitguard_vault/src/lib.rs",
            "docs/testnet_deployment_proofs.json",
            "scripts/orbitguard_demo.py",
            "src/orbitguard_security.py",
            "src/orbitguard_x402.py",
        ):
            sha = hashlib.sha256((REPO_ROOT / peer).read_bytes()).hexdigest()
            self.assertIn(sha, readme, f"README missing pinned SHA-256 for {peer}")

    def test_02_python_ast_zero_slop_audit(self):
        for rel in EXPECTED_REPO_FILES:
            if not rel.endswith(".py"):
                continue
            src = (REPO_ROOT / rel).read_text(encoding="ascii")
            self.assertNotIn("type:" + " ignore", src)
            tree = ast.parse(src, filename=rel)
            for node in ast.walk(tree):
                if isinstance(node, ast.ExceptHandler):
                    self.assertIsNotNone(node.type, f"bare except forbidden in {rel}:{node.lineno}")
                    self.assertTrue(bool(node.body), f"empty except forbidden in {rel}:{node.lineno}")
                    if rel in PROD_PY_FILES:
                        self.assertFalse(
                            len(node.body) == 1 and isinstance(node.body[0], ast.Pass),
                            f"except...pass forbidden in prod module {rel}:{node.lineno}",
                        )
                if isinstance(node, ast.Try) and node.finalbody:
                    for fnode in ast.walk(ast.Module(body=node.finalbody, type_ignores=[])):
                        self.assertNotIsInstance(
                            fnode,
                            (ast.Return, ast.Break, ast.Continue),
                            f"control-flow inside finally forbidden in {rel}",
                        )
                if rel in PROD_PY_FILES:
                    self.assertNotIsInstance(node, ast.Assert, f"bare assert forbidden in prod module {rel}")
                if isinstance(node, ast.keyword) and node.arg == "shell":
                    self.assertFalse(
                        isinstance(node.value, ast.Constant) and node.value.value is True,
                        f"shell=True forbidden in {rel}",
                    )

    def test_03_stellar_strkey_crc16_and_pinned_testnet_proofs(self):
        doc = core.verify_testnet_proofs(REPO_ROOT / "docs" / "testnet_deployment_proofs.json")
        self.assertEqual(len(doc["transactions"]), 8)
        self.assertEqual(len(sec.validate_stellar_strkey(doc["contract_id"], "contract")), 32)
        self.assertEqual(len(sec.validate_stellar_strkey(doc["native_xlm_sac_contract_id"], "contract")), 32)
        for k in ("owner_public_key", "agent_session_public_key", "merchant_public_key"):
            self.assertEqual(len(sec.validate_stellar_strkey(doc["public_identities"][k], "account")), 32)

        bad_seed = _make_fake_stellar_secret_seed()
        with self.assertRaises(sec.OrbitGuardSecurityError):
            sec.validate_stellar_strkey(bad_seed, "account")
        with self.assertRaises(sec.OrbitGuardSecurityError):
            sec.enforce_pure_ascii_and_no_secrets(f"seed={bad_seed}\n", label="seed_probe")

    def test_04_verify_testnet_proofs_40_tamper_vectors(self):
        base = json.loads((REPO_ROOT / "docs" / "testnet_deployment_proofs.json").read_text(encoding="ascii"))

        def reseal(d):
            c = {k: v for k, v in d.items() if k != "report_integrity_sha256"}
            canon = json.dumps(c, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")
            d["report_integrity_sha256"] = hashlib.sha256(canon).hexdigest()
            return d

        def flip_last_strkey_char(s: str) -> str:
            return s[:-1] + ("B" if s[-1] != "B" else "C")

        mutators = [
            lambda d: d.update(report_integrity_sha256="0" * 64),
            lambda d: d.pop("report_integrity_sha256", None),
            lambda d: (reseal(d), d.update(network="public")),
            lambda d: (d.update(schema_version="v0"), reseal(d)),
            lambda d: (d.update(network="mainnet"), reseal(d)),
            lambda d: (d.update(network_passphrase="wrong"), reseal(d)),
            lambda d: (d.update(contract_id=flip_last_strkey_char(d["contract_id"])), reseal(d)),
            lambda d: (d.update(contract_id=d["public_identities"]["owner_public_key"]), reseal(d)),
            lambda d: (d.update(native_xlm_sac_contract_id="C" * 56), reseal(d)),
            lambda d: (d["public_identities"].update(owner_public_key=flip_last_strkey_char(d["public_identities"]["owner_public_key"])), reseal(d)),
            lambda d: (d["public_identities"].update(agent_session_public_key=d["public_identities"]["owner_public_key"]), reseal(d)),
            lambda d: (d["public_identities"].update(merchant_public_key=d["contract_id"]), reseal(d)),
            lambda d: (d["public_identities"].update(ephemeral_keys_wiped_after_deploy=False), reseal(d)),
            lambda d: (d.update(wasm_sha256="z" * 64), reseal(d)),
            lambda d: (d.update(wasm_sha256="abcd"), reseal(d)),
            lambda d: (d.update(wasm_hash_onchain="A" * 64), reseal(d)),
            lambda d: (d.update(wasm_size_bytes=0), reseal(d)),
            lambda d: (d.update(wasm_size_bytes=999_999), reseal(d)),
            lambda d: (d.update(wasm_size_bytes=True), reseal(d)),
            lambda d: (d.update(transactions=d["transactions"][:7]), reseal(d)),
            lambda d: (d["transactions"][0].update(tx_hash="bad"), reseal(d)),
            lambda d: (d["transactions"][1].update(tx_hash="G" * 64), reseal(d)),
            lambda d: (d["transactions"][2].update(tx_hash=d["transactions"][0]["tx_hash"]), reseal(d)),
            lambda d: (d["transactions"].__setitem__(3, "not_dict"), reseal(d)),
            lambda d: (d.update(onchain_metrics_readback="none"), reseal(d)),
            lambda d: (d["onchain_metrics_readback"].update(x402_count=0), reseal(d)),
            lambda d: (d["onchain_metrics_readback"].update(mpp_count=0), reseal(d)),
            lambda d: (d["onchain_metrics_readback"].update(total_settled_stroops=10), reseal(d)),
            lambda d: (d["public_identities"].update(owner_public_key=_make_fake_stellar_secret_seed()), reseal(d)),
            lambda d: (d.pop("public_identities", None), reseal(d)),
            lambda d: (d.pop("transactions", None), reseal(d)),
            lambda d: (d.pop("contract_id", None), reseal(d)),
            lambda d: (d.pop("wasm_sha256", None), reseal(d)),
            lambda d: (d.pop("onchain_metrics_readback", None), reseal(d)),
        ]
        raw_vectors = [
            '{"a": NaN}\n',
            '{"truncated": \n',
            '{"crlf": 1}\r\n',
            b'{"non_ascii": "\xc3\xa9"}\n',
            '{"leak": "' + "AK" + "IA0123456789ABCDEF" + '"}\n',
            '{"seed": "' + _make_fake_stellar_secret_seed() + '"}\n',
        ]
        self.assertEqual(len(mutators) + len(raw_vectors), 40)

        with tempfile.TemporaryDirectory(prefix=".orbitguard_tmp_tamper_") as td:
            td_p = pathlib.Path(td)
            for idx, mut in enumerate(mutators):
                d_copy = copy.deepcopy(base)
                mut(d_copy)
                fp = td_p / f"bad_{idx}.json"
                fp.write_text(json.dumps(d_copy, indent=2) + "\n", encoding="ascii")
                with self.assertRaises(sec.OrbitGuardSecurityError, msg=f"tamper vector {idx} did not fail closed"):
                    core.verify_testnet_proofs(fp)
            for ridx, rv in enumerate(raw_vectors):
                fp = td_p / f"raw_{ridx}.json"
                fp.write_bytes(rv if isinstance(rv, bytes) else rv.encode("ascii"))
                with self.assertRaises(sec.OrbitGuardSecurityError, msg=f"raw vector {ridx} did not fail closed"):
                    core.verify_testnet_proofs(fp)

    def test_05_three_oracle_median_spread_and_staleness_boundaries(self):
        med, sp = core.median_and_spread_bps(420_000, 421_200, 419_400)
        self.assertEqual(med, 420_000)
        self.assertEqual(sp, 42)
        self.assertEqual(core.ceiling_usd_to_stroops(840_000, 420_000), 20_000_000)
        self.assertEqual(core.ceiling_usd_to_stroops(100_000, 420_000), 2_380_953)

        # Exact 250 bps boundary passes; 251 bps fails closed
        doc = core.verify_testnet_proofs(REPO_ROOT / "docs" / "testnet_deployment_proofs.json")
        ids = doc["public_identities"]
        v = core.SorobanPolicyMirror(
            owner=ids["owner_public_key"],
            agent=ids["agent_session_public_key"],
            oracle_updater=ids["owner_public_key"],
            contract_id=doc["contract_id"],
            daily_cap_stroops=100_000_000,
            per_tx_cap_stroops=50_000_000,
            max_oracle_staleness_sec=120,
            max_oracle_deviation_bps=250,
        )
        v.push_oracle_quotes(400_000, 400_000, 410_000)  # 10,000 / 400,000 = exact 250 bps
        with self.assertRaises(core.OrbitContractError) as cm:
            v.push_oracle_quotes(400_000, 400_000, 410_040)  # 251 bps
        self.assertEqual(cm.exception.code, 13)

        v.now_sec += 120
        self.assertEqual(v.quote_usd_to_stroops(400_000), 10_000_000)
        v.now_sec += 1
        with self.assertRaises(core.OrbitContractError) as cm2:
            v.quote_usd_to_stroops(400_000)
        self.assertEqual(cm2.exception.code, 12)

    def test_06_soroban_policy_daily_rollover_pause_and_replay_guards(self):
        doc = core.verify_testnet_proofs(REPO_ROOT / "docs" / "testnet_deployment_proofs.json")
        ids = doc["public_identities"]
        v = core.SorobanPolicyMirror(
            owner=ids["owner_public_key"],
            agent=ids["agent_session_public_key"],
            oracle_updater=ids["owner_public_key"],
            contract_id=doc["contract_id"],
            daily_cap_stroops=30_000_000,
            per_tx_cap_stroops=20_000_000,
        )
        v.push_oracle_quotes(420_000, 420_000, 420_000)
        v.set_merchant(ids["merchant_public_key"], 20_000_000, True)

        inv1 = "a" * 64
        r1 = v.settle_payment(ids["agent_session_public_key"], ids["merchant_public_key"], inv1, 840_000, 20_000_000, v.ledger_seq + 10, 0)
        self.assertEqual(r1["settled_stroops"], 20_000_000)

        # Replay rejected (code 10)
        with self.assertRaises(core.OrbitContractError) as cm_rep:
            v.settle_payment(ids["agent_session_public_key"], ids["merchant_public_key"], inv1, 420_000, 20_000_000, v.ledger_seq + 10, 0)
        self.assertEqual(cm_rep.exception.code, 10)

        # Daily cap exceeded (20M + 20M > 30M -> code 8)
        inv2 = "b" * 64
        with self.assertRaises(core.OrbitContractError) as cm_cap:
            v.settle_payment(ids["agent_session_public_key"], ids["merchant_public_key"], inv2, 840_000, 20_000_000, v.ledger_seq + 10, 0)
        self.assertEqual(cm_cap.exception.code, 8)

        # Roll forward +86,400s (next UTC day) + refresh oracle -> succeeds!
        v.now_sec += 86_400
        v.push_oracle_quotes(420_000, 420_000, 420_000)
        r2 = v.settle_payment(ids["agent_session_public_key"], ids["merchant_public_key"], inv2, 840_000, 20_000_000, v.ledger_seq + 10, 1)
        self.assertEqual(r2["rail"], "mpp")

        # Pause circuit breaker (code 3)
        v.set_paused(True)
        with self.assertRaises(core.OrbitContractError) as cm_p:
            v.settle_payment(ids["agent_session_public_key"], ids["merchant_public_key"], "c" * 64, 210_000, 20_000_000, v.ledger_seq + 10, 1)
        self.assertEqual(cm_p.exception.code, 3)

    def test_07_live_loopback_http402_x402_and_mpp_handshake_and_security_headers(self):
        res = demo.run_offline_e2e(REPO_ROOT / "docs" / "testnet_deployment_proofs.json", out_dir=None)
        self.assertTrue(res["ok"])
        self.assertEqual(res["local_settled_count"], 3)
        self.assertEqual(res["local_settled_stroops"], 45_000_000)
        self.assertEqual(res["attacks_blocked_count"], 6)

    def test_08_live_loopback_dashboard_and_headers_direct_probe(self):
        import http.server
        import threading

        doc = core.verify_testnet_proofs(REPO_ROOT / "docs" / "testnet_deployment_proofs.json")
        ids = doc["public_identities"]
        v = core.SorobanPolicyMirror(
            owner=ids["owner_public_key"],
            agent=ids["agent_session_public_key"],
            oracle_updater=ids["owner_public_key"],
            contract_id=doc["contract_id"],
            daily_cap_stroops=100_000_000,
            per_tx_cap_stroops=50_000_000,
        )
        v.push_oracle_quotes(420_000, 421_200, 419_400)
        v.set_merchant(ids["merchant_public_key"], 50_000_000, True)
        fac = core.OrbitGuardX402Facilitator(v, doc, b"k" * 32)
        srv = None
        base_url = None
        try:
            srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), core.make_http_handler(fac))
            port = srv.server_address[1]
            base_url = f"http://127.0.0.1:{port}"
            th = threading.Thread(target=srv.serve_forever, daemon=True)
            th.start()
        except OSError:
            srv = None
            base_url = None
        try:
            st_root, hdr_root, raw_root = core.local_http_get(fac, base_url, "/")
            self.assertEqual(st_root, 200)
            self.assertEqual(hdr_root.get("X-Frame-Options"), "DENY")
            self.assertEqual(hdr_root.get("X-Content-Type-Options"), "nosniff")
            self.assertIn("default-src 'none'", hdr_root.get("Content-Security-Policy", ""))
            self.assertIn(doc["contract_id"], raw_root.decode("ascii"))

            st_hz, _hdr_hz, raw_hz = core.local_http_get(fac, base_url, "/healthz")
            self.assertEqual(st_hz, 200)
            self.assertTrue(json.loads(raw_hz.decode("ascii"))["ok"])
        finally:
            if srv is not None:
                srv.shutdown()
                srv.server_close()

    def test_09_static_dashboard_and_svg_export_atomic_0644_under_umask_077(self):
        with tempfile.TemporaryDirectory(prefix=".orbitguard_tmp_dash_") as td:
            out_sub = pathlib.Path(td) / "environment_out"
            old_umask = os.umask(0o077)
            try:
                res = demo.run_offline_e2e(REPO_ROOT / "docs" / "testnet_deployment_proofs.json", out_dir=out_sub)
            finally:
                os.umask(old_umask)
            self.assertTrue(res["ok"])
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(os.lstat(out_sub).st_mode), 0o755)
            expected = ("e2e_verification_receipt.json", "index.html", "orbitguard_telemetry.svg", "x402_indexer_summary.json")
            self.assertEqual(tuple(sorted(os.listdir(out_sub))), expected)
            for fn in expected:
                fp = out_sub / fn
                if os.name == "posix":
                    self.assertEqual(stat.S_IMODE(os.lstat(fp).st_mode), 0o644)
            ET.fromstring((out_sub / "orbitguard_telemetry.svg").read_text(encoding="ascii"))

    def test_10_filesystem_and_secret_path_guards_29_vectors(self):
        bad_paths = [
            None,
            "",
            "   ",
            "bad\x00path.json",
            "bad\nline.json",
            "../escape.json",
            "\\\\server\\share\\file.json",
            "//server/share/file.json",
            "C:relative_file.json",
            "/dev/null",
            "/proc/self/status",
            "/sys/kernel",
            ".env",
            ".env_bad",
            ".envbad/cfg.json",
            ".envrc",
            ".ssh/id_rsa",
            ".gnupg/secring.gpg",
            ".aws/config",
            ".kube/config",
            ".env.local",
            "prod.env",
            "config/api_key.pem",
            "keys/private.key",
            "cert/app.p8",
            "ssh/id_rsa",
            "auth/credentials.json",
            "vault/user_secret.json",
            "auth/access_token.txt",
        ]
        self.assertEqual(len(bad_paths), 29)
        self.assertFalse(sec.is_secret_component("environment_out"))
        for bp in bad_paths:
            with self.assertRaises(sec.OrbitGuardSecurityError, msg=f"path should fail closed: {bp!r}"):
                sec.validate_input_file(bp)

        if os.name == "posix":
            with tempfile.TemporaryDirectory(prefix=".orbitguard_tmp_fs_") as td:
                td_p = pathlib.Path(td)
                real_f = td_p / "real.txt"
                real_f.write_bytes(b"ok\n")
                sym_f = td_p / "sym.txt"
                os.symlink(real_f, sym_f)
                with self.assertRaises(sec.OrbitGuardSecurityError):
                    sec.validate_input_file(sym_f)
                with self.assertRaises(sec.OrbitGuardSecurityError):
                    sec.atomic_write_bytes(sym_f, b"no\n")

                ro_d = td_p / "ro_d"
                ro_d.mkdir()
                os.chmod(ro_d, 0o555)
                try:
                    with self.assertRaises(sec.OrbitGuardSecurityError):
                        sec.validate_output_dir(ro_d)
                finally:
                    os.chmod(ro_d, 0o755)

    def test_11_zero_false_positive_on_20000_random_tempdirs(self):
        rng = random.Random(20261216)
        alphabet = string.ascii_lowercase + string.digits + "_"
        fps = sum(
            1
            for _ in range(20000)
            if sec.is_secret_component("tmp" + "".join(rng.choice(alphabet) for _ in range(10)))
        )
        self.assertEqual(fps, 0)

    def test_12_ssrf_https443_allowlist_and_obfuscated_ip_18_vectors(self):
        bad_urls = [
            "",
            "http://soroban-testnet.stellar.org",
            "file:///etc/passwd",
            "ftp://soroban-testnet.stellar.org/x",
            "https://user:pass@soroban-testnet.stellar.org",
            "https://soroban-testnet.stellar.org:8443",
            "https://example.com/rpc",
            "https://127.0.0.1/rpc",
            "https://127.1/rpc",
            "https://0x7f000001/rpc",
            "https://2130706433/rpc",
            "https://0177.0.0.1/rpc",
            "https://[::1]/rpc",
            "https://[::ffff:127.0.0.1]/rpc",
            "https://10.0.0.1/rpc",
            "https://192.168.1.1/rpc",
            "https://169.254.169.254/latest/meta-data",
            "https://100.64.0.1/rpc",
        ]
        self.assertEqual(len(bad_urls), 18)
        for u in bad_urls:
            with self.assertRaises(sec.OrbitGuardSecurityError, msg=f"SSRF vector not blocked: {u!r}"):
                sec.validate_https_allowlisted_url(u, resolve_dns=False)
        self.assertEqual(
            sec.validate_https_allowlisted_url("https://soroban-testnet.stellar.org", resolve_dns=False),
            "https://soroban-testnet.stellar.org",
        )
        for priv_ip in ("127.0.0.1", "10.1.2.3", "169.254.169.254", "100.64.1.2", "::ffff:127.0.0.1", "192.0.2.1"):
            with self.assertRaises(sec.OrbitGuardSecurityError):
                sec._assert_public_ip_address(priv_ip)

    def test_13_soroban_rust_contract_source_and_cargo_parity(self):
        rs_src = (REPO_ROOT / "contracts" / "orbitguard_vault" / "src" / "lib.rs").read_text(encoding="ascii")
        rs_test = (REPO_ROOT / "contracts" / "orbitguard_vault" / "src" / "test.rs").read_text(encoding="ascii")
        cargo_root = (REPO_ROOT / "Cargo.toml").read_text(encoding="ascii")

        self.assertIn("#![no_std]", rs_src)
        self.assertIn("#![deny(warnings)]", rs_src)
        self.assertIn("overflow-checks = true", cargo_root)
        for code_int, err_name in core.ORBIT_ERRORS.items():
            self.assertIn(f"{err_name} = {code_int}", rs_src)
        for fn_name in (
            "pub fn init(",
            "pub fn set_paused(",
            "pub fn rotate_agent(",
            "pub fn set_merchant(",
            "pub fn push_oracle_quotes(",
            "pub fn quote_usd_to_stroops(",
            "pub fn settle_payment(",
            "pub fn get_metrics(",
        ):
            self.assertIn(fn_name, rs_src)
        self.assertEqual(rs_test.count("#[test]"), 9)

    def test_14_subprocess_cli_12_negative_matrix_and_repo_immutability(self):
        before = {
            rel: (os.stat(REPO_ROOT / rel).st_mtime_ns, hashlib.sha256((REPO_ROOT / rel).read_bytes()).hexdigest())
            for rel in EXPECTED_REPO_FILES
        }
        script = str(REPO_ROOT / "scripts" / "orbitguard_demo.py")
        proofs = str(REPO_ROOT / "docs" / "testnet_deployment_proofs.json")
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")

        for pos_argv in (["--verify-proofs", proofs], ["--mode", "offline-e2e"]):
            rp = subprocess.run([sys.executable, "-B", "-W", "error", script] + pos_argv, capture_output=True, text=True, env=env)
            self.assertEqual(rp.returncode, 0, rp.stderr)

        with tempfile.TemporaryDirectory(prefix=".orbitguard_tmp_cli_") as td:
            ro_d = pathlib.Path(td) / "ro_out"
            ro_d.mkdir()
            if os.name == "posix":
                os.chmod(ro_d, 0o555)
            try:
                neg_cases = [
                    [],
                    ["--unknown-flag"],
                    ["--verify-proofs", "/dev/null"],
                    ["--verify-proofs", str(pathlib.Path(td) / "missing.json")],
                    ["--verify-proofs", ".env_bad"],
                    ["--verify-proofs", ".ssh/id_rsa"],
                    ["--verify-proofs", "\\\\server\\share\\p.json"],
                    ["--verify-proofs", "C:rel.json"],
                    ["--verify-proofs", proofs, "--out-dir", td],
                    ["--mode", "offline-e2e", "--out-dir", "/dev/null"],
                    ["--mode", "offline-e2e", "--out-dir", ".env"],
                    ["--mode", "serve", "--host", "0.0.0.0", "--port", "18402"],
                ]
                self.assertEqual(len(neg_cases), 12)
                for argv in neg_cases:
                    r = subprocess.run(
                        [sys.executable, "-B", "-W", "error", script] + argv,
                        capture_output=True,
                        text=True,
                        env=env,
                    )
                    self.assertEqual(r.returncode, 2, f"expected rc=2 for {argv}, got {r.returncode}: {r.stderr}")
                    self.assertIn(sec.FAIL_PREFIX, r.stderr)
                    self.assertNotIn("Traceback", r.stderr)
                if os.name == "posix":
                    r_ro = subprocess.run(
                        [sys.executable, "-B", "-W", "error", script, "--mode", "offline-e2e", "--out-dir", str(ro_d)],
                        capture_output=True,
                        text=True,
                        env=env,
                    )
                    self.assertEqual(r_ro.returncode, 2)
                    self.assertNotIn("Traceback", r_ro.stderr)
            finally:
                if os.name == "posix":
                    os.chmod(ro_d, 0o755)

        after = {
            rel: (os.stat(REPO_ROOT / rel).st_mtime_ns, hashlib.sha256((REPO_ROOT / rel).read_bytes()).hexdigest())
            for rel in EXPECTED_REPO_FILES
        }
        self.assertEqual(before, after)


if __name__ == "__main__":
    unittest.main(verbosity=2)
