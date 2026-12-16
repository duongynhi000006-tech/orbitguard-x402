#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Fail-closed filesystem, Stellar StrKey CRC16, secret-seed, and HTTPS:443 SSRF guards."""

import base64
import ipaddress
import json
import os
import pathlib
import re
import socket
import ssl
import stat
import struct
import urllib.error
import urllib.parse
import urllib.request
import uuid

FAIL_PREFIX = "ORBITGUARD_FAIL_CLOSED:"

ALLOWED_STELLAR_TESTNET_HOSTS = frozenset(
    {
        "soroban-testnet.stellar.org",
        "horizon-testnet.stellar.org",
    }
)

_EXACT_SECRET_NAMES = frozenset(
    {
        ".env",
        ".envrc",
        ".ssh",
        ".gnupg",
        ".aws",
        ".kube",
        ".docker",
        ".netrc",
        ".npmrc",
        ".pypirc",
        ".pgpass",
        "id_rsa",
        "id_dsa",
        "id_ecdsa",
        "id_ed25519",
        "authorized_keys",
        "known_hosts",
        "credentials.json",
        "service-account.json",
    }
)
_SECRET_EXTS = frozenset({".key", ".pem", ".p12", ".pfx", ".p8", ".keystore", ".kdbx"})
_SECRET_TOKENS = frozenset(
    {
        "secret",
        "secrets",
        "token",
        "tokens",
        "apikey",
        "password",
        "passwd",
        "credential",
        "credentials",
        "privatekey",
        "oauth",
        "keyring",
    }
)
_TMPDIR_COMP_RE = re.compile(r"^(?:tmp|temp|\.orbitguard_(?:tmp|probe)_)[a-z0-9_-]{4,}$", re.IGNORECASE)
_HIDDEN_VAULT_DIR_RE = re.compile(
    r"^\.[a-z0-9_-]*(?:dao|wallet|vault|soroban|stellar|gcloud|azure|solana)[a-z0-9_-]*$",
    re.IGNORECASE,
)
_WIN_DRIVE_REL_RE = re.compile(r"^[A-Za-z]:(?![\\/])")
_VFS_PREFIXES = ("/dev/", "/proc/", "/sys/")
_VFS_EXACT = frozenset({"/dev", "/proc", "/sys"})

_PUBLIC_CREDENTIAL_PATTERNS = (
    re.compile(r"\b" + "AI" + r"za[0-9A-Za-z_-]{30,}\b"),
    re.compile(r"\b" + "AK" + r"IA[0-9A-Z]{16}\b"),
    re.compile(r"\b(?:" + "gh" + r"p_[0-9A-Za-z]{30,}|github_" + r"pat_[0-9A-Za-z_]{30,})\b"),
    re.compile(r"\b" + "sk" + r"-[0-9A-Za-z_-]{32,}\b"),
    re.compile("-----BEGIN " + r"[A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"\bS[A-Z2-7]{55}\b"),
)
_OBFUSCATED_IPV4_RE = re.compile(
    r"^(?:0x[0-9a-fA-F]+|\d+|0[0-7]+(?:\.[0-9a-fA-FxX]+){1,3}|\d+\.\d+|\d+\.\d+\.\d+)$"
)


class OrbitGuardSecurityError(RuntimeError):
    """Raised on any fail-closed path, StrKey, secret, or SSRF violation."""


def fail_closed(reason: str) -> OrbitGuardSecurityError:
    msg = str(reason).strip()
    if not msg.startswith(FAIL_PREFIX):
        msg = f"{FAIL_PREFIX} {msg}"
    return OrbitGuardSecurityError(msg)


def crc16_xmodem(payload: bytes) -> int:
    crc = 0x0000
    for byte in payload:
        crc ^= byte << 8
        for _ in range(8):
            if crc & 0x8000:
                crc = ((crc << 1) ^ 0x1021) & 0xFFFF
            else:
                crc = (crc << 1) & 0xFFFF
    return crc


def validate_stellar_strkey(value: str, expected_kind: str) -> bytes:
    """Validate a 56-char Stellar StrKey ('G' public key or 'C' Soroban contract ID; never 'S' secret seed)."""
    if not isinstance(value, str) or len(value) != 56:
        raise fail_closed(f"invalid Stellar StrKey length for {expected_kind}")
    if value.startswith("S"):
        raise fail_closed("Stellar secret seed ('S...') strictly forbidden")
    expected_version = {"account": 6 << 3, "contract": 2 << 3}.get(expected_kind)
    if expected_version is None:
        raise fail_closed(f"unsupported StrKey kind: {expected_kind}")
    try:
        decoded = base64.b32decode(value.encode("ascii"), casefold=False)
    except Exception as exc:
        raise fail_closed(f"invalid Base32 in Stellar StrKey: {exc}") from exc
    if len(decoded) != 35:
        raise fail_closed("decoded Stellar StrKey must be 35 bytes")
    version_byte = decoded[0]
    if version_byte != expected_version:
        raise fail_closed(f"StrKey version byte mismatch: expected {expected_version}, got {version_byte}")
    body = decoded[:-2]
    expected_crc = struct.unpack("<H", decoded[-2:])[0]
    actual_crc = crc16_xmodem(body)
    if actual_crc != expected_crc:
        raise fail_closed("Stellar StrKey CRC16-XModem checksum mismatch")
    return decoded[1:-2]


def is_secret_component(comp: str) -> bool:
    low = comp.strip().lower()
    if not low or low in (".", ".."):
        return False
    if _TMPDIR_COMP_RE.match(low):
        return False
    if low in _EXACT_SECRET_NAMES or low.startswith(".env") or low.endswith(".env"):
        return True
    if _HIDDEN_VAULT_DIR_RE.match(low):
        return True
    for ext in _SECRET_EXTS:
        if low.endswith(ext):
            return True
    parts = [t for t in re.split(r"[^a-z0-9]+", low) if t]
    for tok in parts:
        if tok in _SECRET_TOKENS:
            return True
    return False


def _check_raw_path_string(raw_val) -> pathlib.Path:
    if raw_val is None or not isinstance(raw_val, (str, pathlib.Path)):
        raise fail_closed("path must be a non-empty string or Path")
    s = str(raw_val)
    if not s or not s.strip():
        raise fail_closed("empty or whitespace-only path rejected")
    if "\x00" in s:
        raise fail_closed("NUL byte in path rejected")
    for ch in s:
        if ord(ch) < 32:
            raise fail_closed("control character in path rejected")
    if s.startswith("\\\\") or s.startswith("//"):
        raise fail_closed("UNC or network share path rejected")
    if _WIN_DRIVE_REL_RE.match(s):
        raise fail_closed("Windows drive-relative path rejected")
    norm_posix = s.replace("\\", "/")
    if norm_posix in _VFS_EXACT or norm_posix.startswith(_VFS_PREFIXES):
        raise fail_closed(f"virtual or device filesystem path rejected: {s}")
    p = pathlib.Path(s)
    for part in p.parts:
        if part == "..":
            raise fail_closed("parent directory traversal ('..') rejected")
        if is_secret_component(part):
            raise fail_closed(f"secret-like path component rejected: {part}")
    return p


def _reject_symlink_chain(p: pathlib.Path) -> pathlib.Path:
    abs_p = pathlib.Path(os.path.abspath(str(p)))
    for part in abs_p.parts:
        if is_secret_component(part):
            raise fail_closed(f"secret-like path component rejected: {part}")
    cur = pathlib.Path(abs_p.anchor) if abs_p.anchor else pathlib.Path("/")
    for part in abs_p.parts[1:] if abs_p.anchor else abs_p.parts:
        cur = cur / part
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise fail_closed(f"lstat failed on {cur}: {exc}") from exc
        if stat.S_ISLNK(st.st_mode):
            raise fail_closed(f"symlink component rejected: {cur}")
    return abs_p


def validate_tmpdir_if_set() -> None:
    for env_name in ("TMPDIR", "TEMP", "TMP"):
        env_tmp = os.environ.get(env_name)
        if env_tmp is not None:
            if not env_tmp.strip():
                raise fail_closed(f"{env_name} is set to empty/whitespace")
            p = _check_raw_path_string(env_tmp)
            abs_p = _reject_symlink_chain(p)
            try:
                st = os.lstat(abs_p)
            except OSError as exc:
                raise fail_closed(f"{env_name} unavailable ({abs_p}): {exc}") from exc
            if not stat.S_ISDIR(st.st_mode):
                raise fail_closed(f"{env_name} is not a directory: {abs_p}")
            if (os.name == "posix" and (st.st_mode & 0o222) == 0) or not os.access(abs_p, os.W_OK | os.X_OK):
                raise fail_closed(f"{env_name} is not writable: {abs_p}")


def validate_input_file(raw_path, max_bytes: int = 16 * 1024 * 1024) -> pathlib.Path:
    p = _check_raw_path_string(raw_path)
    abs_p = _reject_symlink_chain(p)
    try:
        st = os.lstat(abs_p)
    except OSError as exc:
        raise fail_closed(f"cannot stat input file {abs_p}: {exc}") from exc
    if stat.S_ISLNK(st.st_mode):
        raise fail_closed(f"symlink input rejected: {abs_p}")
    if not stat.S_ISREG(st.st_mode) or getattr(st, "st_rdev", 0) != 0:
        raise fail_closed(f"non-regular or device file rejected: {abs_p}")
    if st.st_size > max_bytes:
        raise fail_closed(f"input file exceeds max_bytes ({st.st_size} > {max_bytes})")
    return abs_p


def validate_output_dir(raw_dir, check_tmpdir: bool = True) -> pathlib.Path:
    if check_tmpdir:
        validate_tmpdir_if_set()
    p = _check_raw_path_string(raw_dir)
    abs_p = _reject_symlink_chain(p)
    repo_root = pathlib.Path(__file__).resolve().parent.parent
    if abs_p == repo_root or repo_root in abs_p.parents:
        raise fail_closed(f"output directory must be outside repository root ({repo_root})")
    if abs_p.exists():
        try:
            st = os.lstat(abs_p)
        except OSError as exc:
            raise fail_closed(f"cannot stat output dir {abs_p}: {exc}") from exc
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            raise fail_closed(f"output target is not a real directory: {abs_p}")
        if (os.name == "posix" and (st.st_mode & 0o222) == 0) or not os.access(abs_p, os.W_OK | os.X_OK):
            raise fail_closed(f"output directory is read-only: {abs_p}")
    else:
        parent = abs_p.parent
        try:
            pst = os.lstat(parent)
        except OSError as exc:
            raise fail_closed(f"output parent directory missing ({parent}): {exc}") from exc
        if (
            not stat.S_ISDIR(pst.st_mode)
            or (os.name == "posix" and (pst.st_mode & 0o222) == 0)
            or not os.access(parent, os.W_OK | os.X_OK)
        ):
            raise fail_closed(f"output parent directory not writable: {parent}")
        try:
            abs_p.mkdir(mode=0o755, exist_ok=False)
            if os.name == "posix":
                os.chmod(abs_p, 0o755)
        except OSError as exc:
            raise fail_closed(f"mkdir failed for {abs_p}: {exc}") from exc

    probe = abs_p / f".orbitguard_probe_{os.getpid()}_{uuid.uuid4().hex[:10]}"
    fd = -1
    try:
        fd = os.open(str(probe), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.write(fd, b"ok")
    except OSError as exc:
        raise fail_closed(f"write probe failed in {abs_p}: {exc}") from exc
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                fd = -1
        try:
            if os.path.lexists(probe):
                os.unlink(probe)
        except OSError:
            fd = -1
    return abs_p


def atomic_write_bytes(raw_target, payload: bytes, mode: int = 0o644) -> pathlib.Path:
    if not isinstance(payload, (bytes, bytearray)):
        raise fail_closed("payload must be bytes")
    p = _check_raw_path_string(raw_target)
    abs_p = _reject_symlink_chain(p)
    out_dir = validate_output_dir(abs_p.parent, check_tmpdir=True)
    if os.path.lexists(abs_p):
        try:
            st = os.lstat(abs_p)
        except OSError as exc:
            raise fail_closed(f"lstat failed on target {abs_p}: {exc}") from exc
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise fail_closed(f"target is not a regular file: {abs_p}")
        if (os.name == "posix" and (st.st_mode & 0o222) == 0) or not os.access(abs_p, os.W_OK):
            raise fail_closed(f"target file is read-only: {abs_p}")

    tmp_p = out_dir / f".orbitguard_tmp_{os.getpid()}_{uuid.uuid4().hex[:12]}"
    fd = -1
    try:
        fd = os.open(str(tmp_p), os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
        os.write(fd, bytes(payload))
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.chmod(str(tmp_p), mode)
        os.replace(str(tmp_p), str(abs_p))
    except OSError as exc:
        raise fail_closed(f"atomic write failed for {abs_p}: {exc}") from exc
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                fd = -1
        try:
            if os.path.lexists(tmp_p):
                os.unlink(tmp_p)
        except OSError:
            fd = -1
    return abs_p


def enforce_pure_ascii_and_no_secrets(text: str, label: str = "content") -> None:
    try:
        raw = text.encode("ascii")
    except UnicodeEncodeError as exc:
        raise fail_closed(f"{label} contains non-ASCII character at pos {exc.start}") from exc
    if b"\r" in raw:
        raise fail_closed(f"{label} contains CR byte; LF-only required")
    for pat in _PUBLIC_CREDENTIAL_PATTERNS:
        if pat.search(text):
            raise fail_closed(f"{label} triggered credential or Stellar secret-seed leak pattern")


def _assert_public_ip_address(ip_text: str) -> None:
    ip_obj = ipaddress.ip_address(ip_text)
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped
    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    ):
        raise fail_closed(f"non-public IP address blocked by SSRF guard: {ip_text}")
    if isinstance(ip_obj, ipaddress.IPv4Address):
        if ip_obj in ipaddress.ip_network("100.64.0.0/10"):
            raise fail_closed(f"CGNAT IPv4 address blocked by SSRF guard: {ip_text}")


def validate_https_allowlisted_url(
    url: str,
    allowed_hosts=ALLOWED_STELLAR_TESTNET_HOSTS,
    resolve_dns: bool = True,
) -> str:
    if not isinstance(url, str) or not url.strip() or any(ord(c) <= 32 for c in url):
        raise fail_closed("URL must be a non-empty printable string")
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme.lower() != "https":
        raise fail_closed(f"HTTPS:443 required; rejected scheme {parsed.scheme!r}")
    if parsed.username or parsed.password:
        raise fail_closed("URL userinfo credentials forbidden")
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        raise fail_closed("URL hostname missing")
    try:
        port = parsed.port
    except ValueError as exc:
        raise fail_closed(f"invalid URL port: {exc}") from exc
    if port is not None and port != 443:
        raise fail_closed(f"non-443 port rejected: {port}")

    # Block raw IP literals and obfuscated hex/octal/integer IPv4 forms immediately
    if _OBFUSCATED_IPV4_RE.match(host):
        raise fail_closed(f"raw or obfuscated IPv4 literal rejected: {host}")
    try:
        _ = ipaddress.ip_address(host)
        raise fail_closed(f"raw IP literal rejected (allowlisted DNS hostname required): {host}")
    except ValueError as exc:
        if FAIL_PREFIX in str(exc):
            raise

    if host not in allowed_hosts:
        raise fail_closed(f"hostname {host!r} not in Stellar Testnet allowlist")

    if resolve_dns:
        try:
            infos = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
        except OSError as exc:
            raise fail_closed(f"DNS resolution failed for {host}: {exc}") from exc
        if not infos:
            raise fail_closed(f"DNS returned zero addresses for {host}")
        for info in infos:
            sockaddr = info[4]
            _assert_public_ip_address(sockaddr[0])
    return url


class _FailClosedRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise fail_closed(f"HTTP redirect ({code}) rejected by strict SSRF policy")


def post_allowlisted_json_rpc(url: str, payload: dict, timeout: float = 15.0, max_bytes: int = 2 * 1024 * 1024) -> dict:
    validate_https_allowlisted_url(url, resolve_dns=True)
    raw_req = json.dumps(payload, separators=(",", ":"), allow_nan=False).encode("ascii")
    ctx = ssl.create_default_context()
    opener = urllib.request.OpenerDirector()
    opener.add_handler(urllib.request.HTTPSHandler(context=ctx))
    opener.add_handler(_FailClosedRedirectHandler())
    opener.add_handler(urllib.request.HTTPDefaultErrorHandler())
    req = urllib.request.Request(
        url,
        data=raw_req,
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "OrbitGuard-x402-Verifier/1.0",
        },
        method="POST",
    )
    try:
        with opener.open(req, timeout=timeout) as resp:
            chunk = resp.read(max_bytes + 1)
    except OrbitGuardSecurityError:
        raise
    except (urllib.error.URLError, OSError) as exc:
        raise fail_closed(f"RPC request failed: {exc}") from exc
    if len(chunk) > max_bytes:
        raise fail_closed(f"RPC response exceeded {max_bytes} byte cap")

    try:
        doc = json.loads(chunk.decode("utf-8"))
    except ValueError as exc:
        raise fail_closed(f"invalid JSON from RPC: {exc}") from exc
    if not isinstance(doc, dict):
        raise fail_closed("RPC root must be a JSON object")
    return doc
