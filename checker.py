"""TLS cipher suite auditor — core checks (offline only).

Audits a TLS *configuration you own* from data you already have: pasted
scanner output (sslscan, nmap ssl-enum-ciphers, testssl.sh, sslyze), a
JSON description (protocols + cipher suites + optional certificate
facts), or the built-in demos. It never connects to a server, never
scans anything, and contains no exploit code — it only reads the text
you give it and explains what is weak and how to fix it.
"""

import json
import re
from datetime import date, datetime

# Severity -> score deduction.
DEDUCTIONS = {"critical": 20, "high": 12, "medium": 6, "low": 3, "info": 0}

# Canonical protocol names, oldest to newest.
PROTOCOLS = ("SSLv2", "SSLv3", "TLS1.0", "TLS1.1", "TLS1.2", "TLS1.3")

_PROTOCOL_ALIASES = {
    "sslv2": "SSLv2", "ssl2": "SSLv2", "ssl v2": "SSLv2", "ssl 2.0": "SSLv2",
    "sslv3": "SSLv3", "ssl3": "SSLv3", "ssl v3": "SSLv3", "ssl 3.0": "SSLv3",
    "tlsv1.0": "TLS1.0", "tls1.0": "TLS1.0", "tls 1.0": "TLS1.0",
    "tlsv1": "TLS1.0", "tls1": "TLS1.0",
    "tlsv1.1": "TLS1.1", "tls1.1": "TLS1.1", "tls 1.1": "TLS1.1",
    "tlsv1.2": "TLS1.2", "tls1.2": "TLS1.2", "tls 1.2": "TLS1.2",
    "tlsv1.3": "TLS1.3", "tls1.3": "TLS1.3", "tls 1.3": "TLS1.3",
}

_PROTOCOL_RE = re.compile(
    r"\b(SSLv[23]|SSL\s?[23](?:\.0)?|TLSv?1\.[0-3]|TLS\s1\.[0-3]|TLSv1)\b",
    re.IGNORECASE,
)
# IANA cipher names: TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384
_IANA_CIPHER_RE = re.compile(r"\b(?:TLS|SSL)_[A-Z0-9]+(?:_[A-Z0-9]+){2,}\b")
# OpenSSL cipher names: ECDHE-RSA-AES256-GCM-SHA384, DES-CBC3-SHA, RC4-SHA
_OPENSSL_CIPHER_RE = re.compile(r"\b[A-Z][A-Z0-9]*(?:-[A-Z0-9]+){1,6}\b")
_CIPHER_KEYWORDS = (
    "AES", "DES", "RC4", "CHACHA", "CAMELLIA", "SEED", "ARIA", "NULL",
    "MD5", "IDEA", "GCM", "POLY1305",
)
_DISABLED_RE = re.compile(
    r"\b(disabled|not supported|not offered|not enabled|rejected|"
    r"turned off|switched off)\b")


def canonical_protocol(value):
    """Return the canonical protocol name for a string, or None."""
    if not isinstance(value, str):
        return None
    key = value.strip().lower().replace("_", " ").replace("-", " ")
    key = re.sub(r"\s+", " ", key)
    if key in _PROTOCOL_ALIASES:
        return _PROTOCOL_ALIASES[key]
    compact = key.replace(" ", "")
    return _PROTOCOL_ALIASES.get(compact)


def _finding(check_id, severity, title, detail, fix):
    return {
        "id": check_id,
        "severity": severity,
        "title": title,
        "detail": detail,
        "fix": fix,
    }


def grade_for(score):
    if score >= 90:
        return "A"
    if score >= 75:
        return "B"
    if score >= 60:
        return "C"
    if score >= 40:
        return "D"
    return "F"


# ---------------------------------------------------------------------------
# Cipher classification
# ---------------------------------------------------------------------------

def classify_cipher(name):
    """Classify one cipher suite name (IANA or OpenSSL style).

    Returns a dict of boolean properties plus a list of weak reasons.
    Pure string analysis — no network, no probing.
    """
    raw = str(name).strip()
    upper = raw.upper()
    tokens = [t for t in re.split(r"[-_]", upper) if t]
    joined = "_".join(tokens)

    is_tls13 = upper.startswith("TLS_AES_") or upper.startswith("TLS_CHACHA20_")
    anon = (
        "ANON" in tokens or "ADH" in tokens or "AECDH" in tokens
        or joined.startswith("DH_ANON") or "ECDH_ANON" in joined
    )
    export = "EXPORT" in tokens or "EXP" in tokens
    rc4 = "RC4" in tokens
    triple_des = (
        "3DES" in tokens or "CBC3" in tokens or "EDE" in tokens
        or "DES_EDE3" in joined or "3DES_EDE" in joined
    )
    single_des = "DES" in tokens and not triple_des
    null_enc = "NULL" in tokens
    md5 = "MD5" in tokens
    # A trailing bare SHA (or explicit SHA1) means the old SHA-1 MAC;
    # SHA256/SHA384/SHA512 are fine.
    sha1 = "SHA1" in tokens or (tokens and tokens[-1] == "SHA")
    aead = any(t in tokens for t in ("GCM", "POLY1305", "CCM")) or is_tls13
    # Any non-AEAD suite that is not a stream/NULL cipher is CBC mode,
    # even when the name omits "CBC" (e.g. OpenSSL's AES128-SHA).
    cbc = not aead and not rc4 and not null_enc

    # Forward secrecy: ephemeral key exchange (ECDHE/DHE) or TLS 1.3.
    # Static RSA / static DH / static ECDH do not provide it.
    ephemeral = any(t in tokens for t in ("ECDHE", "DHE", "EDH"))
    forward_secret = ephemeral or is_tls13
    static_rsa = (
        joined.startswith("TLS_RSA_WITH") or joined.startswith("SSL_RSA_WITH")
        or (not ephemeral and not anon and not is_tls13
            and "DH" not in tokens and "ECDH" not in tokens)
    )
    static_dh = (
        not ephemeral and not anon and not is_tls13
        and ("DH" in tokens or "ECDH" in tokens)
    )

    # Effective symmetric key size, when we can tell from the name.
    key_bits = None
    m = re.search(r"AES[_-]?(\d{3})", upper)
    if m:
        key_bits = int(m.group(1))
    elif "CHACHA20" in joined:
        key_bits = 256
    elif triple_des:
        key_bits = 112  # effective strength of 3DES
    elif single_des:
        key_bits = 56
    elif rc4:
        m = re.search(r"RC4[_-]?(\d{2,3})", upper)
        key_bits = int(m.group(1)) if m else 128
    if export:
        key_bits = min(key_bits or 40, 40)

    weak = []
    if null_enc:
        weak.append("NULL encryption (no encryption at all)")
    if export:
        weak.append("EXPORT-grade (deliberately weakened, 40-bit)")
    if anon:
        weak.append("anonymous key exchange (no server authentication)")
    if rc4:
        weak.append("RC4 stream cipher (broken, banned by RFC 7465)")
    if single_des:
        weak.append("single DES (56-bit, brute-forceable)")
    if triple_des:
        weak.append("3DES (64-bit blocks, Sweet32 birthday attacks)")
    if md5:
        weak.append("MD5 MAC (collision-broken)")
    if sha1:
        weak.append("SHA-1 MAC (deprecated)")
    if key_bits is not None and key_bits < 128:
        weak.append("key size only %d bits" % key_bits)

    return {
        "name": raw,
        "tls13": is_tls13,
        "forward_secret": forward_secret,
        "static_rsa": bool(static_rsa),
        "static_dh": bool(static_dh),
        "anon": anon,
        "aead": aead,
        "cbc": bool(cbc),
        "rc4": rc4,
        "single_des": single_des,
        "triple_des": triple_des,
        "null": null_enc,
        "export": export,
        "md5": md5,
        "sha1": sha1,
        "key_bits": key_bits,
        "weak": weak,
    }


# ---------------------------------------------------------------------------
# Input normalisation and parsing
# ---------------------------------------------------------------------------

def _clean_cipher_list(values):
    seen, out = set(), []
    for value in values or []:
        if not isinstance(value, str):
            continue
        name = value.strip().strip(",;|")
        if not name or name.upper() in seen:
            continue
        seen.add(name.upper())
        out.append(name)
    return out


def _clean_cert(raw, warnings):
    cert = {}
    if not isinstance(raw, dict):
        return cert
    days = raw.get("days_until_expiry", raw.get("expires_in_days"))
    if days is not None:
        try:
            cert["days_until_expiry"] = int(days)
        except (TypeError, ValueError):
            warnings.append("Certificate days_until_expiry was not a number.")
    not_after = raw.get("not_after") or raw.get("expires") or raw.get("expiry")
    if isinstance(not_after, str) and not_after.strip():
        cert["not_after"] = not_after.strip()
    for key in ("key_type", "signature_algorithm"):
        if isinstance(raw.get(key), str) and raw[key].strip():
            cert[key] = raw[key].strip()
    if raw.get("key_size") is not None:
        try:
            cert["key_size"] = int(raw["key_size"])
        except (TypeError, ValueError):
            warnings.append("Certificate key_size was not a number.")
    if "self_signed" in raw:
        cert["self_signed"] = bool(raw["self_signed"])
    return cert


def normalise_config(raw):
    """Merge a raw dict into a clean config. Returns (config, warnings)."""
    warnings = []
    config = {"name": "Untitled server", "protocols": [], "ciphers": [],
              "certificate": {}}
    if not isinstance(raw, dict):
        return config, ["Input was not a JSON object; empty config used."]
    if isinstance(raw.get("name"), str) and raw["name"].strip():
        config["name"] = raw["name"].strip()
    elif isinstance(raw.get("host"), str) and raw["host"].strip():
        config["name"] = raw["host"].strip()

    protocols = raw.get("protocols") or raw.get("protocol") or []
    if isinstance(protocols, str):
        protocols = re.split(r"[,\s]+", protocols)
    found = set()
    for value in protocols:
        canon = canonical_protocol(value)
        if canon:
            found.add(canon)
        elif value:
            warnings.append("Unknown protocol ignored: %r" % (value,))
    config["protocols"] = [p for p in PROTOCOLS if p in found]

    ciphers = raw.get("ciphers") or raw.get("cipher_suites") or []
    if isinstance(ciphers, str):
        ciphers = re.split(r"[,\n]+", ciphers)
    config["ciphers"] = _clean_cipher_list(ciphers)
    config["certificate"] = _clean_cert(
        raw.get("certificate") or raw.get("cert") or {}, warnings)
    return config, warnings


def _looks_like_cipher(token):
    upper = token.upper()
    if upper.startswith(("TLS-", "SSL-", "TLSV", "HTTP", "SHA256", "SHA384")):
        return False
    return any(k in upper for k in _CIPHER_KEYWORDS)


def parse_text(text):
    """Parse pasted scanner output or JSON. Returns (config, warnings).

    Understands sslscan, nmap ssl-enum-ciphers, testssl.sh / sslyze style
    lines, a plain list of cipher names, and JSON objects.
    """
    warnings = []
    text = (text or "").strip()
    if not text:
        return normalise_config({})[0], ["Nothing was pasted."]
    if text.startswith("{"):
        try:
            return normalise_config(json.loads(text))
        except ValueError as exc:
            warnings.append("JSON could not be parsed (%s); "
                            "trying scanner-text parsing." % exc)

    protocols, disabled = set(), set()
    ciphers, cert = [], {}
    for line in text.splitlines():
        lowered = line.lower()
        line_disabled = bool(_DISABLED_RE.search(lowered))
        for match in _PROTOCOL_RE.finditer(line):
            canon = canonical_protocol(match.group(1))
            if not canon:
                continue
            if line_disabled:
                disabled.add(canon)
            else:
                protocols.add(canon)
        for match in _IANA_CIPHER_RE.finditer(line.upper()):
            ciphers.append(match.group(0))
        for match in _OPENSSL_CIPHER_RE.finditer(line.upper()):
            if _looks_like_cipher(match.group(0)):
                ciphers.append(match.group(0))
        # Certificate facts some scanners print.
        m = re.search(r"(?:rsa key strength|key size|public key[^:]*?)"
                      r"[:\s]+(\d{3,5})\s*(?:bits?)?", lowered)
        if m and "key_size" not in cert:
            cert["key_size"] = int(m.group(1))
            if "rsa" in lowered:
                cert["key_type"] = "RSA"
            elif "ec" in lowered:
                cert["key_type"] = "EC"
        m = re.search(r"signature algorithm[:\s]+([a-z0-9_.\-]+)", lowered)
        if m and "signature_algorithm" not in cert:
            cert["signature_algorithm"] = m.group(1)
        m = re.search(r"(?:not valid after|not after|expires(?: on)?)"
                      r"[:\s]+(\d{4}-\d{2}-\d{2})", lowered)
        if m and "not_after" not in cert:
            cert["not_after"] = m.group(1)

    protocols -= disabled
    config = {
        "name": "Pasted scanner output",
        "protocols": [p for p in PROTOCOLS if p in protocols],
        "ciphers": _clean_cipher_list(ciphers),
        "certificate": cert,
    }
    if not config["protocols"] and not config["ciphers"]:
        warnings.append("No protocols or cipher suites were recognised "
                        "in the pasted text.")
    return config, warnings


# ---------------------------------------------------------------------------
# The audit
# ---------------------------------------------------------------------------

def _names(classified, key):
    return [c["name"] for c in classified if c[key]]


def _list(names, limit=6):
    shown = ", ".join(names[:limit])
    if len(names) > limit:
        shown += " (+%d more)" % (len(names) - limit)
    return shown


def audit_config(config, today=None):
    """Audit a normalised config dict. Returns an audit result dict."""
    findings = []
    protocols = config.get("protocols") or []
    classified = [classify_cipher(c) for c in config.get("ciphers") or []]
    cert = config.get("certificate") or {}
    today = today or date.today()

    # --- Protocols ---
    if not protocols:
        findings.append(_finding(
            "no_protocols", "high",
            "No protocols listed",
            "The input did not say which TLS versions are enabled, so "
            "this part of the configuration cannot be verified.",
            "Paste scanner output that lists protocols, or add them to "
            "the JSON, then audit again."))
    if "SSLv2" in protocols:
        findings.append(_finding(
            "sslv2", "critical", "SSLv2 is enabled",
            "SSLv2 is completely broken (DROWN attack) and has been "
            "obsolete since 1996.",
            "Disable SSLv2 everywhere; serve TLS 1.2 and TLS 1.3 only."))
    if "SSLv3" in protocols:
        findings.append(_finding(
            "sslv3", "critical", "SSLv3 is enabled",
            "SSLv3 is broken by the POODLE attack and is not allowed "
            "by PCI DSS.",
            "Disable SSLv3; serve TLS 1.2 and TLS 1.3 only."))
    if "TLS1.0" in protocols:
        findings.append(_finding(
            "tls10", "high", "TLS 1.0 is enabled",
            "TLS 1.0 is deprecated (RFC 8996), uses old CBC padding "
            "rules, and fails modern compliance scans.",
            "Disable TLS 1.0 unless a legacy client truly needs it; "
            "keep TLS 1.2 and TLS 1.3."))
    if "TLS1.1" in protocols:
        findings.append(_finding(
            "tls11", "medium", "TLS 1.1 is enabled",
            "TLS 1.1 is deprecated (RFC 8996) and brings no benefit "
            "over TLS 1.2.",
            "Disable TLS 1.1; keep TLS 1.2 and TLS 1.3."))
    if protocols and "TLS1.2" not in protocols and "TLS1.3" not in protocols:
        findings.append(_finding(
            "no_modern_tls", "critical",
            "Neither TLS 1.2 nor TLS 1.3 is enabled",
            "Only obsolete protocol versions are offered, so modern "
            "browsers may refuse to connect at all.",
            "Enable TLS 1.2 and TLS 1.3, then disable the old versions."))
    elif protocols and "TLS1.3" not in protocols:
        findings.append(_finding(
            "no_tls13", "low", "TLS 1.3 is not enabled",
            "TLS 1.3 is faster and removes weak options by design; "
            "TLS 1.2 alone is acceptable but dated.",
            "Enable TLS 1.3 in your server or load balancer if it "
            "supports it."))

    # --- Cipher suites ---
    if not classified:
        findings.append(_finding(
            "no_ciphers", "medium", "No cipher suites listed",
            "The input did not list any cipher suites, so cipher "
            "strength cannot be verified.",
            "Paste the cipher list from your scanner output, or add "
            "\"ciphers\" to the JSON, then audit again."))
    else:
        weak_checks = (
            ("null", "critical", "NULL cipher suites offered",
             "NULL suites send data with no encryption at all — anyone "
             "on the network can read it.",
             "Remove every NULL suite from the server configuration."),
            ("export", "critical", "EXPORT cipher suites offered",
             "EXPORT suites were deliberately weakened to 40-bit keys "
             "in the 1990s and are trivially broken (FREAK/Logjam).",
             "Remove every EXPORT/EXP suite."),
            ("anon", "critical", "Anonymous cipher suites offered",
             "Anonymous DH/ECDH suites do not authenticate the server, "
             "so a man-in-the-middle can impersonate it.",
             "Remove ADH/AECDH/anon suites; use certificate-based "
             "ECDHE suites."),
            ("rc4", "high", "RC4 cipher suites offered",
             "RC4 has statistical biases that leak plaintext and is "
             "banned in TLS by RFC 7465.",
             "Remove RC4 suites; prefer ECDHE+AESGCM or CHACHA20."),
            ("single_des", "high", "Single DES cipher suites offered",
             "DES uses a 56-bit key that can be brute-forced in hours "
             "with cheap hardware.",
             "Remove DES suites; use AES-128/256-GCM instead."),
            ("triple_des", "medium", "3DES cipher suites offered",
             "3DES has 64-bit blocks, so long connections leak data "
             "through birthday attacks (Sweet32).",
             "Remove 3DES (DES-CBC3) suites; use AES-GCM instead."),
            ("md5", "high", "MD5 cipher suites offered",
             "MD5 is collision-broken and must not protect TLS records.",
             "Remove MD5 suites; use SHA256+ or AEAD suites."),
            ("sha1", "medium", "SHA-1 cipher suites offered",
             "Suites ending in -SHA use the deprecated SHA-1 MAC, "
             "usually paired with CBC mode.",
             "Prefer AEAD suites (AES-GCM, CHACHA20-POLY1305); drop "
             "SHA-1 CBC suites if clients allow."),
        )
        for key, severity, title, detail, fix in weak_checks:
            names = _names(classified, key)
            if names:
                findings.append(_finding(
                    "cipher_" + key, severity, title,
                    "%s Affected: %s." % (detail, _list(names)), fix))

        small = [c["name"] for c in classified
                 if c["key_bits"] is not None and c["key_bits"] < 128
                 and not (c["export"] or c["single_des"] or c["triple_des"])]
        if small:
            findings.append(_finding(
                "cipher_small_key", "medium",
                "Cipher suites with keys under 128 bits",
                "Keys under 128 bits are too small for modern "
                "security. Affected: %s." % _list(small),
                "Offer only suites with 128-bit or larger keys."))

        non_fs = [c["name"] for c in classified if not c["forward_secret"]]
        if len(non_fs) == len(classified):
            findings.append(_finding(
                "no_forward_secrecy", "high",
                "No forward secrecy",
                "Every suite uses static key exchange, so if the "
                "server key ever leaks, all recorded past traffic can "
                "be decrypted.",
                "Enable ECDHE (and DHE) suites so each session gets "
                "its own keys."))
        elif non_fs:
            findings.append(_finding(
                "some_no_forward_secrecy", "medium",
                "Some suites lack forward secrecy",
                "Static RSA/DH suites let a leaked server key decrypt "
                "recorded traffic. Affected: %s." % _list(non_fs),
                "Remove static RSA/DH suites; keep ECDHE/DHE and "
                "TLS 1.3 suites."))

        aead = [c for c in classified if c["aead"]]
        cbc = [c for c in classified if c["cbc"]]
        if not aead:
            findings.append(_finding(
                "no_aead", "medium", "No AEAD cipher suites",
                "No AES-GCM or CHACHA20-POLY1305 suite is offered. "
                "AEAD suites encrypt and authenticate together and "
                "avoid CBC padding attacks.",
                "Add ECDHE+AES128-GCM, ECDHE+AES256-GCM and "
                "CHACHA20-POLY1305 suites."))
        if cbc and len(cbc) == len(classified):
            findings.append(_finding(
                "cbc_only", "high", "Only CBC cipher suites",
                "Every suite uses CBC mode, which has a long history "
                "of padding-oracle attacks (POODLE, Lucky13).",
                "Add AEAD suites (AES-GCM / CHACHA20-POLY1305) and "
                "prefer them; drop CBC if clients allow."))
        elif cbc:
            findings.append(_finding(
                "cbc_present", "low", "CBC cipher suites still offered",
                "CBC suites are weaker than AEAD ones. Affected: %s."
                % _list([c["name"] for c in cbc]),
                "Keep CBC only for old clients, ordered last; prefer "
                "AES-GCM / CHACHA20-POLY1305."))

    # --- Certificate (only when facts were provided) ---
    days = cert.get("days_until_expiry")
    if days is None and cert.get("not_after"):
        try:
            expiry = datetime.strptime(
                cert["not_after"][:10], "%Y-%m-%d").date()
            days = (expiry - today).days
        except ValueError:
            days = None
    if days is not None:
        if days < 0:
            findings.append(_finding(
                "cert_expired", "critical", "Certificate has expired",
                "The certificate expired %d day(s) ago; browsers will "
                "block visitors with a security warning." % abs(days),
                "Renew the certificate now and automate renewal "
                "(e.g. Let's Encrypt / ACME)."))
        elif days <= 14:
            findings.append(_finding(
                "cert_expiring", "high",
                "Certificate expires in %d day(s)" % days,
                "Expiry is very close; an expired certificate takes "
                "the site down for visitors.",
                "Renew now and automate renewal so this cannot "
                "surprise you again."))
        elif days <= 30:
            findings.append(_finding(
                "cert_expiring", "medium",
                "Certificate expires in %d day(s)" % days,
                "Renewal should already be scheduled.",
                "Renew the certificate and automate future renewals."))
        elif days <= 90:
            findings.append(_finding(
                "cert_expiring", "low",
                "Certificate expires in %d day(s)" % days,
                "Not urgent, but renewal must be planned.",
                "Automate renewal (e.g. Let's Encrypt / ACME)."))

    key_size, key_type = cert.get("key_size"), (cert.get("key_type") or "")
    if key_size:
        if key_type.upper().startswith("EC") or key_type.upper() == "ECC":
            if key_size < 256:
                findings.append(_finding(
                    "cert_key_small", "high",
                    "EC certificate key is only %d bits" % key_size,
                    "EC keys below 256 bits (P-256) are too weak.",
                    "Reissue with at least a P-256 EC key."))
        elif key_size < 1024:
            findings.append(_finding(
                "cert_key_small", "critical",
                "Certificate key is only %d bits" % key_size,
                "RSA keys under 1024 bits can be factored by "
                "well-resourced attackers.",
                "Reissue with at least a 2048-bit RSA key (3072 is "
                "better) or a P-256 EC key."))
        elif key_size < 2048:
            findings.append(_finding(
                "cert_key_small", "high",
                "Certificate key is only %d bits" % key_size,
                "RSA keys under 2048 bits are below current baseline "
                "requirements and are rejected by modern browsers.",
                "Reissue with at least a 2048-bit RSA key (3072 is "
                "better) or a P-256 EC key."))

    signature = (cert.get("signature_algorithm") or "").lower()
    if "md5" in signature:
        findings.append(_finding(
            "cert_signature", "critical",
            "Certificate signed with MD5",
            "MD5 signatures can be forged through collision attacks; "
            "browsers reject them.",
            "Reissue the certificate with SHA-256 or stronger."))
    elif "sha1" in signature or signature.startswith("sha-1"):
        findings.append(_finding(
            "cert_signature", "high",
            "Certificate signed with SHA-1",
            "SHA-1 is collision-broken and browsers reject SHA-1 "
            "certificates.",
            "Reissue the certificate with SHA-256 or stronger."))
    if cert.get("self_signed"):
        findings.append(_finding(
            "cert_self_signed", "medium", "Self-signed certificate",
            "Visitors cannot verify the server's identity, so "
            "browsers show a warning and users learn to click past it.",
            "Use a publicly trusted certificate (free via Let's "
            "Encrypt) for public sites."))

    score = max(0, 100 - sum(DEDUCTIONS[f["severity"]] for f in findings))
    counts = {}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    return {
        "name": config.get("name", "Untitled server"),
        "score": score,
        "grade": grade_for(score),
        "findings": findings,
        "counts": counts,
        "config": config,
        "ciphers_classified": classified,
    }
