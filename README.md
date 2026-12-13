# TLS Cipher Suite Auditor

![Preview](docs/preview.svg)

![KADIM Mohamed signature](static/signature.svg)

BY: KADIM Mohamed

Audit the TLS configuration of a server **you own** — enabled protocols and
cipher suites — from data you already have: pasted scanner output (sslscan,
nmap `ssl-enum-ciphers`, testssl.sh, sslyze), a JSON description, or the
built-in demos. Score 0–100 with plain-English fixes for every finding.

**Offline only.** This tool never connects to, scans, or probes any server.
It only reads the text you give it.

## What it checks

| Check | Why it matters |
| --- | --- |
| SSLv2 / SSLv3 enabled | Completely broken (DROWN, POODLE); must be off |
| TLS 1.0 / TLS 1.1 enabled | Deprecated by RFC 8996; fails compliance scans |
| TLS 1.3 missing | TLS 1.3 is faster and removes weak options by design |
| NULL suites | No encryption at all — traffic is readable |
| EXPORT suites | Deliberately weakened 40-bit keys (FREAK/Logjam) |
| Anonymous suites (ADH/AECDH) | No server authentication — man-in-the-middle risk |
| RC4 suites | Broken stream cipher, banned by RFC 7465 |
| DES / 3DES suites | 56-bit brute force / Sweet32 birthday attacks |
| MD5 / SHA-1 suites | Collision-broken hashes protecting the connection |
| Keys under 128 bits | Too small for modern security |
| No forward secrecy | A leaked server key decrypts all recorded past traffic |
| CBC-only / CBC present | CBC has a history of padding-oracle attacks |
| No AEAD suites | AES-GCM / CHACHA20-POLY1305 should be offered and preferred |
| Certificate expiry | Expired or soon-to-expire certs take the site down |
| Certificate key size | RSA under 2048 bits / EC under 256 bits is too weak |
| Certificate signature | MD5 / SHA-1 signatures can be forged and are rejected |

Each finding has a severity (critical / high / medium / low) and a fix in
plain English. Score starts at 100 and drops per finding (critical −20,
high −12, medium −6, low −3). Grades: A ≥ 90, B ≥ 75, C ≥ 60, D ≥ 40,
F below 40.

## Input formats

1. **Pasted scanner output** — sslscan, nmap `ssl-enum-ciphers`,
   testssl.sh / sslyze style lines, or a plain list of cipher names
   (IANA `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256` or OpenSSL
   `ECDHE-RSA-AES128-GCM-SHA256` style). Disabled protocols in the output
   are respected. Certificate facts are picked up when the scanner prints
   them (key strength, signature algorithm, expiry date).
2. **JSON** — protocols, cipher suites, and optional certificate facts:

```json
{
  "name": "My shop server",
  "protocols": ["TLS1.2", "TLS1.3"],
  "ciphers": ["ECDHE-RSA-AES256-GCM-SHA384", "TLS_AES_128_GCM_SHA256"],
  "certificate": {
    "days_until_expiry": 200,
    "key_type": "RSA",
    "key_size": 3072,
    "signature_algorithm": "sha256WithRSAEncryption"
  }
}
```

Certificate fields are optional: `days_until_expiry` (or `not_after` as
`YYYY-MM-DD`), `key_type`, `key_size`, `signature_algorithm`,
`self_signed`. Invalid values are reported as warnings instead of crashing.

## Demo configurations

- **modern** — TLS 1.2 + 1.3, ECDHE AEAD suites only, healthy certificate
  (scores 100, grade A).
- **legacy** — SSLv3/TLS 1.0 on, RC4/DES/3DES/EXPORT suites, no forward
  secrecy, 1024-bit SHA-1 certificate about to expire (scores 0, grade F).
- **mixed** — good ECDHE-GCM suites, but TLS 1.0 left on, static-RSA CBC
  and 3DES remain, no TLS 1.3, certificate expires soon (scores 61,
  grade C).

## What it does NOT do

- Never connects to, scans, or probes any server — no network traffic.
- No attacks, no exploitation, no downgrade or decryption attempts.
- The database stores only the configuration you pasted and the findings.

## ⚠️ Legal warning

**Only audit TLS configurations for systems you own or have written
permission to test.** Scanning someone else's server without permission can
be illegal — get permission first, run your scanner, then audit its output
here. This tool is for defending your own systems.

## Run it

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# Web UI (port 3131)
python app.py
# open http://127.0.0.1:3131

# Command line
python cli.py --list-demos
python cli.py --demo modern
python cli.py --demo legacy --out report.md
python cli.py --file my-server.json --out report.md
python cli.py --file sslscan-output.txt
python cli.py --list
```

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest -q
```
