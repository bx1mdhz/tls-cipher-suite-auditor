"""Demo TLS configurations — modern, legacy and mixed.

All data here is fictional. No real server was scanned to make it;
these are hand-written examples of what scanner output looks like.
"""

DEMO_CONFIGS = {
    "modern": {
        "label": "Modern server — TLS 1.2 + 1.3, AEAD only",
        "description": (
            "A well-configured server today: TLS 1.2 and 1.3 only, "
            "ECDHE forward-secret AEAD suites, healthy certificate."
        ),
        "config": {
            "name": "Modern server (demo)",
            "protocols": ["TLS1.2", "TLS1.3"],
            "ciphers": [
                "TLS_AES_256_GCM_SHA384",
                "TLS_CHACHA20_POLY1305_SHA256",
                "TLS_AES_128_GCM_SHA256",
                "ECDHE-RSA-AES256-GCM-SHA384",
                "ECDHE-RSA-AES128-GCM-SHA256",
                "ECDHE-RSA-CHACHA20-POLY1305",
            ],
            "certificate": {
                "days_until_expiry": 200,
                "key_type": "RSA",
                "key_size": 3072,
                "signature_algorithm": "sha256WithRSAEncryption",
            },
        },
    },
    "legacy": {
        "label": "Legacy server — SSLv3, RC4, 3DES, old certificate",
        "description": (
            "An old server nobody updated: SSLv3 and TLS 1.0 still on, "
            "RC4 / DES / 3DES / EXPORT suites, no forward secrecy, "
            "1024-bit SHA-1 certificate about to expire."
        ),
        "config": {
            "name": "Legacy server (demo)",
            "protocols": ["SSLv3", "TLS1.0", "TLS1.1", "TLS1.2"],
            "ciphers": [
                "EXP-RC4-MD5",
                "RC4-SHA",
                "DES-CBC-SHA",
                "DES-CBC3-SHA",
                "AES128-SHA",
                "AES256-SHA",
            ],
            "certificate": {
                "days_until_expiry": 10,
                "key_type": "RSA",
                "key_size": 1024,
                "signature_algorithm": "sha1WithRSAEncryption",
            },
        },
    },
    "mixed": {
        "label": "Mixed server — TLS 1.0 left on, some CBC, no TLS 1.3",
        "description": (
            "Half-modernised: good ECDHE-GCM suites, but TLS 1.0 was "
            "never switched off, static-RSA CBC and 3DES suites remain "
            "for old clients, and the certificate expires soon."
        ),
        "config": {
            "name": "Mixed server (demo)",
            "protocols": ["TLS1.0", "TLS1.2"],
            "ciphers": [
                "ECDHE-RSA-AES256-GCM-SHA384",
                "ECDHE-RSA-AES128-GCM-SHA256",
                "ECDHE-RSA-AES128-SHA",
                "AES128-SHA",
                "DES-CBC3-SHA",
            ],
            "certificate": {
                "days_until_expiry": 45,
                "key_type": "RSA",
                "key_size": 2048,
                "signature_algorithm": "sha256WithRSAEncryption",
            },
        },
    },
}

# Example scanner output a user could paste (sslscan style, fictional).
SAMPLE_SCANNER_OUTPUT = """\
Testing SSL server example.invalid on port 443
  SSLv2     disabled
  SSLv3     disabled
  TLSv1.0   enabled
  TLSv1.1   disabled
  TLSv1.2   enabled
  TLSv1.3   enabled
  Accepted Server Cipher(s):
    TLSv1.2  256 bits  ECDHE-RSA-AES256-GCM-SHA384
    TLSv1.2  128 bits  ECDHE-RSA-AES128-SHA
    TLSv1.2  128 bits  AES128-SHA
    TLSv1.0  168 bits  DES-CBC3-SHA
  RSA Key Strength:    2048
  Signature Algorithm: sha256WithRSAEncryption
  Not valid after:     2027-06-01
"""


def run_demo(name):
    """Audit one of the demo configs. Returns the audit dict or None."""
    from checker import audit_config, normalise_config

    demo = DEMO_CONFIGS.get(name)
    if demo is None:
        return None
    config, warnings = normalise_config(demo["config"])
    result = audit_config(config)
    result["demo_key"] = name
    result["demo_label"] = demo["label"]
    result["demo_description"] = demo["description"]
    result["warnings"] = warnings
    return result
