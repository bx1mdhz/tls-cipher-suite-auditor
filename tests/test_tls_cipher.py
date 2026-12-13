"""Tests for the TLS Cipher Suite Auditor (offline, no network)."""

import json
import os
import sys
from datetime import date

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import cli
import db as dbmod
from checker import (
    audit_config,
    canonical_protocol,
    classify_cipher,
    grade_for,
    normalise_config,
    parse_text,
)
from demo_data import DEMO_CONFIGS, SAMPLE_SCANNER_OUTPUT, run_demo
from report import to_markdown

MODERN_CIPHERS = ["ECDHE-RSA-AES128-GCM-SHA256", "TLS_AES_256_GCM_SHA384"]


def audit(protocols=("TLS1.2", "TLS1.3"), ciphers=MODERN_CIPHERS, cert=None):
    config, _ = normalise_config({
        "name": "test", "protocols": list(protocols),
        "ciphers": list(ciphers), "certificate": cert or {},
    })
    return audit_config(config, today=date(2026, 12, 13))


def ids(result):
    return [f["id"] for f in result["findings"]]


# --- protocol names -------------------------------------------------------

@pytest.mark.parametrize("raw,expected", [
    ("TLSv1.2", "TLS1.2"), ("tls 1.3", "TLS1.3"), ("TLS1.0", "TLS1.0"),
    ("SSLv3", "SSLv3"), ("ssl 2.0", "SSLv2"), ("TLSv1", "TLS1.0"),
    ("banana", None), (None, None),
])
def test_canonical_protocol(raw, expected):
    assert canonical_protocol(raw) == expected


def test_grade_boundaries():
    assert [grade_for(s) for s in (100, 90, 89, 75, 60, 40, 39, 0)] == \
        ["A", "A", "B", "B", "C", "D", "F", "F"]


# --- cipher classification ------------------------------------------------

def test_classify_modern_aead():
    c = classify_cipher("ECDHE-RSA-AES256-GCM-SHA384")
    assert c["forward_secret"] and c["aead"] and not c["cbc"]
    assert c["key_bits"] == 256 and c["weak"] == []


def test_classify_tls13_suite():
    c = classify_cipher("TLS_CHACHA20_POLY1305_SHA256")
    assert c["tls13"] and c["forward_secret"] and c["aead"]


@pytest.mark.parametrize("name,flag", [
    ("RC4-SHA", "rc4"), ("TLS_RSA_WITH_RC4_128_SHA", "rc4"),
    ("DES-CBC-SHA", "single_des"), ("DES-CBC3-SHA", "triple_des"),
    ("TLS_RSA_WITH_3DES_EDE_CBC_SHA", "triple_des"),
    ("NULL-SHA", "null"), ("EXP-RC4-MD5", "export"),
    ("ADH-AES128-SHA", "anon"), ("AECDH-AES128-SHA", "anon"),
    ("RC4-MD5", "md5"),
    ("AES128-SHA", "sha1"),
])
def test_classify_weak_flags(name, flag):
    assert classify_cipher(name)[flag] is True


def test_sha256_is_not_sha1():
    assert classify_cipher("ECDHE-RSA-AES128-GCM-SHA256")["sha1"] is False
    assert classify_cipher("AES256-SHA256")["sha1"] is False


def test_static_rsa_has_no_forward_secrecy():
    c = classify_cipher("AES128-SHA")
    assert c["static_rsa"] and not c["forward_secret"] and c["cbc"]


def test_dhe_has_forward_secrecy():
    assert classify_cipher("DHE-RSA-AES128-GCM-SHA256")["forward_secret"]


def test_export_key_bits_capped_at_40():
    assert classify_cipher("EXP-RC4-MD5")["key_bits"] == 40


# --- protocol findings ----------------------------------------------------

def test_modern_config_scores_100():
    result = audit()
    assert result["score"] == 100 and result["grade"] == "A"
    assert result["findings"] == []


@pytest.mark.parametrize("protocol,finding,severity", [
    ("SSLv2", "sslv2", "critical"), ("SSLv3", "sslv3", "critical"),
    ("TLS1.0", "tls10", "high"), ("TLS1.1", "tls11", "medium"),
])
def test_old_protocol_findings(protocol, finding, severity):
    result = audit(protocols=(protocol, "TLS1.2", "TLS1.3"))
    match = [f for f in result["findings"] if f["id"] == finding]
    assert match and match[0]["severity"] == severity


def test_no_tls13_is_low():
    result = audit(protocols=("TLS1.2",))
    match = [f for f in result["findings"] if f["id"] == "no_tls13"]
    assert match and match[0]["severity"] == "low"


def test_only_old_protocols_is_critical():
    result = audit(protocols=("TLS1.0",))
    assert "no_modern_tls" in ids(result)


def test_empty_config_does_not_score_100():
    result = audit(protocols=(), ciphers=())
    assert result["score"] < 100
    assert "no_protocols" in ids(result) and "no_ciphers" in ids(result)


# --- cipher findings ------------------------------------------------------

@pytest.mark.parametrize("cipher,finding", [
    ("NULL-SHA", "cipher_null"), ("EXP-RC4-MD5", "cipher_export"),
    ("ADH-AES128-SHA", "cipher_anon"), ("RC4-SHA", "cipher_rc4"),
    ("DES-CBC-SHA", "cipher_single_des"),
    ("DES-CBC3-SHA", "cipher_triple_des"), ("RC4-MD5", "cipher_md5"),
    ("AES128-SHA", "cipher_sha1"),
])
def test_weak_cipher_findings(cipher, finding):
    assert finding in ids(audit(ciphers=MODERN_CIPHERS + [cipher]))


def test_no_forward_secrecy_at_all():
    result = audit(ciphers=["AES128-SHA", "AES256-SHA"])
    assert "no_forward_secrecy" in ids(result)


def test_some_no_forward_secrecy():
    result = audit(ciphers=MODERN_CIPHERS + ["AES128-SHA"])
    assert "some_no_forward_secrecy" in ids(result)
    assert "no_forward_secrecy" not in ids(result)


def test_cbc_only_and_no_aead():
    result = audit(ciphers=["ECDHE-RSA-AES128-SHA"])
    assert "cbc_only" in ids(result) and "no_aead" in ids(result)


def test_cbc_present_alongside_aead_is_low():
    result = audit(ciphers=MODERN_CIPHERS + ["ECDHE-RSA-AES128-SHA"])
    match = [f for f in result["findings"] if f["id"] == "cbc_present"]
    assert match and match[0]["severity"] == "low"


def test_weak_ciphers_grouped_not_per_cipher():
    result = audit(ciphers=MODERN_CIPHERS + ["RC4-SHA", "RC4-MD5"])
    assert ids(result).count("cipher_rc4") == 1


# --- certificate findings -------------------------------------------------

def test_expired_certificate():
    result = audit(cert={"days_until_expiry": -5})
    match = [f for f in result["findings"] if f["id"] == "cert_expired"]
    assert match and match[0]["severity"] == "critical"


@pytest.mark.parametrize("days,severity", [(10, "high"), (20, "medium"),
                                           (60, "low")])
def test_certificate_expiring_soon(days, severity):
    result = audit(cert={"days_until_expiry": days})
    match = [f for f in result["findings"] if f["id"] == "cert_expiring"]
    assert match and match[0]["severity"] == severity


def test_certificate_not_after_date():
    result = audit(cert={"not_after": "2026-12-20"})
    assert "cert_expiring" in ids(result)  # 7 days after the fixed today


@pytest.mark.parametrize("cert,severity", [
    ({"key_type": "RSA", "key_size": 512}, "critical"),
    ({"key_type": "RSA", "key_size": 1024}, "high"),
    ({"key_type": "EC", "key_size": 192}, "high"),
])
def test_small_certificate_key(cert, severity):
    match = [f for f in audit(cert=cert)["findings"]
             if f["id"] == "cert_key_small"]
    assert match and match[0]["severity"] == severity


def test_good_certificate_keys_pass():
    for cert in ({"key_type": "RSA", "key_size": 2048},
                 {"key_type": "EC", "key_size": 256}):
        assert "cert_key_small" not in ids(audit(cert=cert))


@pytest.mark.parametrize("signature,finding_sev", [
    ("md5WithRSAEncryption", "critical"),
    ("sha1WithRSAEncryption", "high"),
])
def test_weak_certificate_signature(signature, finding_sev):
    result = audit(cert={"signature_algorithm": signature})
    match = [f for f in result["findings"] if f["id"] == "cert_signature"]
    assert match and match[0]["severity"] == finding_sev


def test_no_certificate_facts_no_cert_findings():
    assert not [i for i in ids(audit()) if i.startswith("cert_")]


# --- parsing --------------------------------------------------------------

def test_parse_sslscan_output():
    config, warnings = parse_text(SAMPLE_SCANNER_OUTPUT)
    assert config["protocols"] == ["TLS1.0", "TLS1.2", "TLS1.3"]
    assert "DES-CBC3-SHA" in config["ciphers"]
    assert config["certificate"]["key_size"] == 2048
    assert config["certificate"]["not_after"] == "2027-06-01"
    assert warnings == []


def test_parse_nmap_output():
    text = """| ssl-enum-ciphers:
|   TLSv1.0:
|     ciphers:
|       TLS_RSA_WITH_RC4_128_SHA (rsa 2048) - C
|   TLSv1.2:
|     ciphers:
|       TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 (ecdh_x25519) - A
|_  least strength: C"""
    config, _ = parse_text(text)
    assert config["protocols"] == ["TLS1.0", "TLS1.2"]
    assert "TLS_RSA_WITH_RC4_128_SHA" in config["ciphers"]
    assert "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256" in config["ciphers"]


def test_parse_json_input():
    config, warnings = parse_text(json.dumps({
        "name": "shop", "protocols": ["TLSv1.2", "TLS 1.3"],
        "ciphers": ["ECDHE-RSA-AES128-GCM-SHA256"],
        "certificate": {"days_until_expiry": 200, "key_size": 3072},
    }))
    assert config["name"] == "shop"
    assert config["protocols"] == ["TLS1.2", "TLS1.3"]
    assert warnings == []


def test_parse_dedupes_ciphers():
    config, _ = parse_text("TLSv1.2 enabled\nAES128-SHA\nAES128-SHA\n")
    assert config["ciphers"] == ["AES128-SHA"]


def test_parse_garbage_warns():
    config, warnings = parse_text("hello world, no tls here")
    assert config["protocols"] == [] and config["ciphers"] == []
    assert warnings


def test_normalise_bad_values_warn_not_crash():
    config, warnings = normalise_config({
        "protocols": ["TLS9.9"], "ciphers": "AES128-SHA",
        "certificate": {"key_size": "big"},
    })
    assert config["ciphers"] == ["AES128-SHA"]
    assert len(warnings) == 2


# --- demos, report, db ----------------------------------------------------

def test_demo_scores_and_order():
    modern, mixed, legacy = (run_demo(k) for k in
                             ("modern", "mixed", "legacy"))
    assert (modern["score"], modern["grade"]) == (100, "A")
    assert (mixed["score"], mixed["grade"]) == (61, "C")
    assert (legacy["score"], legacy["grade"]) == (0, "F")
    assert modern["score"] > mixed["score"] > legacy["score"]


def test_unknown_demo_returns_none():
    assert run_demo("nope") is None
    assert set(DEMO_CONFIGS) == {"modern", "legacy", "mixed"}


def test_markdown_report_contents():
    md = to_markdown(run_demo("mixed"))
    assert "61/100" in md and "TLS 1.0 is enabled" in md
    assert "DES-CBC3-SHA" in md and "KADIM Mohamed" in md


def test_db_roundtrip(tmp_path):
    conn = dbmod.init_db(str(tmp_path / "t.db"))
    audit_id = dbmod.save_audit(conn, run_demo("legacy"))
    saved = dbmod.get_audit(conn, audit_id)
    assert saved["score"] == 0 and saved["grade"] == "F"
    assert saved["ciphers_classified"]
    assert dbmod.list_audits(conn)[0]["id"] == audit_id
    assert dbmod.get_audit(conn, 9999) is None


# --- CLI ------------------------------------------------------------------

def test_cli_demo_and_list(tmp_path, capsys):
    db = str(tmp_path / "cli.db")
    assert cli.main(["--demo", "modern", "--db", db]) == 0
    assert "100/100" in capsys.readouterr().out
    assert cli.main(["--list", "--db", db]) == 0
    assert "Modern server (demo)" in capsys.readouterr().out
    assert cli.main(["--list-demos"]) == 0


def test_cli_file_json_and_out(tmp_path, capsys):
    src = tmp_path / "server.json"
    src.write_text(json.dumps({
        "protocols": ["TLS1.0", "TLS1.2"], "ciphers": ["RC4-SHA"]}))
    out = tmp_path / "report.md"
    rc = cli.main(["--file", str(src), "--db", str(tmp_path / "c.db"),
                   "--out", str(out)])
    assert rc == 0
    assert "RC4 cipher suites offered" in capsys.readouterr().out
    assert "TLS Cipher Suite Audit" in out.read_text()


def test_cli_missing_file_returns_2(tmp_path):
    assert cli.main(["--file", str(tmp_path / "nope.txt"),
                     "--db", str(tmp_path / "c.db")]) == 2


# --- Flask UI -------------------------------------------------------------

@pytest.fixture()
def client(tmp_path):
    from app import create_app
    app = create_app(db_path=str(tmp_path / "web.db"))
    app.config["TESTING"] = True
    return app.test_client()


def test_web_index_lists_demos(client):
    body = client.get("/").get_data(as_text=True)
    assert "TLS Cipher Suite Auditor" in body
    assert "Modern server" in body and "KADIM Mohamed" in body


def test_web_demo_flow_and_markdown(client):
    resp = client.post("/audit", data={"demo": "mixed"})
    assert resp.status_code == 302
    page = client.get(resp.headers["Location"]).get_data(as_text=True)
    assert "61/100" in page and "TLS 1.0 is enabled" in page
    md = client.get(resp.headers["Location"] + ".md").get_data(as_text=True)
    assert "# TLS Cipher Suite Audit" in md


def test_web_pasted_scanner_output(client):
    resp = client.post("/audit", data={
        "name": "Pasted server", "input": SAMPLE_SCANNER_OUTPUT})
    page = client.get(resp.headers["Location"]).get_data(as_text=True)
    assert "Pasted server" in page and "DES-CBC3-SHA" in page


def test_web_unknown_demo_and_audit_404(client):
    assert client.post("/audit", data={"demo": "nope"}).status_code == 404
    assert client.get("/audit/9999").status_code == 404
