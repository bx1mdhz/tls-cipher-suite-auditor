"""Markdown report generator for TLS cipher-suite audits."""


def to_markdown(audit):
    lines = []
    lines.append("# TLS Cipher Suite Audit — %s" % audit.get("name", ""))
    lines.append("")
    lines.append("**Score:** %s/100 (grade %s)"
                 % (audit.get("score"), audit.get("grade")))
    if audit.get("demo_label"):
        lines.append("**Demo configuration:** %s" % audit["demo_label"])
    if audit.get("warnings"):
        lines.append("**Warnings:**")
        for w in audit["warnings"]:
            lines.append("- %s" % w)
    lines.append("")
    counts = audit.get("counts", {})
    parts = ["%s: %d" % (sev, counts.get(sev, 0))
             for sev in ("critical", "high", "medium", "low", "info")
             if counts.get(sev, 0)]
    lines.append("**Findings:** " + (", ".join(parts) if parts else "none"))
    lines.append("")

    config = audit.get("config") or {}
    lines.append("## Configuration audited")
    lines.append("")
    protocols = config.get("protocols") or []
    lines.append("**Protocols enabled:** %s"
                 % (", ".join(protocols) if protocols else "none listed"))
    cert = config.get("certificate") or {}
    if cert:
        lines.append("")
        lines.append("| Certificate fact | Value |")
        lines.append("| --- | --- |")
        for key in ("days_until_expiry", "not_after", "key_type",
                    "key_size", "signature_algorithm", "self_signed"):
            if key in cert:
                lines.append("| %s | %s |" % (key, cert[key]))
    lines.append("")

    classified = audit.get("ciphers_classified") or []
    lines.append("## Cipher suites (%d)" % len(classified))
    lines.append("")
    if classified:
        lines.append("| Cipher suite | Forward secrecy | AEAD | CBC | "
                     "Key bits | Weak points |")
        lines.append("| --- | --- | --- | --- | --- | --- |")
        for c in classified:
            lines.append("| %s | %s | %s | %s | %s | %s |" % (
                c["name"],
                "yes" if c["forward_secret"] else "no",
                "yes" if c["aead"] else "no",
                "yes" if c["cbc"] else "no",
                c["key_bits"] if c["key_bits"] is not None else "?",
                "; ".join(c["weak"]) if c["weak"] else "—",
            ))
    else:
        lines.append("No cipher suites were listed.")
    lines.append("")

    lines.append("## Findings")
    lines.append("")
    if not audit.get("findings"):
        lines.append("No problems found — this configuration follows "
                     "current best practice.")
    for f in audit.get("findings", []):
        lines.append("### [%s] %s" % (f["severity"].upper(), f["title"]))
        lines.append("")
        lines.append(f["detail"])
        lines.append("")
        lines.append("**Fix:** %s" % f["fix"])
        lines.append("")
    lines.append("---")
    lines.append("Offline audit of configuration data you provided — "
                 "no server was contacted. Only audit systems you own "
                 "or have written permission to test.")
    lines.append("")
    lines.append("BY: KADIM Mohamed")
    return "\n".join(lines)
