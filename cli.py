"""TLS Cipher Suite Auditor — command-line interface.

Audits a TLS configuration you own from a file (JSON, or pasted
scanner output saved to a text file) or a built-in demo. Offline
only: it never connects to or scans any server.
"""

import argparse
import os
import sys

import db as dbmod
from checker import audit_config, parse_text
from demo_data import DEMO_CONFIGS, run_demo
from report import to_markdown

DEFAULT_DB = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "tls_audits.db"
)


def print_result(result):
    print("Server: %s" % result["name"])
    print("Score:  %d/100 (grade %s)" % (result["score"], result["grade"]))
    counts = result.get("counts", {})
    if counts:
        print("Findings: " + ", ".join(
            "%s: %d" % (sev, counts.get(sev, 0))
            for sev in ("critical", "high", "medium", "low")
            if counts.get(sev, 0)))
    else:
        print("Findings: none")
    for w in result.get("warnings", []):
        print("Warning: %s" % w)
    for f in result["findings"]:
        print("\n[%s] %s" % (f["severity"].upper(), f["title"]))
        print("  %s" % f["detail"])
        print("  Fix: %s" % f["fix"])


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Audit a TLS configuration you own, offline, from "
                    "scanner output or JSON (never scans a server).")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--demo", choices=sorted(DEMO_CONFIGS),
                       help="audit a built-in demo configuration")
    group.add_argument("--file",
                       help="JSON config file, or a text file with "
                            "pasted scanner output")
    group.add_argument("--list-demos", action="store_true",
                       help="list the demo configurations")
    group.add_argument("--list", action="store_true",
                       help="list past audits from the database")
    parser.add_argument("--db", default=DEFAULT_DB,
                        help="SQLite database path (default: tls_audits.db)")
    parser.add_argument("--out", help="write a Markdown report to this file")
    args = parser.parse_args(argv)

    if args.list_demos:
        for key, demo in sorted(DEMO_CONFIGS.items()):
            print("%s — %s" % (key, demo["label"]))
            print("    %s" % demo["description"])
        return 0

    if args.list:
        with dbmod.init_db(args.db) as conn:
            for row in dbmod.list_audits(conn, limit=50):
                print("#%d  %-30s %3d/100 (%s)  %s"
                      % (row["id"], row["name"][:30], row["score"],
                         row["grade"], row["created_at"]))
        return 0

    if args.demo:
        result = run_demo(args.demo)
    else:
        try:
            with open(args.file, "r", encoding="utf-8") as fh:
                text = fh.read()
        except OSError as exc:
            print("Could not read file: %s" % exc, file=sys.stderr)
            return 2
        config, warnings = parse_text(text)
        result = audit_config(config)
        result["warnings"] = warnings

    print_result(result)
    with dbmod.init_db(args.db) as conn:
        audit_id = dbmod.save_audit(conn, result)
    print("\nSaved as audit #%d in %s" % (audit_id, args.db))
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(to_markdown(result))
        print("Markdown report written to %s" % args.out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
