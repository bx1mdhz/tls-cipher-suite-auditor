"""TLS Cipher Suite Auditor — Flask web UI (port 3131).

Offline only: paste scanner output (sslscan, nmap ssl-enum-ciphers,
testssl.sh) or JSON describing a TLS configuration you own, or run a
demo. This app never connects to or scans any server.
"""

import os

from flask import Flask, abort, redirect, render_template, request, url_for

import db as dbmod
from checker import audit_config, parse_text
from demo_data import DEMO_CONFIGS, SAMPLE_SCANNER_OUTPUT, run_demo
from report import to_markdown

DEFAULT_DB = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "tls_audits.db"
)


def create_app(db_path=None):
    app = Flask(__name__)
    app.config["DB_PATH"] = db_path or DEFAULT_DB

    def conn():
        return dbmod.init_db(app.config["DB_PATH"])

    def save_and_show(result):
        with conn() as c:
            audit_id = dbmod.save_audit(c, result)
        return redirect(url_for("show_audit", audit_id=audit_id))

    @app.route("/")
    def index():
        with conn() as c:
            history = dbmod.list_audits(c)
        return render_template(
            "index.html",
            demos=DEMO_CONFIGS,
            history=history,
            sample=SAMPLE_SCANNER_OUTPUT,
        )

    @app.route("/audit", methods=["POST"])
    def audit():
        demo = (request.form.get("demo") or "").strip()
        if demo:
            result = run_demo(demo)
            if result is None:
                abort(404)
            return save_and_show(result)
        config, warnings = parse_text(request.form.get("input") or "")
        name = (request.form.get("name") or "").strip()
        if name:
            config["name"] = name
        result = audit_config(config)
        result["warnings"] = warnings
        return save_and_show(result)

    @app.route("/audit/<int:audit_id>")
    def show_audit(audit_id):
        with conn() as c:
            audit = dbmod.get_audit(c, audit_id)
        if audit is None:
            abort(404)
        return render_template("report.html", audit=audit)

    @app.route("/audit/<int:audit_id>.md")
    def show_markdown(audit_id):
        with conn() as c:
            audit = dbmod.get_audit(c, audit_id)
        if audit is None:
            abort(404)
        return app.response_class(to_markdown(audit), mimetype="text/markdown")

    return app


if __name__ == "__main__":
    create_app().run(host="127.0.0.1", port=3131, debug=False)
