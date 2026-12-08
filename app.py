#!/usr/bin/env python3
"""Data Breach Notification Checker for Morocco v1 — Flask web UI.

Defensive / legal only. Enter a company domain and see whether it appears
in known data breaches, with an action plan in French and English.
Public / legal data only — no passwords, no personal data.
"""
from flask import Flask, render_template, request

import db as dbmod
from checker import check_domain, load_demo_breaches, report_markdown

app = Flask(__name__)
app.secret_key = "breach-checker-local-only-change-me"


@app.route("/", methods=["GET"])
def index():
    history = dbmod.list_checks()
    return render_template("index.html", history=history, result=None,
                           demo_domains=sorted(load_demo_breaches()),
                           message=None)


@app.route("/check", methods=["POST"])
def do_check():
    domain = request.form.get("domain", "").strip()
    message = None
    result = None
    if not domain:
        message = "Enter a company domain first."
    else:
        try:
            result = check_domain(domain)
            check_id = dbmod.save_check(result)
            result = {"id": check_id, **result}
        except ValueError as exc:
            message = str(exc)
        except Exception as exc:  # noqa: BLE001 - show the error in the UI
            message = f"Check failed: {exc}"
    history = dbmod.list_checks()
    return render_template("index.html", history=history, result=result,
                           demo_domains=sorted(load_demo_breaches()),
                           message=message)


@app.route("/report/<int:check_id>", methods=["GET"])
def report(check_id):
    data = dbmod.get_check(check_id)
    if not data:
        return "Report not found.", 404
    fmt = request.args.get("format", "html")
    if fmt == "md":
        return report_markdown(data), 200, {
            "Content-Type": "text/markdown; charset=utf-8",
            "Content-Disposition":
                f"attachment; filename=breach-report-{check_id}.md",
        }
    return render_template("report.html", result=data)


if __name__ == "__main__":
    print("Breach Notification Checker v1 — http://127.0.0.1:3131")
    print("Defensive use only: public / legal breach data only.")
    app.run(host="127.0.0.1", port=3131, debug=False)
