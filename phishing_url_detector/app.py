"""Flask entry point for the Phishing URL Detector."""

import os

from flask import Flask, flash, redirect, render_template, request, url_for

from database import (
    add_scan,
    delete_scan,
    get_dashboard_stats,
    get_scans,
    initialise_database,
)
from detector import URLValidationError, analyse_url


app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "replace-this-development-key")

initialise_database()


@app.route("/", methods=["GET", "POST"])
def index():
    if request.method == "POST":
        raw_url = request.form.get("url", "")
        try:
            result = analyse_url(raw_url)
        except URLValidationError as error:
            flash(str(error), "error")
            return redirect(url_for("index"))

        add_scan(result["url"], result["score"], result["classification"])
        return render_template("result.html", result=result)

    recent_scans = get_scans(limit=5)
    return render_template("index.html", recent_scans=recent_scans)


@app.route("/dashboard")
def dashboard():
    stats = get_dashboard_stats()
    recent_scans = get_scans(limit=10)
    return render_template("dashboard.html", stats=stats, recent_scans=recent_scans)


@app.route("/history")
def history():
    return render_template("history.html", scans=get_scans())


@app.post("/history/<int:scan_id>/delete")
def delete_history(scan_id):
    delete_scan(scan_id)
    flash("Scan deleted from history.", "success")
    return redirect(url_for("history"))


@app.errorhandler(404)
def not_found(_error):
    return render_template("index.html", recent_scans=get_scans(limit=5), page_error="Page not found."), 404


if __name__ == "__main__":
    app.run(debug=True)
