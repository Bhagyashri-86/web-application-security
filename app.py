
from flask import Flask, render_template, request, jsonify

from scanner.engine import scan_target
from pathlib import Path
from flask import send_file
from reports.html_report import generate_html_report
from reports.csv_report import generate_csv_report

app = Flask(__name__)

app.config["SECRET_KEY"] = "local-development-only"

DEFAULT_TARGET = "http://127.0.0.1:8081"


@app.route("/", methods=["GET"])
def dashboard():
    return render_template("index.html")


@app.route("/scan", methods=["POST"])
def start_scan():
    target = request.form.get("target", DEFAULT_TARGET).strip()
    scan_type = request.form.get("scan_type", "full").strip().lower()

    try:
        result = scan_target(
            base_url=target,
            scan_type=scan_type,
        )
        return render_template("results.html", result=result)

    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

    except Exception:
        app.logger.exception("Scan failed")
        return jsonify({"error": "The scan could not be completed."}), 500


@app.route("/api/scan", methods=["POST"])
def api_scan():
    data = request.get_json(silent=True) or {}

    target = data.get("target", DEFAULT_TARGET)
    scan_type = data.get("scan_type", "full")

    try:
        result = scan_target(
            base_url=target,
            scan_type=scan_type,
        )
        return jsonify(result)

    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

    except Exception:
        app.logger.exception("API scan failed")
        return jsonify({"error": "The scan could not be completed."}), 500


@app.route("/health", methods=["GET"])
def health():
    return jsonify({
        "status": "healthy",
        "application": "Security Assessment Engine"
    })

REPORT_DIR = Path("sample_reports")
REPORT_DIR.mkdir(exist_ok=True)


@app.route("/download/<report_type>", methods=["POST"])
def download_report(report_type):
    data = request.get_json(silent=True) or {}

    scan_result = data.get("scan_result")

    if not isinstance(scan_result, dict) or not isinstance(scan_result.get("results"), list):
        return jsonify({"error": "A valid scan result is required."}), 400

    if report_type == "html":
        report_path = REPORT_DIR / "security_report.html"
        generate_html_report(scan_result, report_path)
        mimetype = "text/html"

    elif report_type == "csv":
        report_path = REPORT_DIR / "security_report.csv"
        generate_csv_report(scan_result, report_path)
        mimetype = "text/csv"

    else:
        return jsonify({"error": "Unsupported report type."}), 400

    return send_file(
        report_path,
        as_attachment=True,
        download_name=report_path.name,
        mimetype=mimetype
    )


if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )
