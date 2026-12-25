from reports.html_report import generate_html_report
from reports.csv_report import generate_csv_report, safe_csv_value


def sample_result():
    return {
        "target": "http://127.0.0.1:8081",
        "scan_type": "full",
        "status": "completed",
        "summary": {
            "total": 1, "pass": 1, "fail": 0,
            "inconclusive": 0, "error": 0
        },
        "results": [{
            "check_id": "WEB-001",
            "title": "Clickjacking protection",
            "resource": "/catalog",
            "auth_context": "public",
            "status": "pass",
            "severity": "",
            "evidence": "CSP frame-ancestors none",
            "explanation": "Frame policy is restrictive.",
            "remediation": "Keep the policy restrictive."
        }]
    }


def test_html_report_is_generated(tmp_path):
    output = tmp_path / "report.html"
    generate_html_report(sample_result(), output)

    assert output.exists()
    content = output.read_text(encoding="utf-8")
    assert "WEB-001" in content
    assert "Clickjacking protection" in content


def test_html_report_escapes_untrusted_content(tmp_path):
    result = sample_result()
    result["results"][0]["title"] = "<script>alert('test')</script>"

    output = tmp_path / "report.html"
    generate_html_report(result, output)

    content = output.read_text(encoding="utf-8")
    assert "<script>alert('test')</script>" not in content
    assert "&lt;script&gt;" in content


def test_csv_report_is_generated(tmp_path):
    output = tmp_path / "report.csv"
    generate_csv_report(sample_result(), output)

    assert output.exists()
    content = output.read_text(encoding="utf-8-sig")
    assert "WEB-001" in content
    assert "Clickjacking protection" in content


def test_csv_formula_injection_is_prevented():
    assert safe_csv_value("=1+1") == "'=1+1"
    assert safe_csv_value("+SUM(A1:A2)") == "'+SUM(A1:A2)"
    assert safe_csv_value("@test") == "'@test"


def test_csv_normal_text_is_unchanged():
    assert safe_csv_value("Security report") == "Security report"