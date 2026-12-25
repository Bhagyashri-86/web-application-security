
from datetime import datetime
from html import escape
from pathlib import Path


def generate_html_report(scan_result, output_path):
    output = Path(output_path)
    output.parent.mkdir(parents=True, exist_ok=True)

    summary = scan_result.get("summary", {})
    results = scan_result.get("results", [])

    rows = []

    for item in results:
        rows.append(f"""
        <tr>
            <td>{escape(str(item.get('check_id', '')))}</td>
            <td>{escape(str(item.get('title', '')))}</td>
            <td>{escape(str(item.get('resource', '')))}</td>
            <td>{escape(str(item.get('auth_context', '')))}</td>
            <td>{escape(str(item.get('status', '')))}</td>
            <td>{escape(str(item.get('evidence', '')))}</td>
            <td>{escape(str(item.get('explanation', '')))}</td>
            <td>{escape(str(item.get('remediation', '')))}</td>
        </tr>
        """)

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>Security Assessment Report</title>
<style>
body {{ font-family: Arial, sans-serif; margin: 30px; color: #222; }}
h1 {{ color: #17365d; }}
table {{ border-collapse: collapse; width: 100%; }}
th, td {{ border: 1px solid #ccc; padding: 9px; text-align: left; }}
th {{ background: #17365d; color: white; }}
tr:nth-child(even) {{ background: #f2f2f2; }}
</style>
</head>
<body>
<h1>Security Assessment Report</h1>
<p>Target: {escape(str(scan_result.get('target', '')))}</p>
<p>Scan type: {escape(str(scan_result.get('scan_type', '')))}</p>
<p>Status: {escape(str(scan_result.get('status', '')))}</p>
<p>Generated: {datetime.now().isoformat(timespec='seconds')}</p>

<h2>Summary</h2>
<p>Total: {summary.get('total', 0)} |
Pass: {summary.get('pass', 0)} |
Fail: {summary.get('fail', 0)} |
Inconclusive: {summary.get('inconclusive', 0)} |
Errors: {summary.get('error', 0)}</p>

<h2>Findings</h2>
<table>
<thead>
<tr>
<th>Check ID</th><th>Title</th><th>Resource</th>
<th>Authentication</th><th>Status</th><th>Evidence</th>
<th>Explanation</th><th>Remediation</th>
</tr>
</thead>
<tbody>
{''.join(rows)}
</tbody>
</table>
</body>
</html>
"""

    output.write_text(html, encoding="utf-8")
    return str(output)
