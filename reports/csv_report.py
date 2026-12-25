
import csv
from pathlib import Path


def safe_csv_value(value):
    text = str(value if value is not None else "")

    # Prevent spreadsheet formula injection.
    if text.startswith(("=", "+", "-", "@", "\t", "\r")):
        text = "'" + text

    return text


def generate_csv_report(scan_result, output_path):
    output = Path(output_path)
    output.parent.mkdir(parents=True, exist_ok=True)

    results = scan_result.get("results", [])

    fieldnames = [
        "check_id",
        "title",
        "resource",
        "auth_context",
        "status",
        "severity",
        "evidence",
        "explanation",
        "remediation",
    ]

    with output.open("w", newline="", encoding="utf-8-sig") as file:
        writer = csv.DictWriter(file, fieldnames=fieldnames)
        writer.writeheader()

        for item in results:
            row = {
                field: safe_csv_value(item.get(field, ""))
                for field in fieldnames
            }
            writer.writerow(row)

    return str(output)
