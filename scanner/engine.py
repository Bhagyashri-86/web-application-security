import requests

from scanner.authentication import create_authenticated_session
from scanner.checks import run_security_checks


def create_public_session():
    """Create a session for unauthenticated requests."""
    return requests.Session()


def scan_target(
    base_url,
    analyst_username="analyst",
    analyst_password="analyst-lab",
    admin_username="admin",
    admin_password="admin-lab",
    scan_type="full",
    paths=None,
):
    """
    Run a public or full security assessment.

    Public scan:
        WEB-001, WEB-002, WEB-005, WEB-008

    Full scan:
        All eight checks.
    """

    base_url = base_url.rstrip("/")

    if scan_type not in ("public", "full"):
        raise ValueError("scan_type must be 'public' or 'full'")

    public_session = create_public_session()

    analyst_session = None
    admin_session = None

    analyst_authenticated = False
    admin_authenticated = False

    authentication_errors = []

    if scan_type == "full":
        analyst_session, analyst_authenticated, analyst_role, analyst_message = (
            create_authenticated_session(
                base_url,
                analyst_username,
                analyst_password,
            )
        )

        if not analyst_authenticated or analyst_role != "analyst":
            authentication_errors.append(
                "Analyst authentication: " + analyst_message
            )
            analyst_session = None

        admin_session, admin_authenticated, admin_role, admin_message = (
            create_authenticated_session(
                base_url,
                admin_username,
                admin_password,
            )
        )

        if not admin_authenticated or admin_role != "admin":
            authentication_errors.append(
                "Admin authentication: " + admin_message
            )
            admin_session = None

    results = run_security_checks(
        base_url=base_url,
        public_session=public_session,
        analyst_session=analyst_session,
        admin_session=admin_session,
        paths=paths,
    )

    if scan_type == "public":
        allowed_checks = {"WEB-001", "WEB-002", "WEB-005", "WEB-008"}
        results = [
            result for result in results
            if result["check_id"] in allowed_checks
        ]

    statuses = [result["status"] for result in results]

    error_count = statuses.count("error")
    inconclusive_count = statuses.count("inconclusive")

    if scan_type == "full" and authentication_errors:
        scan_status = "partial"
    elif error_count == len(results):
        scan_status = "failed"
    elif error_count or inconclusive_count:
        scan_status = "partial"
    else:
        scan_status = "completed"

    summary = {
        "total": len(results),
        "pass": statuses.count("pass"),
        "fail": statuses.count("fail"),
        "inconclusive": inconclusive_count,
        "error": error_count,
    }

    return {
        "target": base_url,
        "scan_type": scan_type,
        "status": scan_status,
        "summary": summary,
        "authentication_errors": authentication_errors,
        "results": results,
    }