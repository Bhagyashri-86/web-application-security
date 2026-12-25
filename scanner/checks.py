import requests

from scanner.security import safe_request


DEFAULT_PATHS = {
    "catalog": "/catalog",
    "profile": "/private/profile",
    "admin": "/admin",
    "diagnostics": "/diagnostics",
}

SESSION_COOKIE = "lab_session"


def make_result(check_id, title, resource, auth_context, status,
                evidence, explanation, remediation,
                severity=None, rationale=None):
    result = {
        "check_id": check_id,
        "title": title,
        "resource": resource,
        "auth_context": auth_context,
        "status": status,
        "evidence": str(evidence),
        "explanation": explanation,
        "remediation": remediation,
    }

    if severity:
        result["severity"] = severity

    if rationale:
        result["rationale"] = rationale

    return result


def request_resource(session, base_url, path):
    """Make a request only to the configured authorized origin."""
    if session is None:
        raise ValueError("Required session is not available")

    url = base_url.rstrip("/") + path

    return safe_request(
        session=session,
        method="GET",
        url=url,
        authorized_origin=base_url,
    )


def get_cookie(session, cookie_name=SESSION_COOKIE):
    if session is None:
        return None

    for cookie in session.cookies:
        if cookie.name == cookie_name:
            return cookie

    return None


def cookie_attributes(cookie):
    """Return cookie security attributes without exposing its value."""
    if cookie is None:
        return {}

    attributes = {
        str(key).lower(): value
        for key, value in getattr(cookie, "_rest", {}).items()
    }

    return attributes


def contains_admin_record(admin_response, analyst_response):
    """
    Detect whether the analyst received the same synthetic admin record.
    Compare response content, not just HTTP status codes.
    """
    admin_text = admin_response.text.strip()
    analyst_text = analyst_response.text.strip()

    if not admin_text or not analyst_text:
        return False

    if admin_text == analyst_text:
        return True

    try:
        admin_json = admin_response.json()
        analyst_json = analyst_response.json()

        if isinstance(admin_json, dict) and isinstance(analyst_json, dict):
            for key, value in admin_json.items():
                if key in analyst_json and analyst_json[key] == value:
                    if value not in ("", None, [], {}):
                        return True
    except ValueError:
        pass

    return False


def run_security_checks(
    base_url,
    public_session=None,
    analyst_session=None,
    admin_session=None,
    paths=None,
):
    """
    Run all eight security checks against the configured lab origin.

    Sessions must be created by the authentication module.
    A missing session produces an inconclusive result, not a false pass.
    """
    configured_paths = DEFAULT_PATHS.copy()

    if paths:
        configured_paths.update(paths)

    results = []

    # WEB-001: Clickjacking protection
    try:
        response = request_resource(
            public_session, base_url, configured_paths["catalog"]
        )

        csp = response.headers.get("Content-Security-Policy", "")
        x_frame = response.headers.get("X-Frame-Options", "")

        frame_ancestors = ""

        for directive in csp.split(";"):
            directive = directive.strip()
            if directive.lower().startswith("frame-ancestors"):
                frame_ancestors = directive
                break

        csp_values = frame_ancestors.lower().split()[1:]
        csp_protected = bool(csp_values) and "*" not in csp_values
        x_frame_protected = x_frame.strip().lower() in (
            "deny", "sameorigin"
        )

        if csp_protected or x_frame_protected:
            results.append(make_result(
                "WEB-001", "Clickjacking protection",
                configured_paths["catalog"], "public", "pass",
                f"Content-Security-Policy: {csp or 'Not present'}; "
                f"X-Frame-Options: {x_frame or 'Not present'}",
                "A restrictive frame policy was found in the response.",
                "Keep the frame policy restrictive and review trusted origins."
            ))
        else:
            results.append(make_result(
                "WEB-001", "Clickjacking protection",
                configured_paths["catalog"], "public", "fail",
                f"Content-Security-Policy: {csp or 'Not present'}; "
                f"X-Frame-Options: {x_frame or 'Not present'}",
                "No effective frame restriction was detected.",
                "Set Content-Security-Policy frame-ancestors to 'none' or "
                "'self', or configure X-Frame-Options as DENY or SAMEORIGIN.",
                "medium",
                "The response does not show an effective anti-framing policy."
            ))

    except (requests.RequestException, ValueError) as exc:
        results.append(make_result(
            "WEB-001", "Clickjacking protection",
            configured_paths["catalog"], "public", "error",
            type(exc).__name__,
            "The catalog request could not be assessed.",
            "Verify that the configured lab resource is available."
        ))

    # WEB-002: MIME-sniffing protection
    try:
        response = request_resource(
            public_session, base_url, configured_paths["catalog"]
        )
        value = response.headers.get("X-Content-Type-Options", "")

        if value.strip().lower() == "nosniff":
            status = "pass"
            explanation = "The response includes X-Content-Type-Options: nosniff."
        else:
            status = "fail"
            explanation = "The response does not set X-Content-Type-Options to nosniff."

        results.append(make_result(
            "WEB-002", "MIME-sniffing protection",
            configured_paths["catalog"], "public", status,
            f"X-Content-Type-Options: {value or 'Not present'}",
            explanation,
            "Add the response header X-Content-Type-Options: nosniff.",
            None if status == "pass" else "low",
            None if status == "pass" else "Browsers may interpret content using MIME sniffing."
        ))

    except (requests.RequestException, ValueError) as exc:
        results.append(make_result(
            "WEB-002", "MIME-sniffing protection",
            configured_paths["catalog"], "public", "error",
            type(exc).__name__,
            "The catalog response could not be assessed.",
            "Verify that the configured lab resource is available."
        ))

    # WEB-003 and WEB-004: Session cookie attributes
    cookie = get_cookie(analyst_session)
    attributes = cookie_attributes(cookie)

    # WEB-003: HttpOnly
    if cookie is None:
        results.append(make_result(
            "WEB-003", "Session cookie HttpOnly",
            "Login session cookie", "analyst", "inconclusive",
            "Session cookie could not be verified.",
            "The scanner could not find the configured session cookie.",
            "Confirm the login response sets the expected session cookie."
        ))
    else:
        http_only = (
            "httponly" in attributes
            or cookie.has_nonstandard_attr("HttpOnly")
        )

        results.append(make_result(
            "WEB-003", "Session cookie HttpOnly",
            "Login session cookie", "analyst",
            "pass" if http_only else "fail",
            f"HttpOnly: {'Present' if http_only else 'Missing'}",
            "The session cookie has the HttpOnly attribute."
            if http_only else
            "The session cookie does not have the HttpOnly attribute.",
            "Set the HttpOnly attribute on the session cookie.",
            None if http_only else "medium",
            None if http_only else "Without HttpOnly, client-side scripts may access the cookie."
        ))

    # WEB-004: SameSite
    if cookie is None:
        results.append(make_result(
            "WEB-004", "Session cookie SameSite",
            "Login session cookie", "analyst", "inconclusive",
            "Session cookie could not be verified.",
            "The scanner could not inspect the configured session cookie.",
            "Confirm the login response sets the expected session cookie."
        ))
    else:
        same_site = str(attributes.get("samesite", "")).lower()
        protected = same_site in ("lax", "strict")

        results.append(make_result(
            "WEB-004", "Session cookie SameSite",
            "Login session cookie", "analyst",
            "pass" if protected else "fail",
            f"SameSite: {same_site or 'Not present'}",
            "The cookie uses an explicit SameSite=Lax or Strict policy."
            if protected else
            "The cookie does not use an explicit SameSite=Lax or Strict policy.",
            "Set SameSite=Lax or SameSite=Strict according to the application's needs.",
            None if protected else "medium",
            None if protected else "SameSite helps reduce cross-site cookie sending but is not a complete CSRF defence."
        ))

    # WEB-005: Unauthenticated access to private profile
    try:
        response = request_resource(
            public_session, base_url, configured_paths["profile"]
        )

        if response.status_code in (401, 403):
            status = "pass"
            explanation = "The private profile rejected an unauthenticated request."
            severity = None
        elif response.status_code == 200 and response.text.strip():
            status = "fail"
            explanation = "The private profile returned content without authentication."
            severity = "high"
        else:
            status = "inconclusive"
            explanation = (
                f"The response status was {response.status_code}; "
                "the scanner could not confirm whether private data was exposed."
            )
            severity = None

        results.append(make_result(
            "WEB-005", "Unauthenticated profile access",
            configured_paths["profile"], "public", status,
            f"HTTP {response.status_code}",
            explanation,
            "Require a valid authenticated session before returning private profile data.",
            severity,
            "A protected resource should deny unauthenticated access."
            if status == "fail" else None
        ))

    except (requests.RequestException, ValueError) as exc:
        results.append(make_result(
            "WEB-005", "Unauthenticated profile access",
            configured_paths["profile"], "public", "error",
            type(exc).__name__,
            "The private profile request could not be assessed.",
            "Verify that the configured lab resource is available."
        ))

    # WEB-006: Admin-only access control
    try:
        if admin_session is None or analyst_session is None:
            raise ValueError("Admin or analyst session is unavailable")

        admin_response = request_resource(
            admin_session, base_url, configured_paths["admin"]
        )
        analyst_response = request_resource(
            analyst_session, base_url, configured_paths["admin"]
        )

        admin_has_record = (
            admin_response.status_code == 200
            and bool(admin_response.text.strip())
        )

        if not admin_has_record:
            status = "inconclusive"
            evidence = (
                f"Admin HTTP {admin_response.status_code}; "
                f"Analyst HTTP {analyst_response.status_code}"
            )
            explanation = (
                "The admin session did not return a verifiable record, "
                "so the access-control comparison is inconclusive."
            )
            severity = None

        elif analyst_response.status_code in (401, 403):
            status = "pass"
            evidence = (
                f"Admin HTTP {admin_response.status_code}; "
                f"Analyst HTTP {analyst_response.status_code}"
            )
            explanation = (
                "The admin session received the record and the analyst "
                "session was denied access."
            )
            severity = None

        elif (
            analyst_response.status_code == 200
            and contains_admin_record(admin_response, analyst_response)
        ):
            status = "fail"
            evidence = (
                "The analyst response contains the same synthetic admin record."
            )
            explanation = (
                "The analyst session received the admin-only record."
            )
            severity = "critical"

        else:
            status = "inconclusive"
            evidence = (
                f"Admin HTTP {admin_response.status_code}; "
                f"Analyst HTTP {analyst_response.status_code}"
            )
            explanation = (
                "The admin received content, but the scanner could not "
                "confirm whether the analyst received the same protected record."
            )
            severity = None

        results.append(make_result(
            "WEB-006", "Admin-only access control",
            configured_paths["admin"], "admin and analyst", status,
            evidence,
            explanation,
            "Enforce server-side role checks before returning admin-only records.",
            severity,
            "Only an authorized admin role should receive the synthetic admin record."
            if status == "fail" else None
        ))

    except (requests.RequestException, ValueError) as exc:
        results.append(make_result(
            "WEB-006", "Admin-only access control",
            configured_paths["admin"], "admin and analyst", "inconclusive",
            type(exc).__name__,
            "Both role-based responses could not be compared.",
            "Verify that both analyst and admin sessions are authenticated."
        ))

    # WEB-007: Private profile cache control
    try:
        response = request_resource(
            analyst_session, base_url, configured_paths["profile"]
        )

        cache_control = response.headers.get("Cache-Control", "")
        directives = {
            item.strip().lower()
            for item in cache_control.split(",")
        }
        protected = "no-store" in directives

        if response.status_code != 200:
            status = "inconclusive"
            explanation = (
                f"The authenticated profile request returned HTTP "
                f"{response.status_code}, so its cache policy could not be verified."
            )
        elif protected:
            status = "pass"
            explanation = "The authenticated profile response includes Cache-Control: no-store."
        else:
            status = "fail"
            explanation = "The authenticated profile response does not include Cache-Control: no-store."

        results.append(make_result(
            "WEB-007", "Private profile cache control",
            configured_paths["profile"], "analyst", status,
            f"HTTP {response.status_code}; Cache-Control: "
            f"{cache_control or 'Not present'}",
            explanation,
            "Set Cache-Control: no-store on responses containing private profile data.",
            "medium" if status == "fail" else None,
            "Sensitive authenticated responses should not be stored by caches."
            if status == "fail" else None
        ))

    except (requests.RequestException, ValueError) as exc:
        results.append(make_result(
            "WEB-007", "Private profile cache control",
            configured_paths["profile"], "analyst", "error",
            type(exc).__name__,
            "The authenticated profile response could not be assessed.",
            "Verify that the analyst session and profile resource are available."
        ))

    # WEB-008: Debug information disclosure
    try:
        response = request_resource(
            public_session, base_url, configured_paths["diagnostics"]
        )

        body = response.text
        debug_found = "debug_trace" in body.lower()

        try:
            data = response.json()
            if isinstance(data, dict):
                debug_found = debug_found or "debug_trace" in {
                    str(key).lower() for key in data.keys()
                }
        except ValueError:
            pass

        if debug_found:
            status = "fail"
            explanation = "The diagnostics response exposes a debug_trace field."
            severity = "medium"
        else:
            status = "pass"
            explanation = (
                "No debug_trace disclosure was found in the diagnostics response. "
                "An HTTP 500 status by itself is not treated as information disclosure."
            )
            severity = None

        results.append(make_result(
            "WEB-008", "Debug information disclosure",
            configured_paths["diagnostics"], "public", status,
            f"HTTP {response.status_code}; debug_trace: "
            f"{'Found' if debug_found else 'Not found'}",
            explanation,
            "Return a generic error response and keep stack traces and debug details out of client responses.",
            severity,
            "Debug traces may reveal internal implementation details."
            if debug_found else None
        ))

    except (requests.RequestException, ValueError) as exc:
        results.append(make_result(
            "WEB-008", "Debug information disclosure",
            configured_paths["diagnostics"], "public", "error",
            type(exc).__name__,
            "The diagnostics response could not be inspected.",
            "Verify that the configured diagnostics resource is available."
        ))

    return results