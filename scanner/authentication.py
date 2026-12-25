
import requests
from scanner.security import safe_request

DEFAULT_LOGIN_PATH = "/login"
DEFAULT_VERIFY_PATH = "/whoami"
DEFAULT_SESSION_COOKIE = "lab_session"
def create_authenticated_session(
    base_url,
    username,
    password,
    login_path=DEFAULT_LOGIN_PATH,
    verify_path=DEFAULT_VERIFY_PATH,
    username_field="username",
    password_field="password",
    session_cookie=DEFAULT_SESSION_COOKIE
):
    """
    Login and verify an authenticated session.
    Returns:
        session, login_verified, role, evidence
    """

    session = requests.Session()
    login_url = base_url.rstrip("/") + login_path
    try:
        response = safe_request(
            session=session,
            method="POST",
            url=login_url,
            authorized_origin=base_url,
            data={
                username_field: username,
                password_field: password
            }
        )

        if response.status_code != 200:
            return session, False, "", "Login request failed"

        try:
            login_data = response.json()
        except ValueError:
            return session, False, "", "Invalid login response"

        if login_data.get("authenticated") is not True:
            return session, False, "", "Login was rejected"

        cookie = session.cookies.get(session_cookie)

        if not cookie:
            return session, False, "", "Session cookie missing"

        verify_url = base_url.rstrip("/") + verify_path

        verify_response = safe_request(
            session=session,
            method="GET",
            url=verify_url,
            authorized_origin=base_url
        )

        if verify_response.status_code != 200:
            return session, False, "", "Session verification failed"

        try:
            verify_data = verify_response.json()
        except ValueError:
            return session, False, "", "Invalid verification response"

        role = verify_data.get("role", "")

        if role not in ("analyst", "admin"):
            return session, False, "", "Unknown authenticated role"

        return session, True, role, "Login and session verified"

    except requests.RequestException:
        return session, False, "", "Authentication request error"

    except ValueError:
        return session, False, "", "Invalid or unauthorized origin"
