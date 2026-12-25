
from urllib.parse import urljoin, urlsplit
import ipaddress
import requests


DEFAULT_TIMEOUT = 8
MAX_REDIRECTS = 5


def validate_origin(url, authorized_origin):

    target = urlsplit(url)
    allowed = urlsplit(authorized_origin)

    if target.scheme != "http":
        raise ValueError("Only HTTP is allowed")

    if target.username or target.password:
        raise ValueError("URL credentials are not allowed")

    if not target.hostname:
        raise ValueError("Invalid hostname")

    try:
        target_ip = ipaddress.ip_address(target.hostname)
    except ValueError:
        raise ValueError("Only IP loopback addresses are allowed")

    if not target_ip.is_loopback:
        raise ValueError("Target must be a loopback address")

    if allowed.scheme != "http":
        raise ValueError("Invalid authorized scheme")

    if allowed.hostname != target.hostname:
        raise ValueError("Hostname mismatch")

    if allowed.port != target.port:
        raise ValueError("Port mismatch")

    if allowed.username or allowed.password:
        raise ValueError("Invalid authorized origin")

    return True


def safe_request(
    session,
    method,
    url,
    authorized_origin,
    timeout=DEFAULT_TIMEOUT,
    **kwargs
):

    current_url = url
    current_method = method.upper()

    for redirect_count in range(MAX_REDIRECTS + 1):

        validate_origin(current_url, authorized_origin)

        response = session.request(
            method=current_method,
            url=current_url,
            timeout=timeout,
            allow_redirects=False,
            **kwargs
        )

        if response.status_code not in (301, 302, 303, 307, 308):
            return response

        location = response.headers.get("Location")

        if not location:
            return response

        if redirect_count == MAX_REDIRECTS:
            response.close()
            raise requests.TooManyRedirects(
                "Maximum redirect count exceeded"
            )

        next_url = urljoin(current_url, location)

        # Validate redirect before sending another request.
        try:
            validate_origin(next_url, authorized_origin)
        except ValueError:
            response.close()
            raise

        status = response.status_code
        response.close()

        if status == 303:
            current_method = "GET"
            kwargs.pop("data", None)
            kwargs.pop("json", None)

        current_url = next_url

    raise requests.TooManyRedirects("Redirect limit exceeded")
