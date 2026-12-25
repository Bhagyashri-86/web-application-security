import pytest
from scanner.security import validate_origin


def test_valid_loopback_origin():
    assert validate_origin(
        "http://127.0.0.1:8081/catalog",
        "http://127.0.0.1:8081"
    ) is True


def test_reject_external_ip():
    with pytest.raises(ValueError):
        validate_origin(
            "http://192.168.1.10:8081",
            "http://192.168.1.10:8081"
        )


def test_reject_different_port():
    with pytest.raises(ValueError):
        validate_origin(
            "http://127.0.0.1:8082/catalog",
            "http://127.0.0.1:8081"
        )


def test_reject_https():
    with pytest.raises(ValueError):
        validate_origin(
            "https://127.0.0.1:8081/catalog",
            "http://127.0.0.1:8081"
        )


def test_reject_url_credentials():
    with pytest.raises(ValueError):
        validate_origin(
            "http://user:password@127.0.0.1:8081",
            "http://127.0.0.1:8081"
        )


def test_reject_hostname_instead_of_ip():
    with pytest.raises(ValueError):
        validate_origin(
            "http://localhost:8081",
            "http://127.0.0.1:8081"
        )