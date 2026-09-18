"""Smoke tests for the authorizer's pure functions (no AWS, no DB, no network).

Run:  python3 -m pytest authorizer/test_authorizer.py
   or: python3 authorizer/test_authorizer.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import lambda_function as auth  # noqa: E402


def test_route_matching():
    assert auth.is_auth_required_route("/profile")
    assert auth.is_auth_required_route("/profile/settings")
    assert auth.is_auth_required_route("/api-keys/rotate")
    # Segment boundaries: must NOT match lookalikes
    assert not auth.is_auth_required_route("/profiles")
    assert not auth.is_auth_required_route("/api-keys-public")
    # Guest path
    assert not auth.is_auth_required_route("/public/pricing")
    assert not auth.is_auth_required_route("/")


def test_route_matching_env_override(monkeypatch=None):
    os.environ["AUTH_REQUIRED_ROUTES"] = "/admin,/internal"
    try:
        assert auth.is_auth_required_route("/admin/users")
        assert not auth.is_auth_required_route("/profile")
    finally:
        del os.environ["AUTH_REQUIRED_ROUTES"]


def test_hash_api_key():
    import hashlib
    h = auth.hash_api_key("secret-key")
    assert h == hashlib.sha256(b"secret-key").hexdigest()
    assert len(h) == 64


def test_generate_policy_allow():
    p = auth.generate_policy("user-123", "Allow", "arn:aws:execute-api:x",
                             {"tier": "pro", "n": 5})
    assert p["principalId"] == "user-123"
    assert p["policyDocument"]["Statement"][0]["Effect"] == "Allow"
    # Context values must be strings
    assert p["context"]["tier"] == "pro"
    assert p["context"]["n"] == "5"
    assert p["context"]["userId"] == "user-123"


def test_generate_policy_deny_shape():
    assert auth.AUTH_ERROR["policyDocument"]["Statement"][0]["Effect"] == "Deny"


def test_service_key():
    os.environ["INTERNAL_SERVICE_KEY"] = "s3cr3t"
    try:
        assert auth.validate_service_key("s3cr3t")["tier"] == "internal"
        assert auth.validate_service_key("wrong") is None
    finally:
        del os.environ["INTERNAL_SERVICE_KEY"]


def test_guest_path_lambda_handler():
    event = {"path": "/public/pricing", "methodArn": "arn:test", "headers": {}}
    resp = auth.lambda_handler(event, None)
    assert resp["policyDocument"]["Statement"][0]["Effect"] == "Allow"
    assert resp["principalId"] == "guest"


def test_protected_path_no_token_denied():
    event = {"path": "/profile", "methodArn": "arn:test", "headers": {}}
    resp = auth.lambda_handler(event, None)
    assert resp["principalId"] == "unauthorized"


if __name__ == "__main__":
    test_route_matching()
    test_route_matching_env_override()
    test_hash_api_key()
    test_generate_policy_allow()
    test_generate_policy_deny_shape()
    test_service_key()
    test_guest_path_lambda_handler()
    test_protected_path_no_token_denied()
    print("all authorizer smoke tests passed")
