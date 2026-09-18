# API Gateway Lambda authorizer — kita-auth
#
# Guest-by-default, blacklist auth. Three credential types on one header:
#   1. Firebase JWT  (Authorization: Bearer <firebase-id-token>)
#   2. User API key  (Authorization: Bearer <api-key>, stored as SHA-256 hash)
#   3. Internal service key (env var, no DB lookup; full access by design)
#
# Returns an IAM policy + string context for downstream Lambdas.
# Request logging is best-effort and can NEVER deny or slow a request.
#
# Configuration (all via environment):
#   FIREBASE_PROJECT_ID   Firebase project id (JWT audience + issuer check)
#   DATABASE_CONFIG       JSON blob {user,password,host,port,database} (secret store)
#   INTERNAL_SERVICE_KEY  long random string for service-to-service calls
#   AUTH_REQUIRED_ROUTES  comma-separated route prefixes requiring auth
#                         (default: /profile,/account/delete,/account/export,
#                          /projects,/api-keys,/billing)
#   AUTHORIZER_TIMEOUT_S  not read here — set the Lambda timeout to <=5s in infra
#
# Wire `validate_api_key_db()` to your schema (see ../sql/user-schema.sql).
import json
import time
import os
import hashlib
from typing import Dict, Any, Optional
import urllib.request
from jose import jwt

ALGORITHMS = ["RS256"]

# ---------------------------------------------------------------------------
# Guest-by-default: only these routes REQUIRE authentication (segment-boundary
# prefix match — "/profile" must NOT match "/profiles"). Everything else passes
# through as guest; entitlement checks live in the backend services, not here.
# Override via AUTH_REQUIRED_ROUTES env (comma-separated).
# ---------------------------------------------------------------------------
DEFAULT_AUTH_REQUIRED_ROUTES = (
    "/profile,"
    "/account/delete,"
    "/account/export,"
    "/projects,"        # covers /list, /create, /update, /delete
    "/api-keys,"        # covers /create, /list, /revoke, /rotate
    "/billing"          # covers checkout / portal / subscription-status
)


def _auth_required_routes():
    raw = os.environ.get("AUTH_REQUIRED_ROUTES", DEFAULT_AUTH_REQUIRED_ROUTES)
    return {r.strip() for r in raw.split(",") if r.strip()}


AUTH_ERROR = {
    "principalId": "unauthorized",
    "policyDocument": {
        "Version": "2012-10-17",
        "Statement": [{
            "Action": "execute-api:Invoke",
            "Effect": "Deny",
            "Resource": "*"
        }]
    }
}

# ---------------------------------------------------------------------------
# Timeout budget: the authorizer Lambda runs with a short timeout (<=5s).
# Every blocking call must fit well inside it. Never use SDK defaults here —
# the default boto3 client (60s + retries) will kill the invocation before any
# `except` block runs. Override every timeout; no retries.
# ---------------------------------------------------------------------------
SECRET_FETCH_TIMEOUT = int(os.environ.get("SECRET_FETCH_TIMEOUT_S", "1"))
DB_CONNECT_TIMEOUT = int(os.environ.get("DB_CONNECT_TIMEOUT_S", "2"))

LOG_BREAKER_COOLDOWN = int(os.environ.get("LOG_BREAKER_COOLDOWN_S", "60"))
LOG_MIN_REMAINING_MS = int(os.environ.get("LOG_MIN_REMAINING_MS", "1500"))
_log_breaker_open_until = 0.0

_db_connection = None


def get_db_connection():
    """Cached DB connection with liveness check (warm-invocation reuse)."""
    global _db_connection
    if _db_connection is not None:
        try:
            with _db_connection.cursor() as cur:
                cur.execute("SELECT 1")
            return _db_connection
        except Exception:
            _db_connection = None
    cfg = json.loads(os.environ["DATABASE_CONFIG"])  # JSON blob from secret store
    import psycopg2
    _db_connection = psycopg2.connect(
        user=cfg["user"], password=cfg["password"],
        host=cfg["host"], port=cfg["port"], database=cfg["database"],
        connect_timeout=DB_CONNECT_TIMEOUT,
    )
    _db_connection.autocommit = True
    return _db_connection


def hash_api_key(api_key: str) -> str:
    """API keys are stored as SHA-256 hashes — never raw."""
    return hashlib.sha256(api_key.encode()).hexdigest()


def verify_firebase_token(token: str) -> Dict[str, Any]:
    """Verify a Firebase ID token against Google's JWKS."""
    project_id = os.environ["FIREBASE_PROJECT_ID"]
    jwks = json.loads(urllib.request.urlopen(
        "https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com"
    ).read())
    kid = jwt.get_unverified_headers(token).get("kid")
    key = next((k for k in jwks["keys"] if k["kid"] == kid), None)
    if not key:
        raise Exception("Invalid key ID")
    decoded = jwt.decode(
        token, key, algorithms=ALGORITHMS,
        audience=project_id,
        issuer=f"https://securetoken.google.com/{project_id}",
    )
    if decoded["exp"] < int(time.time()):
        raise Exception("Token has expired")
    return decoded


def validate_api_key_db(api_key: str) -> Optional[Dict[str, Any]]:
    """
    Validate a user API key against the database.
    Replace with your schema:
        SELECT user_id, tier FROM your_schema.api_keys
        WHERE key_hash = %s AND is_active
    Return None when invalid; a dict with at least 'user_id' when valid.
    """
    raise NotImplementedError("wire to your api_keys table")


def validate_service_key(service_key: str) -> Optional[Dict[str, Any]]:
    """Internal service-to-service key; no DB lookup. Full access by design."""
    expected = os.environ.get("INTERNAL_SERVICE_KEY", "")
    if expected and service_key == expected:
        return {"user_id": "internal-service", "tier": "internal"}
    return None


def is_auth_required_route(path: str) -> bool:
    # Segment-boundary prefix match: "/profile" must NOT match "/profiles".
    return any(path == r or path.startswith(r + "/")
               for r in _auth_required_routes())


def generate_policy(principal_id: str, effect: str, resource: str,
                    context: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    policy = {
        "principalId": principal_id,
        "policyDocument": {
            "Version": "2012-10-17",
            "Statement": [{
                "Action": "execute-api:Invoke",
                "Effect": effect,
                "Resource": resource,
            }]
        },
        "context": {"userId": principal_id},
    }
    # API Gateway context values must be strings.
    if context:
        for k, v in context.items():
            if v is not None:
                policy["context"][k] = str(v)
    return policy


def log_request(event, auth_method, user_id=None, key_hash=None, lambda_context=None):
    """
    Record the request. Three hard rules:
      1. A logging failure must NEVER deny a request. Everything swallowed.
      2. A DB outage must NEVER slow requests. Circuit breaker: trip on first
         failure, stop trying for LOG_BREAKER_COOLDOWN seconds.
      3. Logging must NEVER start work it can't finish. Warm the DB connection
         during init (not in the handler path), and check remaining Lambda
         time before logging — a timeout is not an exception, so the breaker
         can't see it.
    """
    global _log_breaker_open_until
    if time.time() < _log_breaker_open_until:
        return
    if _db_connection is None:
        # Only borrow an already-warm connection. Building one here would add
        # secret-fetch + TCP connect on top of container init and risk the
        # whole invocation on the guest path.
        _log_breaker_open_until = time.time() + LOG_BREAKER_COOLDOWN
        return
    if lambda_context is not None:
        try:
            if lambda_context.get_remaining_time_in_millis() < LOG_MIN_REMAINING_MS:
                return
        except Exception:
            pass
    try:
        get_db_connection().cursor().execute(
            "SELECT your_schema.log_api_request(%s, %s, %s, %s)",
            (auth_method, user_id, key_hash, event.get("path", "/")),
        )
    except Exception as e:
        _log_breaker_open_until = time.time() + LOG_BREAKER_COOLDOWN
        print(f"AUTH_LOG: logging failed, pausing {LOG_BREAKER_COOLDOWN}s: {e}")


def lambda_handler(event, context):
    method_arn = event.get("methodArn", "")
    headers = {k.lower(): v for k, v in (event.get("headers") or {}).items()}
    authz = headers.get("authorization", "")
    token = authz[7:] if authz.lower().startswith("bearer ") else ""

    if not is_auth_required_route(event.get("path", "")):
        # Guest path: allow, log best-effort.
        log_request(event, "guest", lambda_context=context)
        return generate_policy("guest", "Allow", method_arn, {"tier": "guest"})

    if not token:
        return AUTH_ERROR

    # 1) Firebase JWT
    try:
        decoded = verify_firebase_token(token)
        uid = decoded["sub"]
        policy = generate_policy(uid, "Allow", method_arn,
                                 {"authMethod": "firebase", "firebaseUid": uid})
        log_request(event, "firebase", user_id=uid, lambda_context=context)
        return policy
    except Exception:
        pass

    # 2) Internal service key (no DB)
    svc = validate_service_key(token)
    if svc:
        log_request(event, "service", user_id=svc["user_id"], lambda_context=context)
        return generate_policy(svc["user_id"], "Allow", method_arn,
                               {"authMethod": "service", "tier": svc["tier"]})

    # 3) User API key (DB lookup)
    try:
        result = validate_api_key_db(token)
        if result:
            log_request(event, "api_key", user_id=result["user_id"],
                        key_hash=hash_api_key(token), lambda_context=context)
            return generate_policy(result["user_id"], "Allow", method_arn,
                                   {"authMethod": "api_key",
                                    "tier": result.get("tier", "free")})
    except NotImplementedError:
        raise
    except Exception as e:
        print(f"AUTH_DB: API key validation error: {e}")

    return AUTH_ERROR
