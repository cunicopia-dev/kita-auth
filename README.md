# kita-auth

Authentication + authorization building blocks for the [kita](https://github.com/cunicopia-dev/kita-auth) micro-SaaS framework (Keith's Information Technology Architecture). Firebase on the client, a Lambda authorizer at the API gateway, Postgres for the user store. Guest-by-default, three credential types, logging that can never break auth.

## What's inside

```
kita-auth/
├── authorizer/
│   ├── lambda_function.py     # API Gateway TOKEN/REQUEST Lambda authorizer
│   ├── requirements.txt       # python-jose, psycopg2-binary
│   └── test_authorizer.py     # smoke tests for the pure functions (no AWS/DB)
├── sql/
│   └── user-schema.sql        # users, api_keys, login events, legal audit, request logs
└── frontend/
    └── auth-store.pattern.ts  # Pinia session state machine (Nuxt 3 + Firebase)
```

### 1. API authorizer (`authorizer/`)

Guest-by-default, blacklist auth: most routes are public; only routes in
`AUTH_REQUIRED_ROUTES` demand credentials (segment-boundary prefix match —
`/profile` never matches `/profiles`). Entitlement/tier checks stay in your
backend services, not in the authorizer.

One `Authorization: Bearer` header, three credential types:
1. **Firebase JWT** — verified against Google's JWKS (`kid` key selection, RS256,
   audience + issuer pinned to your project, explicit expiry check).
2. **User API key** — SHA-256 hashed, looked up in `app.api_keys`. Keys are
   never stored raw; only masked previews (`pk_live_****1234`) are shown.
3. **Internal service key** — env-var comparison, no DB lookup, full access
   for service-to-service calls.

Returns an IAM policy with a string `context` map (`userId`, `tier`,
`authMethod`, ...) that downstream Lambdas read instead of re-validating.

**Timeout budget discipline.** The authorizer Lambda runs at ≤5s, so every
blocking call is budgeted: secret fetch 1s, DB connect 2s, no retries, ever.
The default boto3 client (60s + retries) will kill the invocation before any
`except` block runs — always override.

**Logging that can't break auth** — three rules, enforced in code:
1. A logging failure must never deny a request. Everything swallowed.
2. A DB outage must never slow requests. Circuit breaker: trip on first
   failure, stop trying for `LOG_BREAKER_COOLDOWN` (60s).
3. Logging must never start work it can't finish. Only borrow an already-warm
   DB connection; check remaining Lambda time before logging.

### 2. User schema (`sql/`)

`users` (keyed on Firebase `uid`), `user_subscription_transactions`
(append-only billing events), `api_keys` (hash-only), `user_legal_agreements`
(version-stamped consent), `user_login_events`, `user_delete_request_log`
(soft-delete audit), `api_request_logs` (authorizer telemetry). `app` is a
placeholder schema — rename to yours.

### 3. Frontend session machine (`frontend/`)

Pinia store pattern: `currentUser` → `getIdToken()` → `POST /auth/sync` →
store populated. The critical detail: pages and middleware gate on
`whenReady()` (a promise), not on `currentUser` alone, or first paint bounces
signed-in users to `/signin`. A `syncInProgress` lock prevents concurrent
syncs; profile fields are cached in localStorage so the shell renders before
the backend round-trip. Every provider (Google / Apple / email / OAuth)
converges on the same sync endpoint — one provisioning path.

## Spin-up

```bash
# 1. Schema
psql "$DATABASE_URL" -f sql/user-schema.sql
#    (rename the `app` schema first, or: sed -i 's/app\./myapp./g' sql/user-schema.sql)

# 2. Authorizer tests (no AWS needed)
cd authorizer && python3 -m pip install -r requirements.txt
python3 test_authorizer.py

# 3. Deploy as a Lambda authorizer (TOKEN type, ≤5s timeout)
#    - handler: lambda_function.lambda_handler
#    - env: FIREBASE_PROJECT_ID, DATABASE_CONFIG (JSON blob from your secret
#      store), INTERNAL_SERVICE_KEY, AUTH_REQUIRED_ROUTES (optional)
#    - attach to API Gateway as the default authorizer

# 4. Frontend: adapt frontend/auth-store.pattern.ts into your Nuxt app,
#    call initializeAuth() in a plugin, gate routes on whenReady().
#    Implement POST /auth/sync on your backend: verify the ID token,
#    upsert the user row, return { user }.
```

## Environment

| Name | Shape | Purpose |
|---|---|---|
| `FIREBASE_PROJECT_ID` | e.g. `myapp` | JWT audience/issuer check |
| `DATABASE_CONFIG` | JSON `{user,password,host,port,database}` | authorizer DB access (from secret store, never baked in) |
| `INTERNAL_SERVICE_KEY` | long random string | service-to-service auth |
| `AUTH_REQUIRED_ROUTES` | comma-separated prefixes | overrides the default protected-route set |
| `SECRET_FETCH_TIMEOUT_S` | seconds (default 1) | secret-store client timeout |
| `DB_CONNECT_TIMEOUT_S` | seconds (default 2) | DB connect timeout |
| `LOG_BREAKER_COOLDOWN_S` | seconds (default 60) | logging circuit-breaker cooldown |
| `LOG_MIN_REMAINING_MS` | ms (default 1500) | skip logging below this remaining Lambda time |

Secrets come from a parameter/secret store (SSM, etc.), never baked into the
bundle, and secret clients use short timeouts with no retries. Shapes only —
no values are committed anywhere in this repo.

## Adapting to your app

- `validate_api_key_db()` in `lambda_function.py` raises `NotImplementedError`
  on purpose — wire it to your `api_keys` table (hash lookup + `is_active`).
- `log_request()` calls `your_schema.log_api_request(...)` — point it at your
  logging function or table from `sql/user-schema.sql`.
- Default protected routes (`/profile`, `/account/*`, `/projects`,
  `/api-keys`, `/billing`) are a starting set — override via env.

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
If you build on kita-auth, keep the NOTICE with your copy.

kita-auth is part of [kita](https://github.com/cunicopia-dev/kita), a kit of small parts for building micro-SaaS.
