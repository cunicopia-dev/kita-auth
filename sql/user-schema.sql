-- kita-auth user-management table shapes (Postgres)
--
-- Apply with:  psql "$DATABASE_URL" -f sql/user-schema.sql
--
-- `app` is a placeholder schema — rename to your app's schema (or search-replace
-- `app.` with your own). Keep the relationships: everything hangs off users,
-- keyed on the Firebase uid (the stable provider id from the ID token's `sub`
-- claim). Your internal uuid is what the rest of your app references.

-- Core user record.
CREATE TABLE IF NOT EXISTS app.users (
    user_id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    firebase_uid       TEXT UNIQUE NOT NULL,      -- sub claim from the ID token
    email              TEXT UNIQUE,
    email_verified     BOOLEAN DEFAULT FALSE,
    display_name       TEXT,
    subscription_tier  TEXT DEFAULT 'free',      -- free | pro | ... (your tiers)
    created_at         TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_users_firebase_uid ON app.users(firebase_uid);

-- Subscription/billing event log (append-only; provider webhooks land here).
CREATE TABLE IF NOT EXISTS app.user_subscription_transactions (
    transaction_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id        UUID NOT NULL REFERENCES app.users(user_id),
    provider       TEXT NOT NULL,                 -- stripe | ...
    provider_event_id TEXT,
    amount         NUMERIC(10,2),
    currency       TEXT DEFAULT 'usd',
    status         TEXT NOT NULL,                 -- succeeded | failed | refunded | ...
    created_at     TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_sub_tx_user ON app.user_subscription_transactions(user_id);

-- API keys: store ONLY the SHA-256 hash; show users a masked preview once.
CREATE TABLE IF NOT EXISTS app.api_keys (
    key_id       UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id      UUID NOT NULL REFERENCES app.users(user_id),
    key_name     TEXT NOT NULL,
    key_hash     TEXT UNIQUE NOT NULL,            -- sha256 hex, what the authorizer looks up
    key_preview  TEXT NOT NULL,                   -- e.g. 'pk_live_****1234'
    tier         TEXT DEFAULT 'free',
    is_active    BOOLEAN DEFAULT TRUE,
    last_used_at TIMESTAMPTZ,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_api_keys_hash ON app.api_keys(key_hash);

-- Consent/legal audit trail: which terms version the user agreed to, when.
-- Version-stamp every consent (tos_version / privacy_version) at agreement time;
-- the doc versions themselves live wherever your legal docs live.
CREATE TABLE IF NOT EXISTS app.user_legal_agreements (
    agreement_id   UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id        UUID NOT NULL REFERENCES app.users(user_id),
    tos_version    TEXT NOT NULL,
    privacy_version TEXT NOT NULL,
    agreed_at      TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- Login events (append-only; feeds security + growth analytics).
CREATE TABLE IF NOT EXISTS app.user_login_events (
    event_id     UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id      UUID REFERENCES app.users(user_id),
    firebase_uid TEXT,
    provider     TEXT,                            -- google | apple | email | oauth
    ip_address   TEXT,
    user_agent   TEXT,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- Soft-delete audit log (account deletion is a request + log, not a cascade).
CREATE TABLE IF NOT EXISTS app.user_delete_request_log (
    request_id  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id     UUID NOT NULL,
    reason      TEXT,
    requested_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    completed_at TIMESTAMPTZ
);

-- Every-request telemetry, written by the authorizer (best-effort; see README
-- "Logging that can't break auth"). Wire `log_api_request` or point the
-- authorizer at your own logging function.
CREATE TABLE IF NOT EXISTS app.api_request_logs (
    request_id       TEXT PRIMARY KEY,
    auth_method      TEXT,                        -- guest | firebase | api_key | service
    user_id          UUID,
    http_method      TEXT,
    path             TEXT,
    query_string     TEXT,
    ip_address       TEXT,
    user_agent       TEXT,
    environment      TEXT,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);
