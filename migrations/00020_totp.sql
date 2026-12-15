-- +goose Up
-- TOTP second factor for password accounts (spec §5.5). The secret is
-- encrypted (AES-256-GCM, key <data>/totp.key, the user ID as AAD). A setup
-- that is not confirmed yet is stored nowhere: it travels sealed in the setup
-- form, so a row here always means TOTP is on.
CREATE TABLE user_totp (
    user_id    BIGINT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    secret_enc BYTEA NOT NULL,
    enabled_at TIMESTAMPTZ NOT NULL,
    last_step  BIGINT NOT NULL DEFAULT 0
);

CREATE TABLE totp_recovery_codes (
    id        BIGSERIAL PRIMARY KEY,
    user_id   BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash BYTEA NOT NULL,
    used_at   TIMESTAMPTZ
);
CREATE INDEX totp_recovery_codes_user ON totp_recovery_codes (user_id) WHERE used_at IS NULL;

-- +goose Down
DROP TABLE IF EXISTS totp_recovery_codes;
DROP TABLE IF EXISTS user_totp;
