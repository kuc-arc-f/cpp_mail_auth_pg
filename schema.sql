BEGIN;

CREATE TABLE IF NOT EXISTS users (
  id             BIGSERIAL PRIMARY KEY,
  email          TEXT NOT NULL UNIQUE,          -- アプリ側で lower()/trim 正規化
  password_hash  TEXT NOT NULL,                 -- Argon2id
  email_verified BOOLEAN NOT NULL DEFAULT FALSE,
  created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_login_at  TIMESTAMPTZ
);

-- state: 'pending' = パスワード通過/OTP待ち, 'active' = ログイン済み
CREATE TABLE IF NOT EXISTS sessions (
  id_hash    TEXT PRIMARY KEY,                  -- sha256(token) を hex で保存
  user_id    BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  state      TEXT NOT NULL CHECK (state IN ('pending','active')),
  ip         TEXT NOT NULL DEFAULT '',
  user_agent TEXT NOT NULL DEFAULT '',
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  expires_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS sessions_user_idx ON sessions(user_id);
CREATE INDEX IF NOT EXISTS sessions_exp_idx  ON sessions(expires_at);

CREATE TABLE IF NOT EXISTS otp_codes (
  id          BIGSERIAL PRIMARY KEY,
  user_id     BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  session_id  TEXT   NOT NULL REFERENCES sessions(id_hash) ON DELETE CASCADE,
  purpose     TEXT   NOT NULL CHECK (purpose IN ('verify_email','login')),
  code_hash   TEXT   NOT NULL,                  -- sha256(pepper|session|code)
  attempts    INT    NOT NULL DEFAULT 0,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  expires_at  TIMESTAMPTZ NOT NULL,
  consumed_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS otp_session_idx ON otp_codes(session_id, id DESC);
CREATE INDEX IF NOT EXISTS otp_user_idx    ON otp_codes(user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS otp_exp_idx     ON otp_codes(expires_at);

COMMIT;