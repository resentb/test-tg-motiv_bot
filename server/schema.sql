CREATE TABLE IF NOT EXISTS users (
  telegram_id BIGINT PRIMARY KEY,
  username TEXT,
  first_name TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS referrals (
  invited_id BIGINT PRIMARY KEY REFERENCES users(telegram_id) ON DELETE CASCADE,
  referrer_id BIGINT NOT NULL REFERENCES users(telegram_id) ON DELETE CASCADE,
  joined_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  CHECK (invited_id <> referrer_id)
);

CREATE INDEX IF NOT EXISTS referrals_referrer_idx
ON referrals(referrer_id);

CREATE TABLE IF NOT EXISTS cases (
  telegram_id BIGINT PRIMARY KEY REFERENCES users(telegram_id) ON DELETE CASCADE,
  prize INTEGER NOT NULL CHECK (prize IN (50, 100, 150, 250, 350, 500)),
  opened_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);