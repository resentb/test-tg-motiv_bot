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
  prize INTEGER NOT NULL CONSTRAINT cases_prize_check_v2 CHECK (prize IN (50, 100, 150, 200, 250, 300, 350, 400, 500, 600, 700)),
  opened_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Non-destructive migration: old prizes remain valid; new draws use PRIZES in server.js.
DO $
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
    WHERE conrelid = 'cases'::regclass AND conname = 'cases_prize_check_v2'
  ) THEN
    ALTER TABLE cases DROP CONSTRAINT IF EXISTS cases_prize_check;
    ALTER TABLE cases ADD CONSTRAINT cases_prize_check_v2
      CHECK (prize IN (50, 100, 150, 200, 250, 300, 350, 400, 500, 600, 700));
  END IF;
END
$;

-- One claim per opened case. The paid state is the durable, unique prize credit.
CREATE TABLE IF NOT EXISTS case_claims (
  telegram_id BIGINT PRIMARY KEY REFERENCES cases(telegram_id) ON DELETE CASCADE,
  status TEXT NOT NULL CHECK (status IN ('task','review','rework','paid')),
  requested_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  submitted_at TIMESTAMPTZ,
  reviewed_at TIMESTAMPTZ,
  reviewed_by BIGINT,
  note TEXT NOT NULL DEFAULT '',
  credited_stars INTEGER NOT NULL DEFAULT 0 CHECK (credited_stars >= 0),
  revision INTEGER NOT NULL DEFAULT 1,
  CHECK ((status = 'paid' AND credited_stars > 0) OR (status <> 'paid' AND credited_stars = 0))
);
CREATE INDEX IF NOT EXISTS case_claims_status_idx ON case_claims(status);
CREATE TABLE IF NOT EXISTS case_claim_events (
  id BIGSERIAL PRIMARY KEY,
  telegram_id BIGINT NOT NULL REFERENCES case_claims(telegram_id) ON DELETE CASCADE,
  actor_id BIGINT NOT NULL,
  action TEXT NOT NULL,
  note TEXT NOT NULL DEFAULT '',
  stars INTEGER NOT NULL DEFAULT 0,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- A verified task permanently unlocks withdrawals; it is independent of case expiry.
CREATE TABLE IF NOT EXISTS task_verifications (
  telegram_id BIGINT PRIMARY KEY REFERENCES users(telegram_id) ON DELETE CASCADE,
  offer TEXT NOT NULL CHECK (length(trim(offer)) > 0),
  verified_by BIGINT NOT NULL,
  verified_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
INSERT INTO task_verifications(telegram_id,offer,verified_by,verified_at)
SELECT telegram_id,'Альфа-Банк / ранее подтверждённое задание',COALESCE(reviewed_by,telegram_id),COALESCE(reviewed_at,NOW())
FROM case_claims WHERE status='paid' ON CONFLICT(telegram_id) DO NOTHING;
CREATE TABLE IF NOT EXISTS withdrawals (
  id BIGSERIAL PRIMARY KEY,
  telegram_id BIGINT NOT NULL REFERENCES users(telegram_id) ON DELETE CASCADE,
  stars INTEGER NOT NULL CHECK(stars>0),
  status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','paid','rejected')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  decided_at TIMESTAMPTZ,
  decided_by BIGINT,
  note TEXT NOT NULL DEFAULT ''
);
CREATE UNIQUE INDEX IF NOT EXISTS withdrawals_one_pending ON withdrawals(telegram_id) WHERE status='pending';
CREATE TABLE IF NOT EXISTS balance_adjustments (
  id BIGSERIAL PRIMARY KEY,
  telegram_id BIGINT NOT NULL REFERENCES users(telegram_id) ON DELETE CASCADE,
  actor_id BIGINT NOT NULL,
  delta INTEGER NOT NULL CHECK(delta<>0),
  reason TEXT NOT NULL CHECK(length(trim(reason))>0),
  request_key TEXT NOT NULL UNIQUE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS balance_adjustments_user_idx ON balance_adjustments(telegram_id);
CREATE INDEX IF NOT EXISTS withdrawals_user_idx ON withdrawals(telegram_id);
CREATE TABLE IF NOT EXISTS notification_outbox (
  id BIGSERIAL PRIMARY KEY,
  chat_id BIGINT NOT NULL,
  message TEXT NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0,
  next_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  sent_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS task_requests (
  telegram_id BIGINT PRIMARY KEY REFERENCES users(telegram_id) ON DELETE CASCADE,
  requested_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
INSERT INTO task_requests(telegram_id,requested_at)
SELECT telegram_id,requested_at FROM case_claims ON CONFLICT(telegram_id) DO NOTHING;
