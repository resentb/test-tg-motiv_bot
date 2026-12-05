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

-- Idempotently allow current prizes while preserving previously issued case results.
ALTER TABLE cases DROP CONSTRAINT IF EXISTS cases_prize_check;
ALTER TABLE cases DROP CONSTRAINT IF EXISTS cases_prize_check_v2;
ALTER TABLE cases ADD CONSTRAINT cases_prize_check_v2
  CHECK (prize IN (50, 100, 150, 200, 250, 300, 350, 400, 500, 600, 700));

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

-- Legacy task_verifications are retained as a source for a one-time migration.
CREATE TABLE IF NOT EXISTS task_verifications (
  telegram_id BIGINT PRIMARY KEY REFERENCES users(telegram_id) ON DELETE CASCADE,
  offer TEXT NOT NULL CHECK (length(trim(offer)) > 0),
  verified_by BIGINT NOT NULL,
  verified_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Each row is one separately verified task and grants exactly one withdrawal request.
CREATE TABLE IF NOT EXISTS task_credits (
  id BIGSERIAL PRIMARY KEY,
  telegram_id BIGINT NOT NULL REFERENCES users(telegram_id) ON DELETE CASCADE,
  offer TEXT NOT NULL CHECK (length(trim(offer)) > 0),
  verified_by BIGINT NOT NULL,
  verified_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  legacy_import BOOLEAN NOT NULL DEFAULT FALSE
);
CREATE UNIQUE INDEX IF NOT EXISTS task_credits_legacy_user_unique
  ON task_credits(telegram_id) WHERE legacy_import;
CREATE INDEX IF NOT EXISTS task_credits_user_idx
  ON task_credits(telegram_id,verified_at,id);

-- Import only genuinely legacy users without an existing task credit.
-- Do not create a second credit for newly paid claims at every restart.
INSERT INTO task_verifications(telegram_id,offer,verified_by,verified_at)
SELECT cc.telegram_id,'Ранее подтверждённое партнёрское задание',COALESCE(cc.reviewed_by,cc.telegram_id),COALESCE(cc.reviewed_at,NOW())
FROM case_claims cc WHERE cc.status='paid'
AND NOT EXISTS (SELECT 1 FROM task_credits tc WHERE tc.telegram_id=cc.telegram_id)
ON CONFLICT(telegram_id) DO NOTHING;

INSERT INTO task_credits(telegram_id,offer,verified_by,verified_at,legacy_import)
SELECT tv.telegram_id,tv.offer,tv.verified_by,tv.verified_at,TRUE
FROM task_verifications tv
WHERE NOT EXISTS (SELECT 1 FROM task_credits tc WHERE tc.telegram_id=tv.telegram_id)
ON CONFLICT DO NOTHING;

-- A case can remember its verified task even after that credit was used for a withdrawal.
ALTER TABLE case_claims ADD COLUMN IF NOT EXISTS verified_task_credit_id BIGINT REFERENCES task_credits(id) ON DELETE RESTRICT;


CREATE TABLE IF NOT EXISTS withdrawals (
  id BIGSERIAL PRIMARY KEY,
  telegram_id BIGINT NOT NULL REFERENCES users(telegram_id) ON DELETE CASCADE,
  stars INTEGER NOT NULL CHECK(stars>0),
  task_credit_id BIGINT REFERENCES task_credits(id) ON DELETE RESTRICT,
  status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','paid','rejected')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  decided_at TIMESTAMPTZ,
  decided_by BIGINT,
  note TEXT NOT NULL DEFAULT ''
);
ALTER TABLE withdrawals
  ADD COLUMN IF NOT EXISTS task_credit_id BIGINT REFERENCES task_credits(id) ON DELETE RESTRICT;

-- Grandfather existing withdrawals: a prior paid withdrawal consumes the legacy credit;
-- if none was paid, an existing pending request reserves it.
WITH legacy_matches AS (
  SELECT w.id,tc.id AS task_credit_id,
    ROW_NUMBER() OVER (
      PARTITION BY w.telegram_id
      ORDER BY CASE WHEN w.status='paid' THEN 0 ELSE 1 END,w.created_at,w.id
    ) AS rn
  FROM withdrawals w
  JOIN task_credits tc ON tc.telegram_id=w.telegram_id AND tc.legacy_import
  WHERE w.task_credit_id IS NULL AND w.status IN ('pending','paid')
    AND NOT EXISTS (SELECT 1 FROM withdrawals used WHERE used.task_credit_id=tc.id AND used.status IN ('pending','paid'))
)
UPDATE withdrawals w
SET task_credit_id=lm.task_credit_id
FROM legacy_matches lm
WHERE lm.id=w.id AND lm.rn=1;

-- A task credit can back only one pending or completed withdrawal.
CREATE UNIQUE INDEX IF NOT EXISTS withdrawals_one_per_task_credit
  ON withdrawals(task_credit_id)
  WHERE task_credit_id IS NOT NULL AND status IN ('pending','paid');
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

-- Remove only stale requests that were already fulfilled before this migration.
DELETE FROM task_requests tr
USING task_credits tc
WHERE tr.telegram_id=tc.telegram_id AND tr.requested_at<=tc.verified_at;


-- Profile promotion state; existing test reset clears users and balance_adjustments.
ALTER TABLE users ADD COLUMN IF NOT EXISTS profile_task_started_at TIMESTAMPTZ;
ALTER TABLE users ADD COLUMN IF NOT EXISTS profile_task_last_check TIMESTAMPTZ;
ALTER TABLE users ADD COLUMN IF NOT EXISTS profile_task_next_check TIMESTAMPTZ;
ALTER TABLE users ADD COLUMN IF NOT EXISTS profile_task_status TEXT NOT NULL DEFAULT 'idle';
CREATE INDEX IF NOT EXISTS users_profile_task_due_idx ON users(profile_task_next_check) WHERE profile_task_next_check IS NOT NULL;
