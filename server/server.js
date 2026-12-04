'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const express = require('express');
const helmet = require('helmet');
const { Pool } = require('pg');

const app = express();
const PORT = Number(process.env.PORT || 3000);
const BOT_TOKEN = process.env.BOT_TOKEN;
const DATABASE_URL = process.env.DATABASE_URL;
const MAX_AGE = Number(process.env.WEBAPP_MAX_AGE_SECONDS || 86400);
const PRIZES = [50, 100, 150, 250, 350, 500];
const REQUIRED_CHANNEL = '@Winliner_gift';
const FREE_REFERRALS = 3;
const REFERRAL_REWARD = 30;

if (!BOT_TOKEN) console.warn('BOT_TOKEN is not configured');
if (!DATABASE_URL) console.warn('DATABASE_URL is not configured');

const pool = new Pool({
  connectionString: DATABASE_URL,
  ssl: process.env.NODE_ENV === 'production'
    ? { rejectUnauthorized: false }
    : false
});

app.use(helmet());
app.use(express.json({ limit: '32kb' }));
app.use((req, res, next) => {
  console.log(
    '[REQUEST]',
    new Date().toISOString(),
    req.method,
    req.path
  );
  res.on('finish', () => {
    console.log('[RESPONSE]', req.method, req.path, res.statusCode);
  });
  next();
});

app.use((req, res, next) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Headers', 'Authorization, Content-Type');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  if (req.method === 'OPTIONS') return res.sendStatus(204);
  next();
});

function verifyInitData(initData) {
  if (!BOT_TOKEN || !initData) throw new Error('Telegram authentication is not configured');

  const params = new URLSearchParams(initData);
  const receivedHash = params.get('hash');
  if (!receivedHash) throw new Error('Missing Telegram signature');

  params.delete('hash');

  const data = [...params.entries()]
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([key, value]) => key + '=' + value)
    .join('\n');

  const secret = crypto
    .createHmac('sha256', 'WebAppData')
    .update(BOT_TOKEN)
    .digest();

  const expected = crypto
    .createHmac('sha256', secret)
    .update(data)
    .digest();

  const actual = Buffer.from(receivedHash, 'hex');

  if (actual.length !== expected.length ||
      !crypto.timingSafeEqual(actual, expected)) {
    throw new Error('Invalid Telegram signature');
  }

  const authDate = Number(params.get('auth_date'));
  const now = Math.floor(Date.now() / 1000);

  if (!Number.isFinite(authDate) ||
      authDate > now + 60 ||
      now - authDate > MAX_AGE) {
    throw new Error('Telegram session expired');
  }

  let user;
  try {
    user = JSON.parse(params.get('user') || 'null');
  } catch {
    user = null;
  }

  if (!user || !/^\d+$/.test(String(user.id))) {
    throw new Error('Telegram user is missing');
  }

  return {
    user,
    startParam: params.get('start_param') || ''
  };
}

async function requireSubscription(req, res, next) {
  try {
    const response = await fetch(
      'https://api.telegram.org/bot' + BOT_TOKEN + '/getChatMember',
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          chat_id: REQUIRED_CHANNEL,
          user_id: req.telegram.user.id
        })
      }
    );
    const result = await response.json();

    if (!response.ok || !result.ok || !result.result) {
      console.error('[SUBSCRIPTION CHECK ERROR]', result);
      return res.status(503).json({
        error: 'Не удалось проверить подписку. Попробуйте позже.',
        code: 'subscription_check_unavailable'
      });
    }

    const member = result.result;
    const subscribed =
      member.status === 'creator' ||
      member.status === 'administrator' ||
      member.status === 'member' ||
      (member.status === 'restricted' && member.is_member === true);

    if (!subscribed) {
      return res.status(403).json({
        error: 'Для доступа подпишитесь на канал @Winliner_gift.',
        code: 'subscription_required',
        channel: 'https://t.me/Winliner_gift'
      });
    }

    next();
  } catch (error) {
    console.error('[SUBSCRIPTION CHECK ERROR]', error);
    return res.status(503).json({
      error: 'Не удалось проверить подписку. Попробуйте позже.',
      code: 'subscription_check_unavailable'
    });
  }
}

function requireTelegram(req, res, next) {
  try {
    const header = req.get('authorization') || '';
    if (!header.startsWith('tma ')) {
      return res.status(401).json({ error: 'Telegram authorization required' });
    }

    req.telegram = verifyInitData(header.slice(4));
    next();
  } catch (error) {
    console.error('[TELEGRAM AUTH ERROR]', error.message);
    res.status(401).json({ error: error.message });
  }
}

async function ensureUser(client, user) {
  const id = String(user.id);

  // A referral is eligible only on the user's first-ever registration.
  const inserted = await client.query(
    `INSERT INTO users (telegram_id, username, first_name, last_seen_at)
     VALUES ($1, $2, $3, NOW())
     ON CONFLICT (telegram_id) DO NOTHING
     RETURNING telegram_id`,
    [id, user.username || null, user.first_name || null]
  );

  const isNew = inserted.rowCount === 1;

  if (!isNew) {
    await client.query(
      `UPDATE users
       SET username = $2, first_name = $3, last_seen_at = NOW()
       WHERE telegram_id = $1`,
      [id, user.username || null, user.first_name || null]
    );
  }

  return { id, isNew };
}

function getReferrer(startParam) {
  const match = /^ref_(\d{1,20})$/.exec(startParam || '');
  return match ? match[1] : null;
}

async function registerReferral(client, invitedId, startParam) {
  const referrerId = getReferrer(startParam);
  if (!referrerId || referrerId === invitedId) return;

  const found = await client.query(
    'SELECT 1 FROM users WHERE telegram_id = $1',
    [referrerId]
  );

  if (!found.rowCount) return;

  await client.query(
    `INSERT INTO referrals (invited_id, referrer_id)
     VALUES ($1, $2) ON CONFLICT (invited_id) DO NOTHING`,
    [invitedId, referrerId]
  );
}

app.get('/api/health', async (_req, res) => {
  try {
    await pool.query('SELECT 1');
    res.json({ ok: true, service: 'free-pack-api' });
  } catch {
    res.status(503).json({ ok: false, error: 'Database unavailable' });
  }
});

app.get('/api/referrals', requireTelegram, requireSubscription, async (req, res) => {
  const client = await pool.connect();

  try {
    await client.query('BEGIN');

    const { id: userId, isNew } = await ensureUser(client, req.telegram.user);
    if (isNew) await registerReferral(client, userId, req.telegram.startParam);

    const result = await client.query(
      `SELECT u.username, u.first_name, r.joined_at,
        EXISTS (
          SELECT 1 FROM cases c WHERE c.telegram_id = u.telegram_id
        ) AS case_opened
       FROM referrals r
       JOIN users u ON u.telegram_id = r.invited_id
       WHERE r.referrer_id = $1
       ORDER BY r.joined_at DESC`,
      [userId]
    );

    await client.query('COMMIT');
    res.setHeader('Cache-Control', 'no-store');

    const qualifiedCount = result.rows.filter(row => row.case_opened).length;
    const paidCount = Math.max(0, qualifiedCount - FREE_REFERRALS);

    res.json({
      friends: result.rows.map(row => ({
        username: row.username,
        first_name: row.first_name,
        joined_at: row.joined_at,
        case_opened: row.case_opened
      })),
      qualified_count: qualifiedCount,
      paid_referral_count: paidCount,
      referral_reward: REFERRAL_REWARD,
      referral_earned: paidCount * REFERRAL_REWARD
    });
  } catch (error) {
    await client.query('ROLLBACK').catch(() => {});
    console.error('Referrals error:', error);
    res.status(500).json({ error: 'Could not load referrals' });
  } finally {
    client.release();
  }
});
app.get('/api/case/status', requireTelegram, requireSubscription, async (req, res) => {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const { id: userId, isNew } = await ensureUser(client, req.telegram.user);
    if (isNew) await registerReferral(client, userId, req.telegram.startParam);
    const result = await client.query(
      'SELECT prize, opened_at FROM cases WHERE telegram_id = $1',
      [userId]
    );
    await client.query('COMMIT');
    res.setHeader('Cache-Control', 'no-store');
    if (!result.rowCount) return res.json({ opened: false });
    return res.json({
      opened: true,
      prize: result.rows[0].prize,
      opened_at: result.rows[0].opened_at
    });
  } catch (error) {
    await client.query('ROLLBACK').catch(() => {});
    console.error('Case status error:', error);
    return res.status(500).json({ error: 'Could not load case status' });
  } finally {
    client.release();
  }
});
app.post('/api/case/open', requireTelegram, requireSubscription, async (req, res) => {
  const client = await pool.connect();

  try {
    await client.query('BEGIN');

    const { id: userId, isNew } = await ensureUser(client, req.telegram.user);
    if (isNew) await registerReferral(client, userId, req.telegram.startParam);

    const existing = await client.query(
      'SELECT prize, opened_at FROM cases WHERE telegram_id = $1',
      [userId]
    );

    if (existing.rowCount) {
      await client.query('COMMIT');
      return res.json({
        prize: existing.rows[0].prize,
        opened_at: existing.rows[0].opened_at,
        already_opened: true
      });
    }

    const prize = PRIZES[crypto.randomInt(PRIZES.length)];

    const result = await client.query(
      `INSERT INTO cases (telegram_id, prize)
       VALUES ($1, $2) RETURNING prize, opened_at`,
      [userId, prize]
    );

    await client.query('COMMIT');

    res.json({
      prize: result.rows[0].prize,
      opened_at: result.rows[0].opened_at,
      already_opened: false
    });
  } catch (error) {
    await client.query('ROLLBACK').catch(() => {});
    console.error('Case opening error:', error);
    res.status(500).json({ error: 'Could not open case' });
  } finally {
    client.release();
  }
});

app.get('/', (_req, res) => {
  res.json({ service: 'FREE PACK API', status: 'running' });
});

async function startServer() {
  try {
    const schemaPath = path.join(__dirname, 'schema.sql');
    const schema = fs.readFileSync(schemaPath, 'utf8');
    await pool.query(schema);
    console.log('Database schema initialized successfully');

    app.listen(PORT, () => {
      console.log('FREE PACK API listening on port ' + PORT);
    });
  } catch (error) {
    console.error('Database schema initialization failed:', error);
    process.exit(1);
  }
}

startServer();
