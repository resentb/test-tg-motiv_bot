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

// TEMPORARY ADMIN TOOL: enabled only while RESET_SECRET is configured.
// Remove this block after the one-time database reset is complete.
app.get('/admin-reset-once', (req, res) => {
  if (!process.env.RESET_SECRET || process.env.RESET_SECRET.length < 32) {
    return res.sendStatus(404);
  }

  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Content-Security-Policy', "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'self'");
  res.type('html').send(`<!doctype html>
<html lang="ru">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>FREE PACK — сброс данных</title>
<style>
body{font:16px system-ui,sans-serif;background:#101114;color:#f5f5f5;max-width:440px;margin:12vh auto;padding:24px}
main{background:#1b1d22;border:1px solid #343740;border-radius:16px;padding:24px}
input,button{box-sizing:border-box;width:100%;padding:14px;border-radius:10px;margin-top:12px;font:inherit}
input{background:#101114;color:white;border:1px solid #555}
button{background:#d7ad55;color:#171717;border:0;font-weight:700}
button:disabled{opacity:.5}
#result{white-space:pre-wrap;line-height:1.5}
small{color:#aaa}
</style>
</head>
<body><main>
<h2>Сброс игровых данных FREE PACK</h2>
<p>Будут удалены все записи пользователей, рефералов и открытых кейсов. Структура базы останется.</p>
<p><strong>Действие необратимо.</strong></p>
<form id="resetForm">
<label for="secret">Временный ключ сброса</label>
<input id="secret" type="password" autocomplete="off" required>
<button id="submit" type="submit">Очистить игровые данные</button>
</form>
<p id="result" role="status"></p>
<small>После успешного сброса удалите RESET_SECRET из Render Environment.</small>
</main>
<script>
document.getElementById('resetForm').addEventListener('submit',async e=>{
 e.preventDefault();
 if(!confirm('Точно удалить ВСЕ записи users, referrals и cases?'))return;
 const button=document.getElementById('submit');
 const result=document.getElementById('result');
 button.disabled=true; result.textContent='Выполняется сброс…';
 try{
  const response=await fetch('/api/admin/reset-game-data',{
   method:'POST',
   headers:{'Content-Type':'application/json','Authorization':'Bearer '+document.getElementById('secret').value},
   body:'{}'
  });
  const data=await response.json().catch(()=>({}));
  if(!response.ok)throw new Error(data.error||'Ошибка '+response.status);
  result.textContent='Готово. Записей после очистки: users — '+data.counts.users+', referrals — '+data.counts.referrals+', cases — '+data.counts.cases+'.';
 }catch(error){result.textContent='Не удалось выполнить сброс: '+error.message;}
 finally{button.disabled=false;}
});
</script></body></html>`);
});

app.post('/api/admin/reset-game-data', async (req, res) => {
  const configuredSecret = process.env.RESET_SECRET || '';
  const suppliedSecret = (req.get('authorization') || '').replace(/^Bearer\s+/i, '');

  if (configuredSecret.length < 32) return res.sendStatus(404);

  const expected = Buffer.from(configuredSecret);
  const supplied = Buffer.from(suppliedSecret);
  if (expected.length !== supplied.length ||
      !crypto.timingSafeEqual(expected, supplied)) {
    return res.status(401).json({ error: 'Неверный ключ сброса' });
  }

  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    await client.query('TRUNCATE TABLE referrals, cases, users RESTART IDENTITY CASCADE');
    const result = await client.query(`
      SELECT
        (SELECT COUNT(*)::int FROM users) AS users,
        (SELECT COUNT(*)::int FROM referrals) AS referrals,
        (SELECT COUNT(*)::int FROM cases) AS cases
    `);
    await client.query('COMMIT');
    res.setHeader('Cache-Control', 'no-store');
    return res.json({ ok: true, counts: result.rows[0] });
  } catch (error) {
    await client.query('ROLLBACK').catch(() => {});
    console.error('Game data reset failed:', error.message);
    return res.status(500).json({ error: 'Не удалось очистить игровые данные' });
  } finally {
    client.release();
  }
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
    .join('\\n');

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

  if (!user || !/^\\d+$/.test(String(user.id))) {
    throw new Error('Telegram user is missing');
  }

  return {
    user,
    startParam: params.get('start_param') || ''
  };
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

  await client.query(
    `INSERT INTO users (telegram_id, username, first_name, last_seen_at)
     VALUES ($1, $2, $3, NOW())
     ON CONFLICT (telegram_id) DO UPDATE SET
       username = EXCLUDED.username,
       first_name = EXCLUDED.first_name,
       last_seen_at = NOW()`,
    [id, user.username || null, user.first_name || null]
  );

  return id;
}

function getReferrer(startParam) {
  const match = /^ref_(\\d{1,20})$/.exec(startParam || '');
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

app.get('/api/referrals', requireTelegram, async (req, res) => {
  const client = await pool.connect();

  try {
    await client.query('BEGIN');

    const userId = await ensureUser(client, req.telegram.user);
    await registerReferral(client, userId, req.telegram.startParam);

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

    res.json({
      friends: result.rows.map(row => ({
        username: row.username,
        first_name: row.first_name,
        joined_at: row.joined_at,
        case_opened: row.case_opened
      })),
      qualified_count: result.rows.filter(row => row.case_opened).length
    });
  } catch (error) {
    await client.query('ROLLBACK').catch(() => {});
    console.error('Referrals error:', error);
    res.status(500).json({ error: 'Could not load referrals' });
  } finally {
    client.release();
  }
});
app.get('/api/case/status', requireTelegram, async (req, res) => {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const userId = await ensureUser(client, req.telegram.user);
    await registerReferral(client, userId, req.telegram.startParam);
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
app.post('/api/case/open', requireTelegram, async (req, res) => {
  const client = await pool.connect();

  try {
    await client.query('BEGIN');

    const userId = await ensureUser(client, req.telegram.user);
    await registerReferral(client, userId, req.telegram.startParam);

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
