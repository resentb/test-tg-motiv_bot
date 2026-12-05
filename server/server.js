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
const PRIZES = [100, 200, 300, 400, 500, 600, 700];
const REQUIRED_CHANNEL = '@Winliner_gift';
const FREE_REFERRALS = 3;
// QA only: never changes actual referral records or rewards. Defaults to OFF.
const TEST_BYPASS_REFERRALS = process.env.TEST_BYPASS_REFERRALS === 'true';
const caseReferralCount = actual => TEST_BYPASS_REFERRALS ? Math.max(FREE_REFERRALS, actual) : actual;
const REFERRAL_REWARD = 30;
const ADMIN_IDS = new Set((process.env.ADMIN_TELEGRAM_IDS || '').split(/[\s,]+/).filter(id => /^\d+$/.test(id)));
const isAdmin = id => ADMIN_IDS.has(String(id));

if (TEST_BYPASS_REFERRALS) console.warn('[TEST MODE] Case referral requirement bypassed for all users');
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
        ,signal: AbortSignal.timeout(10000)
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
    res.json({ ok: true, service: 'free-pack-api', test_referrals_bypassed: TEST_BYPASS_REFERRALS });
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

    const claim = await getClaim(client, userId);
    const wallet = await getWallet(client, userId);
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
      case_referral_count: caseReferralCount(qualifiedCount),
      test_referrals_bypassed: TEST_BYPASS_REFERRALS,
      paid_referral_count: paidCount,
      referral_reward: REFERRAL_REWARD,
      referral_earned: paidCount * REFERRAL_REWARD,
      case_earned: claim.credited_stars,
      ...wallet,
      claim,
      is_admin: isAdmin(userId)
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


function requireAdmin(req, res, next) {
  if (!isAdmin(req.telegram.user.id)) return res.status(403).json({error:'Доступ запрещён'});
  next();
}
async function getClaim(client, id) {
  const {rows} = await client.query(
    'SELECT status, requested_at, submitted_at, reviewed_at, note, credited_stars, revision, (verified_task_credit_id IS NOT NULL OR status=\'paid\') AS task_verified, verified_task_credit_id::text FROM case_claims WHERE telegram_id=$1', [id]);
  return rows[0] || {status:'none', credited_stars:0, revision:0, note:'',task_verified:false,verified_task_credit_id:null};
}
async function qualifiedReferrals(client, id) {
  const {rows} = await client.query(
    'SELECT COUNT(*)::int AS n FROM referrals r JOIN cases c ON c.telegram_id=r.invited_id WHERE r.referrer_id=$1', [id]);
  return rows[0].n;
}
async function claimEvent(client, id, actor, action, note='', stars=0) {
  await client.query('INSERT INTO case_claim_events (telegram_id,actor_id,action,note,stars) VALUES ($1,$2,$3,$4,$5)', [id,actor,action,note,stars]);
}
function apiError(status, message) { return Object.assign(new Error(message), {httpStatus:status}); }
function transaction(handler) {
  return async (req,res) => {
    let client;
    try {
      client=await pool.connect();
      await client.query('BEGIN');
      const data=await handler(client,req);
      await client.query('COMMIT');
      res.setHeader('Cache-Control','no-store');
      res.json(data);
    } catch (error) {
      if(client) await client.query('ROLLBACK').catch(()=>{});
      if(!error.httpStatus) console.error('Claim API:',error);
      res.status(error.httpStatus || 500).json({error:error.httpStatus ? error.message : 'Ошибка сервера. Попробуйте позже.'});
    } finally { if(client) client.release(); }
  };
}
async function lockCase(client,id) {
  const {rows}=await client.query(
    "SELECT prize, opened_at, NOW() < opened_at + INTERVAL '7 days' AS active FROM cases WHERE telegram_id=$1 FOR UPDATE",[id]);
  if(!rows.length) throw apiError(404,'Кейс не открыт');
  return rows[0];
}
app.post('/api/claim/task', requireTelegram, requireSubscription, transaction(async(client,req)=>{
  const id=String(req.telegram.user.id);
  await lockUser(client,id);
  const c=await lockCase(client,id);
  const old=await getClaim(client,id);
  if(old.status!=='none') return {claim:old};
  if(!c.active) throw apiError(409,'Срок выполнения условий истёк');
  await client.query("INSERT INTO case_claims(telegram_id,status) VALUES($1,'task')",[id]);
  await claimEvent(client,id,id,'task');
  await recordTaskRequest(client,id);
  return {claim:await getClaim(client,id)};
}));
app.post('/api/claim/submit', requireTelegram, requireSubscription, transaction(async(client,req)=>{
  const id=String(req.telegram.user.id);
  await lockUser(client,id);
  const c=await lockCase(client,id);
  const old=await getClaim(client,id);
  if(['review','paid'].includes(old.status)) return {claim:old};
  if(!c.active) throw apiError(409,'Срок выполнения условий истёк');
  if(!['task','rework'].includes(old.status)){
    if(old.status!=='none'||!(await getWallet(client,id)).withdraw_unlocked)throw apiError(409,'Сначала получи персональное задание');
    await client.query("INSERT INTO case_claims(telegram_id,status) VALUES($1,'task')",[id]);
  }
  if(!TEST_BYPASS_REFERRALS&&(await qualifiedReferrals(client,id))<FREE_REFERRALS) throw apiError(409,'Необходимо пригласить трёх друзей');
  await client.query("UPDATE case_claims SET status='review',submitted_at=NOW(),note='',revision=revision+1 WHERE telegram_id=$1",[id]);
  await claimEvent(client,id,id,'submit');
  await notifyAdmins(client,'FREE PACK: новая заявка на проверку. Telegram ID: '+id);
  return {claim:await getClaim(client,id)};
}));
app.get('/api/admin/users', requireTelegram, requireAdmin, transaction(async(client,req)=>{
  const q=String(req.query.q||'').trim().slice(0,100);
  const filter=String(req.query.status||'all');
  const offset=Math.min(1000000,Math.max(0,parseInt(req.query.offset,10)||0));
  const stats=(await client.query(`SELECT
    (SELECT COUNT(*)::int FROM users) AS users,
    (SELECT COUNT(*)::int FROM cases) AS cases,
    (SELECT COUNT(*)::int FROM case_claims WHERE status='review') AS review,
    (SELECT COALESCE(SUM(credited_stars),0)::bigint FROM case_claims) AS credited,
    (SELECT COUNT(*)::int FROM task_credits) AS verified,
    (SELECT COUNT(DISTINCT telegram_id)::int FROM task_credits) AS verified_users,
    (SELECT COUNT(*)::int FROM task_requests) AS requested,
    (SELECT COUNT(*)::int FROM case_claims WHERE submitted_at IS NOT NULL) AS submitted,
    (SELECT COUNT(*)::int FROM withdrawals WHERE status='pending') AS pending,
    (SELECT COALESCE(SUM(stars),0)::bigint FROM withdrawals WHERE status='paid') AS withdrawn`)).rows[0];
  const {rows}=await client.query(`SELECT u.telegram_id::text AS id,u.username,u.first_name,
      c.prize,c.opened_at,COALESCE(cc.status,'none') AS status,cc.note,cc.submitted_at,cc.requested_at,
      COALESCE(cc.revision,0) AS revision,COALESCE(cc.credited_stars,0) AS case_earned,
       (cc.verified_task_credit_id IS NOT NULL OR COALESCE(cc.status,'none')='paid') AS case_task_verified,
      r.qualified_count,
      GREATEST(r.qualified_count-3,0)*30 AS referral_earned,
      COALESCE(cc.credited_stars,0)+GREATEST(r.qualified_count-3,0)*30+COALESCE(a.delta,0)-COALESCE(w.paid,0) AS balance,
      COALESCE(w.reserved,0) AS reserved,
      COALESCE(credit_stats.available_count,0) AS available_task_count,
      (COALESCE(credit_stats.available_count,0)>0) AS unlocked,
      (tr.telegram_id IS NOT NULL) AS task_request_pending,
      last_task.offer,last_task.verified_at AS last_task_verified_at,
      tr.requested_at AS task_requested_at,
      (c.opened_at+INTERVAL '7 days'>NOW()) IS TRUE AS active,
      pw.id::text AS withdrawal_id,pw.stars AS withdrawal_stars
    FROM users u LEFT JOIN cases c ON c.telegram_id=u.telegram_id
    LEFT JOIN case_claims cc ON cc.telegram_id=u.telegram_id
    LEFT JOIN task_requests tr ON tr.telegram_id=u.telegram_id
    LEFT JOIN LATERAL (
      SELECT COUNT(*)::int AS available_count
      FROM task_credits tc
      WHERE tc.telegram_id=u.telegram_id
        AND NOT EXISTS (
          SELECT 1 FROM withdrawals wx
          WHERE wx.task_credit_id=tc.id AND wx.status IN ('pending','paid')
        )
    ) credit_stats ON TRUE
    LEFT JOIN LATERAL (
      SELECT tc.offer,tc.verified_at
      FROM task_credits tc
      WHERE tc.telegram_id=u.telegram_id
      ORDER BY tc.verified_at DESC,tc.id DESC
      LIMIT 1
    ) last_task ON TRUE
    LEFT JOIN LATERAL (SELECT COALESCE(SUM(delta),0)::int AS delta FROM balance_adjustments WHERE telegram_id=u.telegram_id) a ON TRUE
    LEFT JOIN LATERAL (SELECT COALESCE(SUM(stars) FILTER(WHERE status='paid'),0)::int AS paid,COALESCE(SUM(stars) FILTER(WHERE status='pending'),0)::int AS reserved FROM withdrawals WHERE telegram_id=u.telegram_id) w ON TRUE
    LEFT JOIN withdrawals pw ON pw.telegram_id=u.telegram_id AND pw.status='pending'
    LEFT JOIN LATERAL (SELECT COUNT(*)::int AS qualified_count FROM referrals r
      JOIN cases ic ON ic.telegram_id=r.invited_id WHERE r.referrer_id=u.telegram_id) r ON TRUE
    WHERE ($1='' OR u.telegram_id::text=$1 OR strpos(lower(COALESCE(u.username,'')),lower(ltrim($1,'@')))>0 OR strpos(lower(COALESCE(u.first_name,'')),lower($1))>0)
      AND ($2='all' OR ($2='withdrawals' AND pw.id IS NOT NULL) OR ($2='task' AND (tr.telegram_id IS NOT NULL OR COALESCE(cc.status,'none')='task')) OR ($2='requested' AND tr.telegram_id IS NOT NULL) OR ($2='case_ready' AND c.telegram_id IS NOT NULL AND COALESCE(cc.status,'none')<>'paid' AND ($4::boolean OR r.qualified_count>=3) AND (c.opened_at+INTERVAL '7 days'>NOW() OR cc.status='review')) OR COALESCE(cc.status,'none')=$2)
    ORDER BY (pw.id IS NOT NULL) DESC,(tr.telegram_id IS NOT NULL) DESC,(cc.status='review') DESC NULLS LAST,tr.requested_at DESC NULLS LAST,cc.submitted_at DESC NULLS LAST,u.created_at DESC,u.telegram_id DESC
    LIMIT 51 OFFSET $3`,[q,filter,offset,TEST_BYPASS_REFERRALS]);
  return {stats,users:rows.slice(0,50).map(u=>({...u,case_referral_count:caseReferralCount(Number(u.qualified_count)),test_referrals_bypassed:TEST_BYPASS_REFERRALS})),has_more:rows.length>50,test_referrals_bypassed:TEST_BYPASS_REFERRALS};
}));
app.post('/api/admin/decision',requireTelegram,requireAdmin,transaction(async(client,req)=>{
  const actor=String(req.telegram.user.id);
  const id=String(req.body?.id||'');
  const action=req.body?.action;
  const revision=req.body?.revision;
  const note=String(req.body?.note||'').trim().slice(0,500);
  if(!/^\d{1,19}$/.test(id)||!['approve','rework','queue'].includes(action)||!Number.isInteger(revision)) throw apiError(400,'Некорректная заявка');
  if(action==='rework'&&!note) throw apiError(400,'Укажи причину возврата');
  await lockUser(client,id);
  const c=await lockCase(client,id);
  const old=await getClaim(client,id);
  if(old.status==='paid'&&action==='approve') return {claim:old};
  if(old.revision!==revision) throw apiError(409,'Заявка изменилась. Обнови список.');
  if(action==='queue'){
    if(old.status==='review') return {claim:old};
    if(old.status==='paid'||!c.active) throw apiError(409,'Кейс уже начислен или срок истёк');
    if(!TEST_BYPASS_REFERRALS&&(await qualifiedReferrals(client,id))<FREE_REFERRALS) throw apiError(409,'Необходимо три подтверждённых друга');
    await client.query("INSERT INTO case_claims(telegram_id,status,submitted_at) VALUES($1,'review',NOW()) ON CONFLICT(telegram_id) DO UPDATE SET status='review',submitted_at=NOW(),note='',revision=case_claims.revision+1",[id]);
    await claimEvent(client,id,actor,'admin_queue');
    return {claim:await getClaim(client,id)};
  }
  if(action==='rework'&&old.status!=='review') throw apiError(409,'Сначала отправь заявку на проверку');
  if(action==='approve'&&old.status!=='review'&&!c.active) throw apiError(409,'Срок кейса истёк; можно подтвердить задание отдельно для вывода');
  if(action==='approve'){
    if(!TEST_BYPASS_REFERRALS&&(await qualifiedReferrals(client,id))<FREE_REFERRALS) throw apiError(409,'Недостаточно подтверждённых друзей');
    if(old.status==='none') await client.query("INSERT INTO case_claims(telegram_id,status) VALUES($1,'task')",[id]);
    if(!old.verified_task_credit_id){
      const existing=await availableTaskCredit(client,id);
      const credit=existing || await verifyTask(client,id,actor,String(req.body?.offer||'').trim().slice(0,150));
      if(!credit)throw apiError(409,'Не удалось определить подтверждённое задание. Обнови список.');
      await linkCaseTask(client,id,actor,credit.id);
    }
  }
  const status=action==='approve'?'paid':'rework';
  const stars=action==='approve'?c.prize:0;
  await client.query('UPDATE case_claims SET status=$2,credited_stars=$3,note=$4,reviewed_at=NOW(),reviewed_by=$5,revision=revision+1 WHERE telegram_id=$1',[id,status,stars,note,actor]);
  await claimEvent(client,id,actor,action,note,stars);
  await enqueueNotice(client,id,action==='approve'?'FREE PACK: выигрыш '+stars+' звёзд начислен. Статус доступного вывода смотри в приложении.':'FREE PACK: заявка на доработке. '+note);
  return {claim:await getClaim(client,id)};
}));


async function lockUser(client,id) {
  if(!/^\d{1,19}$/.test(id)) throw apiError(400,'Некорректный ID');
  const r=await client.query('SELECT telegram_id FROM users WHERE telegram_id=$1 FOR UPDATE',[id]);
  if(!r.rowCount) throw apiError(404,'Пользователь не найден');
}
async function getWallet(client,id) {
  const {rows:[r]}=await client.query(`SELECT
    GREATEST((SELECT COUNT(*)::int FROM referrals r JOIN cases c ON c.telegram_id=r.invited_id WHERE r.referrer_id=$1)-3,0)*30 AS referral,
    COALESCE((SELECT credited_stars FROM case_claims WHERE telegram_id=$1),0) AS prize,
    COALESCE((SELECT SUM(delta)::int FROM balance_adjustments WHERE telegram_id=$1),0) AS adjustment,
    COALESCE((SELECT SUM(stars)::int FROM withdrawals WHERE telegram_id=$1 AND status='paid'),0) AS paid,
    COALESCE((SELECT SUM(stars)::int FROM withdrawals WHERE telegram_id=$1 AND status='pending'),0) AS reserved,
    (SELECT COUNT(*)::int FROM task_credits tc
      WHERE tc.telegram_id=$1
        AND NOT EXISTS (
          SELECT 1 FROM withdrawals w
          WHERE w.task_credit_id=tc.id AND w.status IN ('pending','paid')
        )) AS available_task_count,
    EXISTS(SELECT 1 FROM task_requests WHERE telegram_id=$1) AS task_request_pending,
    (SELECT offer FROM task_credits WHERE telegram_id=$1 ORDER BY verified_at DESC,id DESC LIMIT 1) AS offer`,[id]);
  const balance=r.referral+r.prize+r.adjustment-r.paid;
  const reserved=Number(r.reserved)||0;
  const availableTaskCount=Number(r.available_task_count)||0;
  const withdrawUnlocked=availableTaskCount>0;
  return {
    balance,
    reserved,
    withdrawn:r.paid,
    withdraw_unlocked:withdrawUnlocked,
    withdraw_available:withdrawUnlocked&&reserved===0?Math.max(0,balance):0,
    available_task_count:availableTaskCount,
    task_request_pending:r.task_request_pending===true,
    verified_offer:r.offer
  };
}
async function recordTaskRequest(client,id){
  const r=await client.query('INSERT INTO task_requests(telegram_id) VALUES($1) ON CONFLICT(telegram_id) DO NOTHING RETURNING telegram_id',[id]);
  if(r.rowCount)await notifyAdmins(client,'FREE PACK: пользователь запросил новое партнёрское задание для следующего вывода. Telegram ID: '+id);
  return r.rowCount>0;
}
app.post('/api/task/request',requireTelegram,requireSubscription,transaction(async(client,req)=>{
  const id=String(req.telegram.user.id);
  await lockUser(client,id);
  const w=await getWallet(client,id);
  if(w.reserved>0)throw apiError(409,'Твоя заявка на вывод ещё обрабатывается. Дождись результата.');
  if(w.withdraw_unlocked)throw apiError(409,'У тебя уже есть подтверждённое задание для одного вывода. Сначала используй его.');
  await ensureTaskRequest(client,id,id);
  return {claim:await getClaim(client,id),wallet:await getWallet(client,id)};
}));
async function ensureTaskRequest(client,id,actor){
  await recordTaskRequest(client,id);
  const c=await client.query("SELECT telegram_id FROM cases WHERE telegram_id=$1 AND opened_at+INTERVAL '7 days'>NOW() FOR UPDATE",[id]);
  if(c.rowCount){
    const inserted=await client.query("INSERT INTO case_claims(telegram_id,status) VALUES($1,'task') ON CONFLICT(telegram_id) DO NOTHING RETURNING telegram_id",[id]);
    if(inserted.rowCount)await claimEvent(client,id,actor,'task');
  }
}
async function availableTaskCredit(client,id){
  const {rows}=await client.query("SELECT tc.id FROM task_credits tc WHERE tc.telegram_id=$1 AND NOT EXISTS (SELECT 1 FROM withdrawals w WHERE w.task_credit_id=tc.id AND w.status IN ('pending','paid')) ORDER BY tc.verified_at,tc.id LIMIT 1",[id]);
  return rows[0]||null;
}
async function linkCaseTask(client,id,actor,creditId){
  const changed=await client.query("UPDATE case_claims SET verified_task_credit_id=$2,revision=revision+1 WHERE telegram_id=$1 AND verified_task_credit_id IS NULL AND status<>'paid' RETURNING telegram_id",[id,creditId]);
  if(changed.rowCount)await claimEvent(client,id,actor,'task_verified','Task credit #'+creditId);
}

async function verifyTask(client,id,actor,offer) {
  // Reuse an already verified, unused task credit for the initial case claim;
  // never create a second credit for the same completed task.
  const wallet=await getWallet(client,id);
  if(wallet.withdraw_unlocked)return false;
  if(!offer)throw apiError(400,'Укажи название фактически выполненного задания');
  const {rows:[credit]}=await client.query(
    'INSERT INTO task_credits(telegram_id,offer,verified_by) VALUES($1,$2,$3) RETURNING id',
    [id,offer,actor]
  );
  await client.query('DELETE FROM task_requests WHERE telegram_id=$1',[id]);
  await enqueueNotice(client,id,'FREE PACK: задание «'+offer+'» подтверждено. Оно даёт право на одну заявку на вывод. После фактической выплаты для следующего вывода потребуется новое задание.');
  return credit;
}
async function enqueueNotice(client,id,message) {
  await client.query('INSERT INTO notification_outbox(chat_id,message) VALUES($1,$2)',[id,message]);
}
async function notifyAdmins(client,message) {
  for(const id of ADMIN_IDS)await enqueueNotice(client,id,message);
}
let outboxBusy=false;
async function sendNotices(){
  if(outboxBusy||!BOT_TOKEN)return;
  outboxBusy=true;
  let c;
  try{
    c=await pool.connect();
    await c.query('BEGIN');
    const {rows}=await c.query("SELECT id,chat_id,message,attempts FROM notification_outbox WHERE sent_at IS NULL AND attempts<6 AND next_at<=NOW() ORDER BY id LIMIT 5 FOR UPDATE SKIP LOCKED");
    for(const n of rows){
      try{
        const r=await fetch('https://api.telegram.org/bot'+BOT_TOKEN+'/sendMessage',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({chat_id:String(n.chat_id),text:n.message}),signal:AbortSignal.timeout(5000)});
        const data=await r.json();
        if(!r.ok||!data.ok)throw Error('Telegram rejected notification');
        await c.query('UPDATE notification_outbox SET sent_at=NOW() WHERE id=$1',[n.id]);
      }catch(error){
        await c.query("UPDATE notification_outbox SET attempts=attempts+1,next_at=NOW()+INTERVAL '2 minutes' WHERE id=$1",[n.id]);
      }
    }
    await c.query('COMMIT');
  }catch(error){if(c)await c.query('ROLLBACK').catch(()=>{});console.error('Notification outbox:',error.message)}
  finally{if(c)c.release();outboxBusy=false}
}
app.post('/api/admin/register-task-request',requireTelegram,requireAdmin,transaction(async(client,req)=>{
  const id=String(req.body?.id||''),actor=String(req.telegram.user.id);
  await lockUser(client,id);
  const wallet=await getWallet(client,id);
  if(wallet.reserved>0||wallet.withdraw_unlocked)throw apiError(409,'Есть активный вывод или неиспользованное задание');
  await ensureTaskRequest(client,id,actor);
  return {claim:await getClaim(client,id),wallet:await getWallet(client,id)};
}));
app.post('/api/admin/verify-task',requireTelegram,requireAdmin,transaction(async(client,req)=>{
  const id=String(req.body?.id||''),actor=String(req.telegram.user.id);
  await lockUser(client,id);
  const claim=await getClaim(client,id);
  const wallet=await getWallet(client,id);
  if(wallet.reserved>0)throw apiError(409,'У пользователя уже есть заявка на вывод');
  if(wallet.withdraw_unlocked)throw apiError(409,'У пользователя уже есть неиспользованное задание для вывода');
  if(!wallet.task_request_pending)throw apiError(409,'Пользователь не запрашивал новое задание. Сначала зарегистрируй запрос.');
  const credit=await verifyTask(client,id,actor,String(req.body?.offer||'').trim().slice(0,150));
  if(!credit)throw apiError(409,'Задание уже подтверждено');
  if(claim.status!=='paid'&&!claim.task_verified){
    const c=await client.query("SELECT telegram_id FROM cases WHERE telegram_id=$1 AND (opened_at+INTERVAL '7 days'>NOW() OR $2='review')",[id,claim.status]);
    if(c.rowCount){
      if(claim.status==='none')await client.query("INSERT INTO case_claims(telegram_id,status) VALUES($1,'task')",[id]);
      await linkCaseTask(client,id,actor,credit.id);
    }
  }
  return {claim:await getClaim(client,id),wallet:await getWallet(client,id)};
}));
app.post('/api/withdraw/request',requireTelegram,requireSubscription,transaction(async(client,req)=>{
  const id=String(req.telegram.user.id);
  await lockUser(client,id);
  const wallet=await getWallet(client,id);
  if(wallet.reserved)throw apiError(409,'У тебя уже есть заявка на вывод');
  if(!wallet.withdraw_unlocked)throw apiError(403,'Для каждого нового вывода необходимо отдельное подтверждённое партнёрское задание');
  const amount=req.body?.stars;
  if(!Number.isSafeInteger(amount)||amount<=0||amount>wallet.withdraw_available)throw apiError(400,'Недостаточно доступных звёзд');
  const {rows:[credit]}=await client.query(`SELECT tc.id
    FROM task_credits tc
    WHERE tc.telegram_id=$1
      AND NOT EXISTS (
        SELECT 1 FROM withdrawals wx
        WHERE wx.task_credit_id=tc.id AND wx.status IN ('pending','paid')
      )
    ORDER BY tc.verified_at,tc.id
    LIMIT 1 FOR UPDATE SKIP LOCKED`,[id]);
  if(!credit)throw apiError(403,'Для этого вывода нужно новое подтверждённое задание');
  const {rows:[w]}=await client.query(
    "INSERT INTO withdrawals(telegram_id,stars,task_credit_id) VALUES($1,$2,$3) RETURNING id::text,stars,status",
    [id,amount,credit.id]
  );
  await notifyAdmins(client,'FREE PACK: заявка на вывод #'+w.id+' — '+amount+' звёзд. Используется задание #'+credit.id+'. Telegram ID: '+id);
  return {withdrawal:w,wallet:await getWallet(client,id)};
}));
app.post('/api/admin/withdraw-decision',requireTelegram,requireAdmin,transaction(async(client,req)=>{
  const wid=String(req.body?.withdrawal_id||''),actor=String(req.telegram.user.id),action=req.body?.action;
  const note=String(req.body?.note||'').trim().slice(0,500);
  if(!/^\d{1,19}$/.test(wid)||!['paid','rejected'].includes(action)||!note)throw apiError(400,'Укажи результат и комментарий');
  const found=await client.query('SELECT telegram_id FROM withdrawals WHERE id=$1',[wid]);
  if(!found.rowCount)throw apiError(404,'Заявка не найдена');
  const id=String(found.rows[0].telegram_id);
  await lockUser(client,id);
  const {rows:[w]}=await client.query('SELECT * FROM withdrawals WHERE id=$1 FOR UPDATE',[wid]);
  if(w.status===action)return {wallet:await getWallet(client,id)};
  if(w.status!=='pending')throw apiError(409,'Заявка уже обработана');
  await client.query('UPDATE withdrawals SET status=$2,note=$3,decided_by=$4,decided_at=NOW() WHERE id=$1',[wid,action,note,actor]);
  await enqueueNotice(client,id,action==='paid'?'FREE PACK: вывод '+w.stars+' звёзд отмечен выплаченным.':'FREE PACK: заявка на вывод отклонена, звёзды снова доступны. '+note);
  return {wallet:await getWallet(client,id)};
}));
app.post('/api/admin/adjust-balance',requireTelegram,requireAdmin,transaction(async(client,req)=>{
  const id=String(req.body?.id||''),actor=String(req.telegram.user.id),delta=req.body?.delta;
  const reason=String(req.body?.reason||'').trim().slice(0,500),key=String(req.body?.request_key||'');
  if(!Number.isSafeInteger(delta)||delta===0||Math.abs(delta)>1000000||!reason||!/^[a-zA-Z0-9-]{10,100}$/.test(key))throw apiError(400,'Укажи целое число звёзд и причину');
  await lockUser(client,id);
  const prior=await client.query('SELECT telegram_id,actor_id,delta,reason FROM balance_adjustments WHERE request_key=$1',[key]);
  if(prior.rowCount){const p=prior.rows[0];if(String(p.telegram_id)!==id||String(p.actor_id)!==actor||p.delta!==delta||p.reason!==reason)throw apiError(409,'Повторный идентификатор операции');return {wallet:await getWallet(client,id)}}
  const wallet=await getWallet(client,id);
  if(wallet.balance+delta<wallet.reserved)throw apiError(409,'Нельзя списать больше свободного баланса');
  await client.query('INSERT INTO balance_adjustments(telegram_id,actor_id,delta,reason,request_key) VALUES($1,$2,$3,$4,$5)',[id,actor,delta,reason,key]);
  return {wallet:await getWallet(client,id)};
}));

const PROFILE_TEXT='Реклама: задания и награды — @WinlinerAppBot';
const BIO_WEEK=7*86400000, BIO_MAX_GAP=30*3600000;
function matchesProfileBio(bio){return typeof bio==='string'&&/Реклама: задания и награды — @WinlinerAppBot(?![a-z0-9_])/i.test(bio.normalize('NFKC'))}
function profileDecision(start,last,now,matched){
  if(!matched)return 'missing';
  if(!start||!last||now-last>BIO_MAX_GAP)return 'restart';
  return now-start>=BIO_WEEK?'reward':'continue';
}

const bioSlots=Number(process.env.PROFILE_TASK_MAX_ACTIVE||0);
const PROFILE_SLOTS=Number.isSafeInteger(bioSlots)&&bioSlots>0?Math.min(bioSlots,10000):0;
async function readProfileBio(id){
  const r=await fetch('https://api.telegram.org/bot'+BOT_TOKEN+'/getChat',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({chat_id:id}),signal:AbortSignal.timeout(8000)});
  const d=await r.json();
  if(!r.ok||!d.ok||d.result?.type!=='private'||String(d.result.id)!==id)throw Error('Bio check unavailable');
  return matchesProfileBio(d.result.bio);
}
async function profileState(c,id){
  const {rows:[p]}=await c.query(`SELECT profile_task_started_at,profile_task_last_check,profile_task_next_check,profile_task_status,
    COALESCE((SELECT SUM(delta)::int FROM balance_adjustments WHERE telegram_id=$1 AND request_key LIKE 'profile-bio-%'),0) AS earned FROM users WHERE telegram_id=$1`,[id]);
  return {enabled:PROFILE_SLOTS>0,active:!!p?.profile_task_next_check,status:p?.profile_task_status||'idle',started_at:p?.profile_task_started_at||null,last_check:p?.profile_task_last_check||null,earned:p?.earned||0,text:PROFILE_TEXT,server_time:new Date().toISOString()};
}
app.get('/api/profile-task',requireTelegram,requireSubscription,transaction(async(c,req)=>({profile_task:await profileState(c,String(req.telegram.user.id))})));
app.post('/api/profile-task/start',requireTelegram,requireSubscription,transaction(async(c,req)=>{
  const id=String(req.telegram.user.id);
  if(req.body?.adult_consent!==true)throw apiError(400,'Подтверди возраст 18+ и согласие на проверку описания.');
  await c.query('SELECT pg_advisory_xact_lock(719052,1)');
  await lockUser(c,id);
  const p=await profileState(c,id);
  if(p.active)return {profile_task:p};
  if(!PROFILE_SLOTS)throw apiError(409,'Набор участников пока закрыт.');
  const {rows:[n]}=await c.query('SELECT COUNT(*)::int AS n FROM users WHERE profile_task_next_check IS NOT NULL');
  if(n.n>=PROFILE_SLOTS)throw apiError(409,'Все места заняты. Попробуй позже.');
  let matched;
  try{matched=await readProfileBio(id)}catch{throw apiError(503,'Не удалось проверить описание. Открой личный чат с ботом и попробуй позже.')}
  if(!matched)throw apiError(400,'Текст не найден. Проверь описание и его видимость.');
  await c.query("UPDATE users SET profile_task_started_at=NOW(),profile_task_last_check=NOW(),profile_task_next_check=NOW()+INTERVAL '12 hours',profile_task_status='active' WHERE telegram_id=$1",[id]);
  return {profile_task:await profileState(c,id)};
}));
app.post('/api/profile-task/stop',requireTelegram,transaction(async(c,req)=>{
  const id=String(req.telegram.user.id);await lockUser(c,id);
  await c.query("UPDATE users SET profile_task_started_at=NULL,profile_task_last_check=NULL,profile_task_next_check=NULL,profile_task_status='idle' WHERE telegram_id=$1",[id]);
  return {profile_task:await profileState(c,id)};
}));
async function checkProfileTask(c,id){
  const {rows:[p]}=await c.query('SELECT profile_task_started_at,profile_task_last_check,profile_task_next_check FROM users WHERE telegram_id=$1 FOR UPDATE',[id]);
  if(!p?.profile_task_next_check||+new Date(p.profile_task_next_check)>Date.now())return;
  let matched;
  try{matched=await readProfileBio(id)}catch{
    await c.query("UPDATE users SET profile_task_next_check=NOW()+INTERVAL '1 hour',profile_task_status='retry' WHERE telegram_id=$1",[id]);return;
  }
  const now=Date.now(),start=p.profile_task_started_at?+new Date(p.profile_task_started_at):0,last=p.profile_task_last_check?+new Date(p.profile_task_last_check):0;
  const decision=profileDecision(start,last,now,matched);
  if(decision==='missing'){
    await c.query("UPDATE users SET profile_task_started_at=NULL,profile_task_last_check=NULL,profile_task_next_check=NOW()+INTERVAL '12 hours',profile_task_status='missing' WHERE telegram_id=$1",[id]);return;
  }
  if(decision==='reward'){
    const key='profile-bio-'+id+'-'+start;
    const r=await c.query("INSERT INTO balance_adjustments(telegram_id,actor_id,delta,reason,request_key) VALUES($1,0,50,'WinlineR в профиле: 7 дней',$2) ON CONFLICT(request_key) DO NOTHING RETURNING id",[id,key]);
    if(r.rowCount)await enqueueNotice(c,id,'WinlineR: +50 ⭐ за размещение в профиле! Начался новый 7-дневный период.');
  }
  if(decision==='reward'||decision==='restart'){
    await c.query("UPDATE users SET profile_task_started_at=NOW(),profile_task_last_check=NOW(),profile_task_next_check=NOW()+INTERVAL '12 hours',profile_task_status='active' WHERE telegram_id=$1",[id]);
  }else{
    await c.query("UPDATE users SET profile_task_last_check=NOW(),profile_task_next_check=LEAST(NOW()+INTERVAL '12 hours',profile_task_started_at+INTERVAL '168 hours'),profile_task_status='active' WHERE telegram_id=$1",[id]);
  }
}
let profileWorkerBusy=false;
async function runProfileChecks(){
  if(profileWorkerBusy||!BOT_TOKEN)return;
  profileWorkerBusy=true;
  try{
    const {rows}=await pool.query('SELECT telegram_id FROM users WHERE profile_task_next_check<=NOW() ORDER BY profile_task_next_check LIMIT 25');
    for(const row of rows){
      let c;
      try{c=await pool.connect();await c.query('BEGIN');await checkProfileTask(c,String(row.telegram_id));await c.query('COMMIT')}
      catch(e){if(c)await c.query('ROLLBACK').catch(()=>{});console.error('Profile reward check failed')}
      finally{if(c)c.release()}
    }
  }catch{console.error('Profile reward worker failed')}
  finally{profileWorkerBusy=false}
}

async function walletHistory(client,id){
  const {rows}=await client.query(`WITH ranked AS (
    SELECT r.invited_id,c.opened_at,ROW_NUMBER() OVER(ORDER BY c.opened_at,r.invited_id) AS n
    FROM referrals r JOIN cases c ON c.telegram_id=r.invited_id WHERE r.referrer_id=$1
  ) SELECT * FROM (
    SELECT opened_at AS at,'Реферал' AS kind,30 AS stars,'Начислено' AS status,'ID друга: '||invited_id::text AS note FROM ranked WHERE n>3
    UNION ALL SELECT COALESCE(reviewed_at,requested_at),'Выигрыш',credited_stars,'Начислено','' FROM case_claims WHERE telegram_id=$1 AND status='paid'
    UNION ALL SELECT created_at,CASE WHEN request_key LIKE 'profile-bio-%' THEN 'Профиль' ELSE 'Корректировка' END,delta,'Выполнено',reason FROM balance_adjustments WHERE telegram_id=$1
    UNION ALL SELECT COALESCE(decided_at,created_at),'Вывод',CASE WHEN status='rejected' THEN 0 ELSE -stars END,CASE status WHEN 'pending' THEN 'Зарезервировано' WHEN 'paid' THEN 'Выплачено' ELSE 'Отменено (резерв снят)' END,'Сумма заявки: '||stars::text||' ⭐. '||note FROM withdrawals WHERE telegram_id=$1
    UNION ALL SELECT verified_at,'Задание',0,'Подтверждено',offer FROM task_credits WHERE telegram_id=$1
  ) history ORDER BY at DESC LIMIT 100`,[id]);
  return rows;
}
app.get('/api/wallet/history',requireTelegram,requireSubscription,transaction(async(client,req)=>({history:await walletHistory(client,String(req.telegram.user.id))})));
app.get('/api/admin/history',requireTelegram,requireAdmin,transaction(async(client,req)=>{
  const id=String(req.query.id||'');
  if(!/^\d{1,19}$/.test(id))throw apiError(400,'Некорректный ID');
  return {history:await walletHistory(client,id)};
}));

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
      setInterval(sendNotices,15000).unref();
      sendNotices();
      setInterval(runProfileChecks,60000).unref();
      runProfileChecks();
    });
  } catch (error) {
    console.error('Database schema initialization failed:', error);
    process.exit(1);
  }
}

startServer();
