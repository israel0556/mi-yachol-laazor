'use strict';
/* מי יכול לעזור לי — שרת Express + API + frontend */
const express = require('express');
const crypto = require('crypto');
const path = require('path');
const db = require('./db');
const { q, one } = db;

const app = express();
const PORT = process.env.PORT || 3000;
const SECRET = process.env.AUTH_SECRET || crypto.randomBytes(32).toString('hex');
app.use(express.json({ limit: '4mb' }));
app.use(express.static(path.join(__dirname, 'public')));

const uid = () => crypto.randomUUID();
const now = () => new Date().toISOString();
const clean = (v, max = 500) => String(v == null ? '' : v).trim().slice(0, max);
/* נרמול מספר ישראלי לפורמט בינלאומי 972... (ללא +), או null אם לא תקין.
   מקבל 05X-XXXXXXX, +972..., 972..., וגם קווי 02/03/04/08/09 ו-07X. */
function normalizePhone(v) {
  let d = String(v == null ? '' : v).replace(/\D/g, '');
  if (d.startsWith('00972')) d = d.slice(2);
  if (d.startsWith('972')) d = '0' + d.slice(3);
  if (/^05\d{8}$/.test(d) || /^07\d{8}$/.test(d)) return '972' + d.slice(1); // נייד / VoIP
  if (/^0[23489]\d{7}$/.test(d)) return '972' + d.slice(1); // קווי
  return null;
}

function hashPass(pass, salt) { return crypto.scryptSync(pass, salt, 64).toString('hex'); }
function makeToken(user) {
  const payload = Buffer.from(JSON.stringify({ id: user.id, exp: Date.now() + 30 * 24 * 3600 * 1000 })).toString('base64url');
  return payload + '.' + crypto.createHmac('sha256', SECRET).update(payload).digest('base64url');
}
function verifyToken(token) {
  try {
    const [payload, sig] = String(token || '').split('.');
    const calc = crypto.createHmac('sha256', SECRET).update(payload).digest('base64url');
    if (!sig || sig.length !== calc.length || !crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(calc))) return null;
    const d = JSON.parse(Buffer.from(payload, 'base64url').toString());
    return d.exp > Date.now() ? d : null;
  } catch { return null; }
}
/* פתיחת ניהול: טוקן נפרד וקצר (שעה) שניתן רק למנהל אחרי הזנת סיסמת החשבון שוב */
const ADMIN_UNLOCK_MS = 60 * 60 * 1000;
function makeAdminToken(user) {
  const exp = Date.now() + ADMIN_UNLOCK_MS;
  const payload = Buffer.from(JSON.stringify({ id: user.id, scope: 'admin', exp })).toString('base64url');
  return { token: payload + '.' + crypto.createHmac('sha256', SECRET).update(payload).digest('base64url'), exp };
}
function passMatches(pass, u) {
  const a = Buffer.from(hashPass(pass, u.pass_salt), 'hex');
  const b = Buffer.from(String(u.pass_hash || ''), 'hex');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}
async function auth(req, res, next) {
  const t = verifyToken((req.headers.authorization || '').replace(/^Bearer\s+/i, ''));
  if (!t) return res.status(401).json({ error: 'צריך להתחבר' });
  const u = await one('SELECT * FROM my_users WHERE id=?', [t.id]);
  if (!u || u.is_blocked) return res.status(401).json({ error: 'המשתמש לא נמצא או חסום' });
  req.user = u; next();
}
async function maybeAuth(req) {
  const t = verifyToken((req.headers.authorization || '').replace(/^Bearer\s+/i, ''));
  return t ? await one('SELECT * FROM my_users WHERE id=?', [t.id]) : null;
}
async function userStats(userId) {
  const r = await one('SELECT COUNT(*) AS c, COALESCE(AVG(stars),0) AS a FROM my_ratings WHERE to_user=?', [userId]);
  const done = await one(`SELECT COUNT(*) AS c FROM my_requests r JOIN my_offers o ON o.id=r.chosen_offer_id
    WHERE r.status='completed' AND (o.user_id=? OR r.user_id=?)`, [userId, userId]);
  return { rating: Math.round(Number(r.a) * 10) / 10, ratingsCount: Number(r.c), completed: Number(done.c) };
}
/* withEmail=true => הבעלים עצמו או מנהל: כולל אימייל וטלפון.
   withPhone=true => צופה מחובר: כולל טלפון לוואטסאפ. אנונימי לא רואה טלפון לעולם. */
async function publicUser(u, withEmail, withPhone) {
  const s = await userStats(u.id);
  return { id: u.id, name: u.name, city: u.city, areas: u.areas, skills: u.skills,
    availability: u.availability, bio: u.bio, isAdmin: !!u.is_admin, hasPhone: !!u.phone,
    showInHelpers: u.show_in_helpers == null ? !u.is_admin : !!Number(u.show_in_helpers),
    role: u.role || '', payMode: u.pay_mode || '', priceAmount: u.price_amount || '', priceUnit: u.price_unit || '',
    ...(withEmail ? { email: u.email, phone: u.phone || '' } : {}),
    ...(!withEmail && withPhone && u.phone ? { phone: u.phone } : {}), ...s };
}
async function requestView(r, viewer) {
  const owner = await one('SELECT * FROM my_users WHERE id=?', [r.user_id]);
  const cat = await one('SELECT * FROM my_categories WHERE id=?', [r.category_id]);
  const offers = await one('SELECT COUNT(*) AS c FROM my_offers WHERE request_id=?', [r.id]);
  return { id: r.id, title: r.title, description: r.description, city: r.city,
    neededDate: r.needed_date, budget: r.budget, payMode: r.pay_mode || '', image: r.image, status: r.status,
    category: cat ? { id: cat.id, name: cat.name, icon: cat.icon } : null,
    owner: owner ? await publicUser(owner, false, !!viewer) : null, offersCount: Number(offers.c),
    chosenOfferId: r.chosen_offer_id, createdAt: r.created_at };
}

app.get('/api/health', async (req, res) => {
  try { await one('SELECT 1 AS ok'); res.json({ ok: true, db: true, mode: db.mode }); }
  catch (e) { res.status(500).json({ ok: false, db: false }); }
});
app.get('/api/categories', async (req, res) => res.json(await q('SELECT * FROM my_categories ORDER BY sort')));
/* הודעת המנהל (״כמה מילים מהמנהל״) — נקראת לכולם, נערכת רק בידי מנהל */
app.get('/api/site', async (req, res) => {
  const row = await one("SELECT value FROM my_settings WHERE key='admin_message'");
  const admin = await one('SELECT name, phone FROM my_users WHERE is_admin=1 ORDER BY created_at LIMIT 1');
  res.json({ adminMessage: row ? row.value : '', adminName: admin ? admin.name : '',
    ...(admin && admin.phone ? { adminPhone: admin.phone } : {}) });
});

/* טופס שליחת בקשה למנהל — ציבורי (גם לאנונימי), עם הגבלת קצב נגד ספאם.
   הבקשות נשמרות ומוצגות רק בפאנל הניהול אחרי פתיחת סיסמה. */
const ADMIN_REQ_SUBJECTS = ['question', 'bug', 'help', 'report', 'other'];
const adminReqHits = new Map(); // key -> [timestamps]
function adminReqRateLimited(req, phone) {
  const cutoff = Date.now() - 60 * 60 * 1000; // שעה
  for (const [key, limit] of [[`ip:${req.ip || ''}`, 5], [`phone:${phone}`, 3]]) {
    const hits = (adminReqHits.get(key) || []).filter(t => t > cutoff);
    if (hits.length >= limit) { adminReqHits.set(key, hits); return true; }
    hits.push(Date.now()); adminReqHits.set(key, hits);
  }
  if (adminReqHits.size > 5000) adminReqHits.clear();
  return false;
}
app.post('/api/admin-requests', async (req, res) => {
  const name = clean(req.body.name, 80);
  const phone = normalizePhone(req.body.phone);
  const subject = ADMIN_REQ_SUBJECTS.includes(req.body.subject) ? req.body.subject : 'other';
  const message = clean(req.body.message, 2000);
  if (!name) return res.status(400).json({ error: 'מלאו שם' });
  if (!phone) return res.status(400).json({ error: 'מלאו מספר טלפון ישראלי תקין, למשל 050-1234567 — כדי שהמנהל יוכל לחזור אליכם בוואטסאפ' });
  if (!message) return res.status(400).json({ error: 'כתבו את ההודעה למנהל' });
  if (adminReqRateLimited(req, phone))
    return res.status(429).json({ error: 'שלחתם כמה בקשות בזמן קצר — חכו קצת ונסו שוב, או שלחו הודעת וואטסאפ למנהל' });
  const me = await maybeAuth(req);
  const id = uid();
  await q(`INSERT INTO my_admin_requests (id,user_id,name,phone,subject,message,status,created_at,updated_at)
           VALUES (?,?,?,?,?,?,'new',?,?)`,
    [id, me ? me.id : null, name, phone, subject, message, now(), now()]);
  res.json({ ok: true, id });
});

app.post('/api/auth/register', async (req, res) => {
  const name = clean(req.body.name, 80), email = clean(req.body.email, 120).toLowerCase(), pass = String(req.body.password || '');
  if (!name || !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email) || pass.length < 6)
    return res.status(400).json({ error: 'מלאו שם, אימייל תקין וסיסמה של 6 תווים לפחות' });
  const phone = normalizePhone(req.body.phone);
  if (!phone)
    return res.status(400).json({ error: 'מלאו מספר טלפון ישראלי תקין, למשל 050-1234567 — כדי שאפשר יהיה ליצור קשר בוואטסאפ' });
  if (await one('SELECT id FROM my_users WHERE email=?', [email]))
    return res.status(409).json({ error: 'האימייל כבר רשום, התחברו' });
  const count = await one('SELECT COUNT(*) AS c FROM my_users');
  const salt = crypto.randomBytes(16).toString('hex');
  const u = { id: uid(), name, email };
  const role = ['seeker','helper','both'].includes(req.body.role) ? req.body.role : '';
  const payMode = ['paid','volunteer','both'].includes(req.body.payMode) ? req.body.payMode : '';
  const priceUnit = ['hour','task'].includes(req.body.priceUnit) ? req.body.priceUnit : '';
  const isAdmin = Number(count.c) === 0 ? 1 : 0;
  await q(`INSERT INTO my_users (id,name,email,pass_salt,pass_hash,city,skills,role,pay_mode,price_amount,price_unit,phone,is_admin,show_in_helpers,created_at)
           VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
    [u.id, name, email, salt, hashPass(pass, salt), clean(req.body.city, 60), clean(req.body.skills, 300),
     role, payMode, payMode === 'volunteer' ? '' : clean(req.body.priceAmount, 40), priceUnit,
     phone, isAdmin, isAdmin ? 0 : 1, now()]);
  const full = await one('SELECT * FROM my_users WHERE id=?', [u.id]);
  res.json({ token: makeToken(full), user: await publicUser(full, true) });
});
app.post('/api/auth/login', async (req, res) => {
  const email = clean(req.body.email, 120).toLowerCase(), pass = String(req.body.password || '');
  const u = await one('SELECT * FROM my_users WHERE email=?', [email]);
  if (!u || u.is_blocked || hashPass(pass, u.pass_salt) !== u.pass_hash)
    return res.status(401).json({ error: 'אימייל או סיסמה שגויים' });
  res.json({ token: makeToken(u), user: await publicUser(u, true) });
});
app.get('/api/me', auth, async (req, res) => res.json(await publicUser(req.user, true)));
app.put('/api/me', auth, async (req, res) => {
  let phone = req.user.phone || '';
  if (req.body.phone != null && String(req.body.phone).trim() !== '') {
    phone = normalizePhone(req.body.phone);
    if (!phone) return res.status(400).json({ error: 'מספר הטלפון לא תקין — מלאו מספר ישראלי, למשל 050-1234567' });
  }
  const role = ['seeker','helper','both'].includes(req.body.role) ? req.body.role : (req.user.role || '');
  const payMode = ['paid','volunteer','both'].includes(req.body.payMode) ? req.body.payMode : (req.user.pay_mode || '');
  const priceUnit = ['hour','task'].includes(req.body.priceUnit) ? req.body.priceUnit : (req.user.price_unit || '');
  const showInHelpers = req.body.showInHelpers == null
    ? (req.user.show_in_helpers == null ? null : Number(req.user.show_in_helpers))
    : (req.body.showInHelpers === true || req.body.showInHelpers === 1 || req.body.showInHelpers === '1' ? 1 : 0);
  await q('UPDATE my_users SET name=?, city=?, areas=?, skills=?, availability=?, bio=?, role=?, pay_mode=?, price_amount=?, price_unit=?, phone=?, show_in_helpers=? WHERE id=?',
    [clean(req.body.name, 80) || req.user.name, clean(req.body.city, 60), clean(req.body.areas, 200),
     clean(req.body.skills, 300), clean(req.body.availability, 120), clean(req.body.bio, 600),
     role, payMode, payMode === 'volunteer' ? '' : clean(req.body.priceAmount, 40), priceUnit, phone, showInHelpers, req.user.id]);
  res.json(await publicUser(await one('SELECT * FROM my_users WHERE id=?', [req.user.id]), true));
});
app.get('/api/helpers', async (req, res) => {
  const me = await maybeAuth(req);
  /* מי שרוצה לעזור וסימן להציג — כולל מנהל שבחר להצטרף כעוזר.
     מנהל קיים שלא סימן (show_in_helpers ריק) נשאר מוסתר. */
  const rows = await q(`SELECT * FROM my_users WHERE is_blocked=0
    AND (role='helper' OR role='both' OR role='' OR role IS NULL)
    AND COALESCE(show_in_helpers, CASE WHEN COALESCE(is_admin,0)=1 THEN 0 ELSE 1 END)=1
    ORDER BY created_at DESC LIMIT 60`);
  res.json(await Promise.all(rows.map(u => publicUser(u, false, !!me))));
});
app.get('/api/users/:id', async (req, res) => {
  const u = await one('SELECT * FROM my_users WHERE id=?', [req.params.id]);
  if (!u) return res.status(404).json({ error: 'לא נמצא' });
  const reviews = await q(`SELECT r.stars, r.review, r.created_at, u.name AS from_name
    FROM my_ratings r JOIN my_users u ON u.id=r.from_user WHERE r.to_user=? ORDER BY r.created_at DESC LIMIT 30`, [u.id]);
  const me = await maybeAuth(req);
  res.json({ ...(await publicUser(u, false, !!me)), reviews });
});

app.get('/api/requests', async (req, res) => {
  let sql = 'SELECT * FROM my_requests WHERE 1=1'; const p = [];
  if (req.query.status) { sql += ' AND status=?'; p.push(clean(req.query.status, 20)); }
  if (req.query.category) { sql += ' AND category_id=?'; p.push(clean(req.query.category, 40)); }
  if (req.query.city) { sql += ' AND city LIKE ?'; p.push('%' + clean(req.query.city, 60) + '%'); }
  if (req.query.payMode) { sql += ' AND pay_mode=?'; p.push(clean(req.query.payMode, 20)); }
  if (req.query.q) { sql += ' AND (title LIKE ? OR description LIKE ?)'; const t = '%' + clean(req.query.q, 80) + '%'; p.push(t, t); }
  sql += ' ORDER BY created_at DESC LIMIT 100';
  const me = await maybeAuth(req);
  res.json(await Promise.all((await q(sql, p)).map(r => requestView(r, me))));
});
app.post('/api/requests', auth, async (req, res) => {
  const title = clean(req.body.title, 140);
  const cat = await one('SELECT id FROM my_categories WHERE id=?', [clean(req.body.categoryId, 40)]);
  if (!title || !cat) return res.status(400).json({ error: 'בחרו קטגוריה וכתבו כותרת' });
  const id = uid();
  const image = typeof req.body.image === 'string' && req.body.image.startsWith('data:image/') && req.body.image.length < 1500000 ? req.body.image : null;
  const payMode = ['paid','volunteer'].includes(req.body.payMode) ? req.body.payMode : '';
  await q(`INSERT INTO my_requests (id,user_id,category_id,title,description,city,needed_date,budget,pay_mode,image,status,created_at,updated_at)
           VALUES (?,?,?,?,?,?,?,?,?,?,'open',?,?)`,
    [id, req.user.id, cat.id, title, clean(req.body.description, 2000), clean(req.body.city, 60),
     clean(req.body.neededDate, 40), payMode === 'volunteer' ? '' : clean(req.body.budget, 60), payMode, image, now(), now()]);
  res.json(await requestView(await one('SELECT * FROM my_requests WHERE id=?', [id]), req.user));
});
app.get('/api/requests/:id', async (req, res) => {
  const r = await one('SELECT * FROM my_requests WHERE id=?', [req.params.id]);
  if (!r) return res.status(404).json({ error: 'הבקשה לא נמצאה' });
  const me = await maybeAuth(req);
  let offers = [];
  const rows = await q('SELECT * FROM my_offers WHERE request_id=? ORDER BY created_at', [r.id]);
  for (const o of rows) {
    const ou = await one('SELECT * FROM my_users WHERE id=?', [o.user_id]);
    const visible = me && (me.id === r.user_id || me.id === o.user_id || me.is_admin);
    offers.push({ id: o.id, status: o.status, createdAt: o.created_at,
      user: ou ? await publicUser(ou, false, !!visible) : null,
      ...(visible ? { message: o.message, price: o.price, availability: o.availability } : {}) });
  }
  res.json({ ...(await requestView(r, me)), offers });
});
app.put('/api/requests/:id', auth, async (req, res) => {
  const r = await one('SELECT * FROM my_requests WHERE id=?', [req.params.id]);
  if (!r || (r.user_id !== req.user.id && !req.user.is_admin)) return res.status(403).json({ error: 'אין הרשאה' });
  const payMode = ['paid','volunteer'].includes(req.body.payMode) ? req.body.payMode : (r.pay_mode || '');
  await q('UPDATE my_requests SET title=?, description=?, city=?, needed_date=?, budget=?, pay_mode=?, updated_at=? WHERE id=?',
    [clean(req.body.title, 140) || r.title, clean(req.body.description, 2000), clean(req.body.city, 60),
     clean(req.body.neededDate, 40), payMode === 'volunteer' ? '' : clean(req.body.budget, 60), payMode, now(), r.id]);
  res.json(await requestView(await one('SELECT * FROM my_requests WHERE id=?', [r.id]), req.user));
});
app.delete('/api/requests/:id', auth, async (req, res) => {
  const r = await one('SELECT * FROM my_requests WHERE id=?', [req.params.id]);
  if (!r || (r.user_id !== req.user.id && !req.user.is_admin)) return res.status(403).json({ error: 'אין הרשאה' });
  await q('DELETE FROM my_offers WHERE request_id=?', [r.id]);
  await q('DELETE FROM my_requests WHERE id=?', [r.id]);
  res.json({ ok: true });
});
app.post('/api/requests/:id/offers', auth, async (req, res) => {
  const r = await one('SELECT * FROM my_requests WHERE id=?', [req.params.id]);
  if (!r || r.status !== 'open') return res.status(400).json({ error: 'הבקשה אינה פתוחה' });
  if (r.user_id === req.user.id) return res.status(400).json({ error: 'זו הבקשה שלכם' });
  if (await one('SELECT id FROM my_blocks WHERE user_id=? AND blocked_id=?', [r.user_id, req.user.id]))
    return res.status(403).json({ error: 'לא ניתן להציע לבקשה זו' });
  if (await one('SELECT id FROM my_offers WHERE request_id=? AND user_id=?', [r.id, req.user.id]))
    return res.status(409).json({ error: 'כבר הצעתם עזרה לבקשה זו' });
  const id = uid();
  await q('INSERT INTO my_offers (id,request_id,user_id,message,price,availability,created_at) VALUES (?,?,?,?,?,?,?)',
    [id, r.id, req.user.id, clean(req.body.message, 1000), clean(req.body.price, 60), clean(req.body.availability, 120), now()]);
  res.json({ ok: true, id });
});
app.post('/api/requests/:id/choose', auth, async (req, res) => {
  const r = await one('SELECT * FROM my_requests WHERE id=?', [req.params.id]);
  const o = await one('SELECT * FROM my_offers WHERE id=? AND request_id=?', [clean(req.body.offerId, 60), req.params.id]);
  if (!r || r.user_id !== req.user.id || !o) return res.status(403).json({ error: 'אין הרשאה' });
  await q("UPDATE my_offers SET status='rejected' WHERE request_id=? AND id<>?", [r.id, o.id]);
  await q("UPDATE my_offers SET status='chosen' WHERE id=?", [o.id]);
  await q("UPDATE my_requests SET status='in_progress', chosen_offer_id=?, updated_at=? WHERE id=?", [o.id, now(), r.id]);
  let conv = await one('SELECT * FROM my_conversations WHERE request_id=?', [r.id]);
  if (!conv) {
    conv = { id: uid() };
    await q('INSERT INTO my_conversations (id,request_id,user_a,user_b,created_at) VALUES (?,?,?,?,?)',
      [conv.id, r.id, r.user_id, o.user_id, now()]);
  }
  res.json({ ok: true, conversationId: conv.id });
});
app.post('/api/requests/:id/complete', auth, async (req, res) => {
  const r = await one('SELECT * FROM my_requests WHERE id=?', [req.params.id]);
  if (!r || !r.chosen_offer_id) return res.status(400).json({ error: 'אין משימה פעילה' });
  const o = await one('SELECT * FROM my_offers WHERE id=?', [r.chosen_offer_id]);
  if (req.user.id !== r.user_id && req.user.id !== o.user_id) return res.status(403).json({ error: 'אין הרשאה' });
  await q("UPDATE my_requests SET status='completed', updated_at=? WHERE id=?", [now(), r.id]);
  res.json({ ok: true });
});
app.post('/api/requests/:id/rate', auth, async (req, res) => {
  const r = await one('SELECT * FROM my_requests WHERE id=?', [req.params.id]);
  if (!r || r.status !== 'completed' || !r.chosen_offer_id) return res.status(400).json({ error: 'המשימה טרם הושלמה' });
  const o = await one('SELECT * FROM my_offers WHERE id=?', [r.chosen_offer_id]);
  const other = req.user.id === r.user_id ? o.user_id : req.user.id === o.user_id ? r.user_id : null;
  if (!other) return res.status(403).json({ error: 'אין הרשאה' });
  if (await one('SELECT id FROM my_ratings WHERE request_id=? AND from_user=?', [r.id, req.user.id]))
    return res.status(409).json({ error: 'כבר דירגתם' });
  const stars = Math.min(5, Math.max(1, parseInt(req.body.stars) || 5));
  await q('INSERT INTO my_ratings (id,request_id,from_user,to_user,stars,review,created_at) VALUES (?,?,?,?,?,?,?)',
    [uid(), r.id, req.user.id, other, stars, clean(req.body.review, 600), now()]);
  res.json({ ok: true });
});

app.get('/api/my', auth, async (req, res) => {
  const mine = await q('SELECT * FROM my_requests WHERE user_id=? ORDER BY created_at DESC', [req.user.id]);
  const sent = await q(`SELECT o.*, r.title AS req_title FROM my_offers o JOIN my_requests r ON r.id=o.request_id
    WHERE o.user_id=? ORDER BY o.created_at DESC`, [req.user.id]);
  const received = await q(`SELECT o.*, r.title AS req_title FROM my_offers o JOIN my_requests r ON r.id=o.request_id
    WHERE r.user_id=? ORDER BY o.created_at DESC`, [req.user.id]);
  const enrich = async (rows) => Promise.all(rows.map(async o => {
    const ou = await one('SELECT * FROM my_users WHERE id=?', [o.user_id]);
    return { id: o.id, requestId: o.request_id, requestTitle: o.req_title, message: o.message,
      price: o.price, availability: o.availability, status: o.status, createdAt: o.created_at,
      user: ou ? await publicUser(ou, false, true) : null };
  }));
  res.json({ requests: await Promise.all(mine.map(r => requestView(r, req.user))),
    offersSent: await enrich(sent), offersReceived: await enrich(received) });
});

app.get('/api/conversations', auth, async (req, res) => {
  const rows = await q(`SELECT c.*, r.title AS req_title FROM my_conversations c
    JOIN my_requests r ON r.id=c.request_id WHERE c.user_a=? OR c.user_b=? ORDER BY c.created_at DESC`,
    [req.user.id, req.user.id]);
  res.json(await Promise.all(rows.map(async c => {
    const otherId = c.user_a === req.user.id ? c.user_b : c.user_a;
    const ou = await one('SELECT * FROM my_users WHERE id=?', [otherId]);
    const unread = await one('SELECT COUNT(*) AS c FROM my_messages WHERE conversation_id=? AND sender_id<>? AND read_at IS NULL', [c.id, req.user.id]);
    const last = await one('SELECT * FROM my_messages WHERE conversation_id=? ORDER BY created_at DESC', [c.id]);
    return { id: c.id, requestId: c.request_id, requestTitle: c.req_title,
      other: ou ? await publicUser(ou, false, true) : null, unread: Number(unread.c),
      lastMessage: last ? { text: last.text, createdAt: last.created_at } : null };
  })));
});
async function getConv(req, res) {
  const c = await one('SELECT * FROM my_conversations WHERE id=?', [req.params.id]);
  if (!c || (c.user_a !== req.user.id && c.user_b !== req.user.id && !req.user.is_admin)) {
    res.status(403).json({ error: 'אין הרשאה' }); return null;
  }
  return c;
}
app.get('/api/conversations/:id/messages', auth, async (req, res) => {
  const c = await getConv(req, res); if (!c) return;
  await q('UPDATE my_messages SET read_at=? WHERE conversation_id=? AND sender_id<>? AND read_at IS NULL', [now(), c.id, req.user.id]);
  const rows = await q('SELECT * FROM my_messages WHERE conversation_id=? ORDER BY created_at', [c.id]);
  res.json(rows.map(m => ({ id: m.id, senderId: m.sender_id, mine: m.sender_id === req.user.id,
    text: m.text, readAt: m.read_at, createdAt: m.created_at })));
});
app.post('/api/conversations/:id/messages', auth, async (req, res) => {
  const c = await getConv(req, res); if (!c) return;
  const text = clean(req.body.text, 2000);
  if (!text) return res.status(400).json({ error: 'כתבו הודעה' });
  const id = uid();
  await q('INSERT INTO my_messages (id,conversation_id,sender_id,text,created_at) VALUES (?,?,?,?,?)',
    [id, c.id, req.user.id, text, now()]);
  res.json({ ok: true, id });
});

app.post('/api/report', auth, async (req, res) => {
  await q('INSERT INTO my_reports (id,reporter_id,target_type,target_id,reason,created_at) VALUES (?,?,?,?,?,?)',
    [uid(), req.user.id, clean(req.body.targetType, 20), clean(req.body.targetId, 60), clean(req.body.reason, 600), now()]);
  res.json({ ok: true });
});
app.post('/api/block', auth, async (req, res) => {
  const target = clean(req.body.userId, 60);
  if (target && target !== req.user.id &&
      !(await one('SELECT id FROM my_blocks WHERE user_id=? AND blocked_id=?', [req.user.id, target])))
    await q('INSERT INTO my_blocks (id,user_id,blocked_id,created_at) VALUES (?,?,?,?)', [uid(), req.user.id, target, now()]);
  res.json({ ok: true });
});

/* ניהול נעול: גם מנהל מחובר חייב לפתוח עם סיסמת החשבון (טוקן פתיחה לשעה).
   משתמש רגיל מקבל 403 תמיד, בלי שום נתוני ניהול. */
const unlockFails = new Map(); // key -> {count, lockedUntil}
app.post('/api/admin/unlock', auth, async (req, res) => {
  if (!req.user.is_admin)
    return res.status(403).json({ error: '🔐 גישה למנהל המערכת בלבד', locked: true });
  const key = req.user.id + '|' + (req.ip || '');
  const rec = unlockFails.get(key);
  if (rec && rec.lockedUntil > Date.now())
    return res.status(429).json({ error: 'יותר מדי ניסיונות שגויים — נסו שוב בעוד כמה דקות', locked: true });
  const pass = String(req.body.password || '');
  if (!pass || !passMatches(pass, req.user)) {
    const count = (rec ? rec.count : 0) + 1;
    unlockFails.set(key, { count, lockedUntil: count >= 5 ? Date.now() + 15 * 60 * 1000 : 0 });
    return res.status(401).json({ error: count >= 5
      ? 'סיסמה שגויה — הניהול ננעל ל־15 דקות'
      : 'סיסמה שגויה, נסו שוב', locked: true });
  }
  unlockFails.delete(key);
  const { token, exp } = makeAdminToken(req.user);
  res.json({ ok: true, adminToken: token, exp });
});
function adminOnly(req, res, next) {
  if (!req.user.is_admin)
    return res.status(403).json({ error: '🔐 גישה למנהל המערכת בלבד', locked: true });
  const t = verifyToken(req.headers['x-admin-token'] || '');
  if (!t || t.scope !== 'admin' || t.id !== req.user.id)
    return res.status(403).json({ error: '🔐 הניהול נעול — הזינו את סיסמת החשבון כדי לפתוח', locked: true });
  next();
}
app.put('/api/admin/message', auth, adminOnly, async (req, res) => {
  const text = clean(req.body.text, 2000);
  const exists = await one("SELECT key FROM my_settings WHERE key='admin_message'");
  if (exists) await q("UPDATE my_settings SET value=?, updated_at=? WHERE key='admin_message'", [text, now()]);
  else await q("INSERT INTO my_settings (key,value,updated_at) VALUES ('admin_message',?,?)", [text, now()]);
  res.json({ ok: true, adminMessage: text, adminName: req.user.name });
});
app.get('/api/admin/overview', auth, adminOnly, async (req, res) => {
  const count = async (t) => Number((await one(`SELECT COUNT(*) AS c FROM ${t}`)).c);
  res.json({ users: await count('my_users'), requests: await count('my_requests'),
    offers: await count('my_offers'), ratings: await count('my_ratings'),
    openReports: Number((await one("SELECT COUNT(*) AS c FROM my_reports WHERE status='open'")).c),
    adminRequestsNew: Number((await one("SELECT COUNT(*) AS c FROM my_admin_requests WHERE status='new'")).c),
    adminRequests: await count('my_admin_requests') });
});
/* בקשות שנשלחו למנהל מהטופס הציבורי — רק מנהל עם פתיחת סיסמה רואה */
app.get('/api/admin/admin-requests', auth, adminOnly, async (req, res) => {
  const rows = await q(`SELECT a.*, u.name AS user_name, u.email AS user_email
    FROM my_admin_requests a LEFT JOIN my_users u ON u.id=a.user_id
    ORDER BY CASE WHEN a.status='new' THEN 0 ELSE 1 END, a.created_at DESC LIMIT 300`);
  res.json({ newCount: rows.filter(r => r.status === 'new').length,
    items: rows.map(r => ({ id: r.id, userId: r.user_id, userName: r.user_name || '',
      name: r.name, phone: r.phone, subject: r.subject, message: r.message,
      status: r.status, createdAt: r.created_at, updatedAt: r.updated_at })) });
});
app.post('/api/admin/admin-requests/:id/status', auth, adminOnly, async (req, res) => {
  const status = ['new', 'handled'].includes(req.body.status) ? req.body.status : null;
  if (!status) return res.status(400).json({ error: 'סטטוס לא תקין' });
  const r = await one('SELECT id FROM my_admin_requests WHERE id=?', [req.params.id]);
  if (!r) return res.status(404).json({ error: 'הבקשה לא נמצאה' });
  await q('UPDATE my_admin_requests SET status=?, updated_at=? WHERE id=?', [status, now(), r.id]);
  res.json({ ok: true, status });
});
app.delete('/api/admin/admin-requests/:id', auth, adminOnly, async (req, res) => {
  const r = await one('SELECT id FROM my_admin_requests WHERE id=?', [req.params.id]);
  if (!r) return res.status(404).json({ error: 'הבקשה לא נמצאה' });
  await q('DELETE FROM my_admin_requests WHERE id=?', [r.id]);
  res.json({ ok: true });
});
app.get('/api/admin/users', auth, adminOnly, async (req, res) => {
  const rows = await q('SELECT * FROM my_users ORDER BY created_at DESC LIMIT 200');
  res.json(await Promise.all(rows.map(async u => ({ ...(await publicUser(u, true)), isBlocked: !!u.is_blocked }))));
});
/* הוספת עוזר ידנית בידי המנהל: נוצר פרופיל עוזר שמופיע ב״אנשים שעוזרים״,
   עם טלפון לוואטסאפ. בלי אימייל/סיסמה מהמנהל — נוצרים פנימיים, העוזר יכול
   להירשם בעצמו אחר כך עם אימייל משלו. */
app.post('/api/admin/helpers', auth, adminOnly, async (req, res) => {
  const name = clean(req.body.name, 80);
  const phone = normalizePhone(req.body.phone);
  if (!name) return res.status(400).json({ error: 'מלאו שם של העוזר' });
  if (!phone) return res.status(400).json({ error: 'מלאו מספר טלפון ישראלי תקין של העוזר, למשל 050-1234567' });
  let email = clean(req.body.email, 120).toLowerCase();
  if (email) {
    if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email))
      return res.status(400).json({ error: 'האימייל לא תקין — אפשר גם להשאיר ריק' });
    if (await one('SELECT id FROM my_users WHERE email=?', [email]))
      return res.status(409).json({ error: 'האימייל כבר רשום במערכת' });
  } else {
    email = 'helper-' + uid() + '@mi-yachol.local';
  }
  const role = ['helper', 'both'].includes(req.body.role) ? req.body.role : 'helper';
  const payMode = ['paid', 'volunteer', 'both'].includes(req.body.payMode) ? req.body.payMode : 'volunteer';
  const priceUnit = ['hour', 'task'].includes(req.body.priceUnit) ? req.body.priceUnit : 'hour';
  const salt = crypto.randomBytes(16).toString('hex');
  const id = uid();
  await q(`INSERT INTO my_users (id,name,email,pass_salt,pass_hash,city,areas,skills,availability,bio,role,pay_mode,price_amount,price_unit,phone,is_admin,show_in_helpers,created_at)
           VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
    [id, name, email, salt, hashPass(crypto.randomBytes(24).toString('hex'), salt),
     clean(req.body.city, 60), clean(req.body.areas, 200), clean(req.body.skills, 300),
     clean(req.body.availability, 120), clean(req.body.bio, 600), role, payMode,
     payMode === 'volunteer' ? '' : clean(req.body.priceAmount, 40), priceUnit, phone, 0, 1, now()]);
  const full = await one('SELECT * FROM my_users WHERE id=?', [id]);
  res.json({ ok: true, user: await publicUser(full, true) });
});
/* המנהל יכול להפוך משתמש קיים לעוזר / נעזר / שניהם */
app.post('/api/admin/users/:id/role', auth, adminOnly, async (req, res) => {
  const role = ['seeker', 'helper', 'both'].includes(req.body.role) ? req.body.role : null;
  if (!role) return res.status(400).json({ error: 'תפקיד לא תקין' });
  const u = await one('SELECT id FROM my_users WHERE id=?', [req.params.id]);
  if (!u) return res.status(404).json({ error: 'המשתמש לא נמצא' });
  if (role === 'helper' || role === 'both')
    await q('UPDATE my_users SET role=?, show_in_helpers=1 WHERE id=?', [role, req.params.id]);
  else
    await q('UPDATE my_users SET role=? WHERE id=?', [role, req.params.id]);
  res.json({ ok: true, role });
});
/* הסרה רכה מהעוזרים: מכבה/מדליק הצגה ב״אנשים שעוזרים״ בלי למחוק חשבון */
app.post('/api/admin/users/:id/show', auth, adminOnly, async (req, res) => {
  const u = await one('SELECT id FROM my_users WHERE id=?', [req.params.id]);
  if (!u) return res.status(404).json({ error: 'המשתמש לא נמצא' });
  const show = req.body.show ? 1 : 0;
  await q('UPDATE my_users SET show_in_helpers=? WHERE id=?', [show, req.params.id]);
  res.json({ ok: true, showInHelpers: !!show });
});
/* מחיקת משתמש/עוזר בידי המנהל: מוחק חשבון וכל הנתונים הקשורים.
   אי אפשר למחוק חשבון מנהל (וגם לא את עצמך). */
app.delete('/api/admin/users/:id', auth, adminOnly, async (req, res) => {
  const u = await one('SELECT * FROM my_users WHERE id=?', [req.params.id]);
  if (!u) return res.status(404).json({ error: 'המשתמש לא נמצא' });
  if (u.is_admin || u.id === req.user.id)
    return res.status(403).json({ error: 'אי אפשר למחוק חשבון מנהל מערכת' });
  const id = u.id;
  const myReqs = await q('SELECT id FROM my_requests WHERE user_id=?', [id]);
  const myOffers = await q('SELECT id FROM my_offers WHERE user_id=?', [id]);
  // בקשות של אחרים שההצעה הנבחרת שלהן היא של הנמחק — משחררים את הבחירה
  for (const o of myOffers)
    await q(`UPDATE my_requests SET chosen_offer_id=NULL,
             status=CASE WHEN status='in_progress' THEN 'open' ELSE status END
             WHERE chosen_offer_id=?`, [o.id]);
  // שיחות והודעות (שלו, או על בקשות שלו)
  const convs = await q('SELECT id FROM my_conversations WHERE user_a=? OR user_b=?', [id, id]);
  for (const c of convs) await q('DELETE FROM my_messages WHERE conversation_id=?', [c.id]);
  await q('DELETE FROM my_conversations WHERE user_a=? OR user_b=?', [id, id]);
  for (const r of myReqs) {
    const cs = await q('SELECT id FROM my_conversations WHERE request_id=?', [r.id]);
    for (const c of cs) await q('DELETE FROM my_messages WHERE conversation_id=?', [c.id]);
    await q('DELETE FROM my_conversations WHERE request_id=?', [r.id]);
    await q('DELETE FROM my_offers WHERE request_id=?', [r.id]);
    await q('DELETE FROM my_ratings WHERE request_id=?', [r.id]);
    await q('DELETE FROM my_reports WHERE target_id=?', [r.id]);
  }
  await q('DELETE FROM my_messages WHERE sender_id=?', [id]);
  await q('DELETE FROM my_ratings WHERE from_user=? OR to_user=?', [id, id]);
  await q('DELETE FROM my_reports WHERE reporter_id=? OR target_id=?', [id, id]);
  await q('DELETE FROM my_blocks WHERE user_id=? OR blocked_id=?', [id, id]);
  await q('DELETE FROM my_offers WHERE user_id=?', [id]);
  await q('DELETE FROM my_requests WHERE user_id=?', [id]);
  await q('UPDATE my_admin_requests SET user_id=NULL WHERE user_id=?', [id]);
  await q('DELETE FROM my_users WHERE id=?', [id]);
  res.json({ ok: true, deleted: u.name });
});
app.post('/api/admin/users/:id/block', auth, adminOnly, async (req, res) => {
  await q('UPDATE my_users SET is_blocked=? WHERE id=?', [req.body.blocked ? 1 : 0, req.params.id]);
  res.json({ ok: true });
});
app.post('/api/admin/users/:id/admin', auth, adminOnly, async (req, res) => {
  await q('UPDATE my_users SET is_admin=? WHERE id=?', [req.body.admin ? 1 : 0, req.params.id]);
  res.json({ ok: true });
});
app.get('/api/admin/reports', auth, adminOnly, async (req, res) => {
  res.json(await q(`SELECT r.*, u.name AS reporter_name FROM my_reports r
    JOIN my_users u ON u.id=r.reporter_id ORDER BY r.created_at DESC LIMIT 200`));
});
app.post('/api/admin/reports/:id/close', auth, adminOnly, async (req, res) => {
  await q("UPDATE my_reports SET status='closed' WHERE id=?", [req.params.id]);
  res.json({ ok: true });
});
app.get('/api/admin/requests', auth, adminOnly, async (req, res) => {
  res.json(await Promise.all((await q('SELECT * FROM my_requests ORDER BY created_at DESC LIMIT 200')).map(r => requestView(r, req.user))));
});

app.get('*', (req, res) => res.sendFile(path.join(__dirname, 'public', 'index.html')));

db.init().then(() => app.listen(PORT, () => console.log('מי יכול לעזור לי — http://localhost:' + PORT + ' db=' + db.mode)))
  .catch(e => { console.error('init failed', e); process.exit(1); });
