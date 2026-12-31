'use strict';
/* מי יכול לעזור לי — שכבת מסד: Postgres (DATABASE_URL, למשל Neon) או SQLite מקומי לבדיקות. */
const fs = require('fs');
const path = require('path');
let mode, pool = null, sqlite = null;
if (process.env.DATABASE_URL) {
  mode = 'postgres';
  const { Pool } = require('pg');
  const url = process.env.DATABASE_URL;
  pool = new Pool({ connectionString: url, ssl: /localhost|127\.0\.0\.1/.test(url) ? false : { rejectUnauthorized: false } });
} else {
  mode = 'sqlite';
  const { DatabaseSync } = require('node:sqlite');
  const file = process.env.DATABASE_PATH || path.join(__dirname, 'data', 'mi-yachol.db');
  fs.mkdirSync(path.dirname(path.resolve(file)), { recursive: true });
  sqlite = new DatabaseSync(file);
  sqlite.exec('PRAGMA journal_mode=WAL;');
}
async function q(sql, params = []) {
  if (mode === 'postgres') {
    let i = 0;
    const res = await pool.query(sql.replace(/\?/g, () => '$' + (++i)), params);
    return res.rows;
  }
  const stmt = sqlite.prepare(sql);
  if (/^\s*(select|pragma)/i.test(sql)) return stmt.all(...params);
  stmt.run(...params);
  return [];
}
async function one(sql, params = []) { const r = await q(sql, params); return r[0] || null; }

const SCHEMA = [
  `CREATE TABLE IF NOT EXISTS my_users (
     id TEXT PRIMARY KEY, name TEXT NOT NULL, email TEXT NOT NULL UNIQUE,
     pass_salt TEXT NOT NULL, pass_hash TEXT NOT NULL,
     city TEXT NOT NULL DEFAULT '', areas TEXT NOT NULL DEFAULT '',
     skills TEXT NOT NULL DEFAULT '', availability TEXT NOT NULL DEFAULT '',
     bio TEXT NOT NULL DEFAULT '', is_admin INTEGER NOT NULL DEFAULT 0,
     is_blocked INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS my_categories (
     id TEXT PRIMARY KEY, name TEXT NOT NULL, icon TEXT NOT NULL DEFAULT '🤝', sort INTEGER NOT NULL DEFAULT 0)`,
  `CREATE TABLE IF NOT EXISTS my_requests (
     id TEXT PRIMARY KEY, user_id TEXT NOT NULL, category_id TEXT NOT NULL,
     title TEXT NOT NULL, description TEXT NOT NULL DEFAULT '', city TEXT NOT NULL DEFAULT '',
     needed_date TEXT NOT NULL DEFAULT '', budget TEXT NOT NULL DEFAULT '',
     image TEXT, status TEXT NOT NULL DEFAULT 'open',
     chosen_offer_id TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS my_offers (
     id TEXT PRIMARY KEY, request_id TEXT NOT NULL, user_id TEXT NOT NULL,
     message TEXT NOT NULL DEFAULT '', price TEXT NOT NULL DEFAULT '',
     availability TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'pending',
     created_at TEXT NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS my_conversations (
     id TEXT PRIMARY KEY, request_id TEXT NOT NULL, user_a TEXT NOT NULL, user_b TEXT NOT NULL,
     created_at TEXT NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS my_messages (
     id TEXT PRIMARY KEY, conversation_id TEXT NOT NULL, sender_id TEXT NOT NULL,
     text TEXT NOT NULL, read_at TEXT, created_at TEXT NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS my_ratings (
     id TEXT PRIMARY KEY, request_id TEXT NOT NULL, from_user TEXT NOT NULL, to_user TEXT NOT NULL,
     stars INTEGER NOT NULL, review TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS my_reports (
     id TEXT PRIMARY KEY, reporter_id TEXT NOT NULL, target_type TEXT NOT NULL, target_id TEXT NOT NULL,
     reason TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'open', created_at TEXT NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS my_blocks (
     id TEXT PRIMARY KEY, user_id TEXT NOT NULL, blocked_id TEXT NOT NULL, created_at TEXT NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS my_settings (
     key TEXT PRIMARY KEY, value TEXT NOT NULL DEFAULT '', updated_at TEXT NOT NULL DEFAULT '')`,
  `CREATE TABLE IF NOT EXISTS my_admin_requests (
     id TEXT PRIMARY KEY, user_id TEXT, name TEXT NOT NULL, phone TEXT NOT NULL,
     subject TEXT NOT NULL DEFAULT 'other', message TEXT NOT NULL,
     status TEXT NOT NULL DEFAULT 'new', created_at TEXT NOT NULL, updated_at TEXT NOT NULL DEFAULT '')`,
];
const CATEGORIES = [
  ['cat-home', 'תיקונים בבית', '🔧'],
  ['cat-electric', 'חשמל', '⚡'],
  ['cat-plumbing', 'אינסטלציה', '🚿'],
  ['cat-carpentry', 'נגרות', '🪚'],
  ['cat-paint', 'צבע ושיפוצים', '🎨'],
  ['cat-cleaning', 'ניקיון', '🧹'],
  ['cat-garden', 'גינון', '🌿'],
  ['cat-tech', 'מחשבים וטלפונים', '💻'],
  ['cat-ai', 'בינה מלאכותית ואתרים', '🤖'],
  ['cat-design', 'עיצוב וגרפיקה', '✏️'],
  ['cat-video', 'צילום ועריכת וידאו', '🎬'],
  ['cat-furniture', 'הרכבת רהיטים', '🪑'],
  ['cat-moving', 'הובלות קטנות', '🚚'],
  ['cat-errands', 'קניות וסידורים', '🛒'],
  ['cat-delivery', 'שליחויות', '📦'],
  ['cat-learning', 'לימוד פרטי והדרכה', '📚'],
  ['cat-torah', 'שיעורי תורה', '📖'],
  ['cat-languages', 'שפות', '🗣️'],
  ['cat-music', 'מוזיקה', '🎵'],
  ['cat-sport', 'ספורט וכושר', '🏃'],
  ['cat-cooking', 'בישול ואפייה', '🍳'],
  ['cat-babysit', 'בייביסיטר', '🧸'],
  ['cat-elderly', 'ליווי ועזרה לקשישים', '💛'],
  ['cat-business', 'עזרה לעסקים', '💼'],
  ['cat-marketing', 'שיווק ורשתות חברתיות', '📱'],
  ['cat-writing', 'כתיבה ועריכה', '✍️'],
  ['cat-translate', 'תרגום', '🌐'],
  ['cat-car', 'רכב ודרכים', '🚗'],
  ['cat-pets', 'בעלי חיים', '🐾'],
  ['cat-events', 'אירועים ושמחות', '🎉'],
  ['cat-other', 'משימות שונות', '🤝'],
];
const MIGRATIONS = [
  // הרשמה חדשה: צריך עזרה / רוצה לעזור / שניהם, בכסף או בהתנדבות, סכום
  "ALTER TABLE my_users ADD COLUMN IF NOT EXISTS role TEXT NOT NULL DEFAULT ''",
  "ALTER TABLE my_users ADD COLUMN IF NOT EXISTS pay_mode TEXT NOT NULL DEFAULT ''",
  "ALTER TABLE my_users ADD COLUMN IF NOT EXISTS price_amount TEXT NOT NULL DEFAULT ''",
  "ALTER TABLE my_users ADD COLUMN IF NOT EXISTS price_unit TEXT NOT NULL DEFAULT ''",
  "ALTER TABLE my_requests ADD COLUMN IF NOT EXISTS pay_mode TEXT NOT NULL DEFAULT ''",
  // טלפון ליצירת קשר בוואטסאפ (חובה בהרשמה חדשה, ותיקים משלימים בפרופיל)
  "ALTER TABLE my_users ADD COLUMN IF NOT EXISTS phone TEXT NOT NULL DEFAULT ''",
  // הצגה ב״אנשים שעוזרים״: 1=להציג, 0=להסתיר, NULL=ברירת מחדל
  // (משתמש רגיל מוצג, מנהל קיים מוסתר עד שיבחר להצטרף כעוזר)
  "ALTER TABLE my_users ADD COLUMN IF NOT EXISTS show_in_helpers INTEGER",
];
async function init() {
  for (const s of SCHEMA) await q(s);
  for (const m of MIGRATIONS) {
    try { await q(m); } catch (e) {
      // SQLite ישן לא תומך ב-IF NOT EXISTS בעמודה — מוסיפים ידנית אם חסר
      const col = (m.match(/ADD COLUMN IF NOT EXISTS (\w+)/) || [])[1];
      const table = (m.match(/ALTER TABLE (\w+)/) || [])[1];
      if (mode === 'sqlite' && col && table) {
        const cols = await q(`PRAGMA table_info(${table})`);
        if (!cols.some(c => c.name === col))
          await q(m.replace('ADD COLUMN IF NOT EXISTS', 'ADD COLUMN'));
      } else if (!/already exists|duplicate/i.test(String(e.message))) throw e;
    }
  }
  for (let i = 0; i < CATEGORIES.length; i++) {
    const [id, name, icon] = CATEGORIES[i];
    if (!(await one('SELECT id FROM my_categories WHERE id=?', [id])))
      await q('INSERT INTO my_categories (id,name,icon,sort) VALUES (?,?,?,?)', [id, name, icon, i]);
    else
      await q('UPDATE my_categories SET name=?, icon=?, sort=? WHERE id=?', [name, icon, i, id]);
  }
}
module.exports = { q, one, init, mode };
