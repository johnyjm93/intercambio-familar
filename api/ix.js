// API del intercambio familiar. Guarda el sorteo en Upstash Redis (Vercel Storage).
// Variables que pone Vercel al conectar Upstash: KV_REST_API_URL y KV_REST_API_TOKEN
// (o UPSTASH_REDIS_REST_URL y UPSTASH_REDIS_REST_TOKEN).
const crypto = require('crypto');

const DB_URL = process.env.KV_REST_API_URL || process.env.UPSTASH_REDIS_REST_URL;
const DB_TOKEN = process.env.KV_REST_API_TOKEN || process.env.UPSTASH_REDIS_REST_TOKEN;
const P = 'ix:';
const ALPH = 'abcdefghjkmnpqrstuvwxyz23456789';

async function R(...cmd) {
  const r = await fetch(DB_URL, {
    method: 'POST',
    headers: { Authorization: 'Bearer ' + DB_TOKEN, 'Content-Type': 'application/json' },
    body: JSON.stringify(cmd),
  });
  const j = await r.json();
  if (j.error) throw new Error(j.error);
  return j.result;
}

class HttpError extends Error { constructor(status, msg) { super(msg); this.status = status; } }
const send = (res, status, obj) => {
  res.statusCode = status;
  res.setHeader('Content-Type', 'application/json');
  res.setHeader('Cache-Control', 'no-store');
  res.end(JSON.stringify(obj));
};
async function readBody(req) {
  if (req.body && typeof req.body === 'object') return req.body;
  if (typeof req.body === 'string') { try { return JSON.parse(req.body); } catch (e) { return {}; } }
  let d = ''; for await (const c of req) d += c;
  try { return JSON.parse(d || '{}'); } catch (e) { return {}; }
}

const clean = (s, n) => String(s == null ? '' : s).trim().slice(0, n);
const hashPin = (salt, pin) => crypto.createHash('sha256').update(salt + ':' + pin).digest('hex');
const newCode = () => Array.from({ length: 6 }, () => ALPH[crypto.randomInt(ALPH.length)]).join('');
const cleanList = (l) => (Array.isArray(l) ? l : []).map((x) => clean(x, 300)).filter(Boolean).slice(0, 20);
const cleanForm = (f = {}) => ({ ev: clean(f.ev, 80), amt: clean(f.amt, 20), date: clean(f.date, 10), place: clean(f.place, 120), note: clean(f.note, 200) });

async function getState() { const s = await R('GET', P + 'state'); return s ? JSON.parse(s) : null; }
async function setState(s) { await R('SET', P + 'state', JSON.stringify(s)); }
async function getWishes() {
  const a = (await R('HGETALL', P + 'wishes')) || [];
  const o = {};
  if (Array.isArray(a)) for (let i = 0; i < a.length; i += 2) o[a[i]] = a[i + 1];
  else Object.assign(o, a);
  for (const k in o) { try { o[k] = JSON.parse(o[k]); } catch (e) { o[k] = []; } }
  return o;
}
async function getWish(name) { const v = await R('HGET', P + 'wishes', name); try { return v ? JSON.parse(v) : []; } catch (e) { return []; } }
async function setWish(name, list) {
  if (list.length) await R('HSET', P + 'wishes', name, JSON.stringify(list));
  else await R('HDEL', P + 'wishes', name);
}

// Límite de intentos fallidos por IP: 25 en 10 minutos.
function ipKey(req) { return P + 'fail:' + ((req.headers['x-forwarded-for'] || '').split(',')[0].trim() || 'x'); }
async function checkLimit(req) { if ((+(await R('GET', ipKey(req))) || 0) >= 25) throw new HttpError(429, 'Demasiados intentos. Espera 10 minutos.'); }
async function failed(req) { const k = ipKey(req); await R('INCR', k); await R('EXPIRE', k, 600); }

async function auth(req, pin) {
  const st = await getState();
  if (!st) throw new HttpError(404, 'Todavía no hay sorteo.');
  await checkLimit(req);
  if (hashPin(st.salt, String(pin || '')) !== st.adminHash) { await failed(req); throw new HttpError(403, 'Esa clave no es correcta.'); }
  return st;
}
async function findPair(req, code) {
  const st = await getState();
  if (!st) throw new HttpError(404, 'Todavía no hay sorteo.');
  await checkLimit(req);
  const c = String(code || '').toLowerCase();
  const p = st.pairs.find((x) => x.c === c);
  if (!p) { await failed(req); throw new HttpError(404, 'Ese código no existe. Revisa el link que te llegó.'); }
  return { st, p };
}

// Sorteo: generador criptográfico + Fisher–Yates; se descartan repartos inválidos,
// así todos los repartos válidos tienen la misma probabilidad.
function solve(people) {
  const idx = people.map((_, i) => i);
  for (let t = 0; t < 200000; t++) {
    const r = idx.slice();
    for (let i = r.length - 1; i > 0; i--) { const j = crypto.randomInt(i + 1); [r[i], r[j]] = [r[j], r[i]]; }
    if (r.every((x, i) => x !== i && people[x].h !== people[i].h)) return r;
  }
  return null;
}
function parseNames(text) {
  const lines = String(text || '').split('\n').map((l) => l.split(',').map((n) => n.trim().replace(/\s+/g, ' ').slice(0, 60)).filter(Boolean)).filter((l) => l.length);
  const people = []; lines.forEach((l, h) => l.forEach((n) => people.push({ n, h })));
  return { lines, people };
}

const actions = {
  async status() {
    if (!DB_URL || !DB_TOKEN) return { configured: false };
    const st = await getState();
    return { configured: true, hasDraw: !!st, ev: st ? st.form.ev : '' };
  },

  async papelito(req, b) {
    const { st, p } = await findPair(req, b.code);
    const [w, mw] = await Promise.all([getWish(p.r), getWish(p.g)]);
    const f = st.form;
    return { g: p.g, r: p.r, w, mw, e: f.ev, m: f.amt, f: f.date, l: f.place, o: f.note };
  },

  async myideas(req, b) {
    const { p } = await findPair(req, b.code);
    const list = cleanList(b.list);
    await setWish(p.g, list);
    return { mw: list };
  },

  async admin(req, b) {
    const st = await auth(req, b.pin);
    return { state: { form: st.form, names: st.names, pairs: st.pairs, sent: st.sent || {}, at: st.at }, wishes: await getWishes() };
  },

  async draw(req, b) {
    const pin = String(b.pin || '');
    if (!/^\d{4,6}$/.test(pin)) throw new HttpError(400, 'La clave de organizador debe ser de 4 a 6 números.');
    const old = await getState();
    if (old) await auth(req, pin);
    const { lines, people } = parseNames(b.names);
    if (people.length < 3) throw new HttpError(400, 'Necesitas al menos 3 personas.');
    if (people.length > 80) throw new HttpError(400, 'Son demasiadas personas (máximo 80).');
    const low = people.map((p) => p.n.toLowerCase());
    const dup = low.findIndex((n, i) => low.indexOf(n) !== i);
    if (dup > -1) throw new HttpError(400, `"${people[dup].n}" aparece dos veces. Ponle algo para distinguirlos, como "Juan (tío)" y "Juan (primo)".`);
    if (Math.max(...lines.map((l) => l.length)) > people.length / 2) throw new HttpError(400, 'Una casa tiene más de la mitad de las personas, así que no se puede repartir sin que alguien le regale a alguien de su casa.');
    const r = solve(people);
    if (!r) throw new HttpError(400, 'No encontré una combinación que respete las casas. Revisa la lista.');
    const used = new Set();
    const code = () => { let c; do { c = newCode(); } while (used.has(c)); used.add(c); return c; };
    const salt = crypto.randomBytes(12).toString('hex');
    const st = {
      salt, adminHash: hashPin(salt, pin), form: cleanForm(b.form), names: clean(b.names, 5000),
      pairs: people.map((p, i) => ({ g: p.n, r: people[r[i]].n, c: code() })), sent: {}, at: Date.now(),
    };
    await setState(st);
    const w = b.wishes || {};
    for (const p of people) if (w[p.n] !== undefined) await setWish(p.n, cleanList(w[p.n]));
    return actions.admin(req, { pin });
  },

  async update(req, b) {
    const st = await auth(req, b.pin);
    st.form = cleanForm(b.form);
    if (b.newPin) { if (!/^\d{4,6}$/.test(String(b.newPin))) throw new HttpError(400, 'La clave nueva debe ser de 4 a 6 números.'); st.adminHash = hashPin(st.salt, String(b.newPin)); }
    await setState(st);
    const w = b.wishes || {};
    for (const p of st.pairs) if (w[p.g] !== undefined) await setWish(p.g, cleanList(w[p.g]));
    return actions.admin(req, { pin: b.newPin || b.pin });
  },

  async sent(req, b) {
    const st = await auth(req, b.pin);
    st.sent = st.sent || {};
    st.sent[clean(b.name, 60)] = true;
    await setState(st);
    return { ok: true };
  },

  async wipe(req, b) {
    await auth(req, b.pin);
    await R('DEL', P + 'state');
    await R('DEL', P + 'wishes');
    return { ok: true };
  },
};

module.exports = async (req, res) => {
  try {
    if (req.method !== 'POST') return send(res, 405, { error: 'Usa POST.' });
    const b = await readBody(req);
    const fn = actions[b.action];
    if (!fn) return send(res, 400, { error: 'Acción desconocida.' });
    if (b.action !== 'status' && (!DB_URL || !DB_TOKEN)) return send(res, 500, { error: 'Falta conectar la base de datos (Vercel → Storage → Upstash).' });
    send(res, 200, await fn(req, b));
  } catch (e) {
    send(res, e.status || 500, { error: e.status ? e.message : 'Algo falló en el servidor. Inténtalo otra vez.' });
    if (!e.status) console.error(e);
  }
};
