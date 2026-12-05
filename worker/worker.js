// Shelf sync + Gemini "add a book" agent. Secrets: GEMINI_KEY, EDIT_PASSWORD. KV binding: SHELF.
const SHELVES = ['read', 'rec', 'reading'];
const MOTIFS = ['sun', 'waves', 'mountain', 'rings', 'stripes', 'moon', 'tree', 'grid'];

const SYSTEM = `You catalogue real, published books for a personal bookshelf website.
The user may name one book or several (separated by commas, semicolons, "and" or new lines). Return one entry in "books" per requested book, in the order given, at most 8.
For each, identify the real book and return accurate facts. If you cannot confidently identify one, set found=false for that entry, put the user's words in title and leave the other fields empty.
Rules:
- title: the official English title. author: primary author(s) as printed.
- year: first publication year. genre: one or two words (e.g. "Memoir", "Self-help", "Literary fiction").
- pages: typical print page count (integer).
- synopsis: one sentence, at most 170 characters, no spoilers, in the calm tone of a museum caption.
- credit: one sentence naming author and any co-author or origin (e.g. based on a lecture).
- japanese: the title of the published Japanese edition if one exists, otherwise a natural short Japanese translation (kanji/kana).
- romaji: that Japanese title in Hepburn romaji, UPPERCASE.
- link: an official https URL strongly associated with the book (author talk on YouTube or the publisher/author page) only if you are certain it exists, otherwise "".
- accent and accent2: two hex colours that evoke the book's real cover, legible on cream paper (#E6DBC4); accent darker.
- motif: the simple shape that best evokes the book.`;

const BOOK = {
  type: 'OBJECT',
  properties: {
    found: { type: 'BOOLEAN' }, title: { type: 'STRING' }, author: { type: 'STRING' },
    year: { type: 'INTEGER' }, genre: { type: 'STRING' }, pages: { type: 'INTEGER' },
    synopsis: { type: 'STRING' }, credit: { type: 'STRING' }, japanese: { type: 'STRING' },
    romaji: { type: 'STRING' }, link: { type: 'STRING' },
    accent: { type: 'STRING' }, accent2: { type: 'STRING' }, motif: { type: 'STRING', enum: MOTIFS },
  },
  required: ['found', 'title', 'author', 'year', 'genre', 'pages', 'synopsis', 'credit', 'japanese', 'romaji', 'link', 'accent', 'accent2', 'motif'],
};
const SCHEMA = { type: 'OBJECT', properties: { books: { type: 'ARRAY', items: BOOK } }, required: ['books'] };

// AI Studio free tier: 5 requests/minute, 20/day (resets at midnight Pacific). We stay under it ourselves.
const RPM = 5, RPD = 20;
const pacificDay = () => new Date().toLocaleDateString('en-CA', { timeZone: 'America/Los_Angeles' });
async function quota(env) {
  const q = (await env.SHELF.get('quota', 'json')) || {};
  const day = pacificDay(), now = Date.now();
  return { day, used: q.day === day ? q.used || 0 : 0, recent: (q.recent || []).filter(t => now - t < 60000) };
}
const quotaInfo = q => ({ left: Math.max(0, RPD - q.used), limit: RPD, waitSec: q.recent.length >= RPM ? Math.ceil((60000 - (Date.now() - q.recent[0])) / 1000) : 0 });

const str = (v, n) => String(v ?? '').replace(/[\u0000-\u001f<>]/g, ' ').replace(/\s+/g, ' ').trim().slice(0, n);
const hex = (v, d) => /^#[0-9a-f]{6}$/i.test(String(v).trim()) ? String(v).trim() : d;

async function loadState(env) {
  return (await env.SHELF.get('state', 'json')) || { assign: {}, books: [], v: 0 };
}
async function saveState(env, s) { s.v = (s.v || 0) + 1; await env.SHELF.put('state', JSON.stringify(s)); return s; }

function authed(req, env) {
  const got = (req.headers.get('authorization') || '').replace(/^Bearer /, '');
  const want = env.EDIT_PASSWORD || '';
  if (!want || got.length !== want.length) return false;
  let diff = 0; for (let i = 0; i < want.length; i++) diff |= got.charCodeAt(i) ^ want.charCodeAt(i);
  return diff === 0;
}

async function askGemini(env, query) {
  const model = env.GEMINI_MODEL || 'gemini-4-hydrogen';
  const r = await fetch(`${env.GEMINI_BASE || "https://generativelanguage.googleapis.com"}/v1beta/models/${model}:generateContent`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'x-goog-api-key': env.GEMINI_KEY },
    body: JSON.stringify({
      systemInstruction: { parts: [{ text: SYSTEM }] },
      contents: [{ role: 'user', parts: [{ text: query }] }],
      generationConfig: { responseMimeType: 'application/json', responseSchema: SCHEMA, temperature: 0.3 },
    }),
  });
  if (r.status === 429) throw new Error('Gemini’s rate limit was reached. Try again in a minute, or tomorrow if today’s requests are used up.');
  if (!r.ok) throw new Error(`Gemini ${r.status}: ${(await r.text()).slice(0, 200)}`);
  const j = await r.json();
  const text = j.candidates?.[0]?.content?.parts?.map(p => p.text || '').join('') || '';
  return JSON.parse(text);
}

function toBook(g, books) {
  const t = str(g.title, 80), au = str(g.author, 80);
  const base = (t.toLowerCase().normalize('NFKD').replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '') || 'book').slice(0, 32);
  let id = 'g-' + base, n = 2; while (books.some(b => b.id === id)) id = `g-${base}-${n++}`;
  let url = str(g.link, 300); try { if (new URL(url).protocol !== 'https:') url = ''; } catch { url = ''; }
  const yt = /youtu\.?be/.test(url);
  const y = Number.isInteger(g.year) && g.year > 0 && g.year < 2100 ? g.year : new Date().getFullYear();
  const pages = Number.isInteger(g.pages) && g.pages > 0 && g.pages < 10000 ? g.pages : 0;
  return {
    id, t, au, by: 'A book by ' + au, y, g: str(g.genre, 24) || 'Book', len: pages ? pages + ' pages' : '',
    syn: str(g.synopsis, 220), cr: str(g.credit, 220) || `Written by ${au}.`,
    kj: str(g.japanese, 24), ro: str(g.romaji, 40).toUpperCase(), url,
    cta: url ? (yt ? 'Watch the talk / 講演を見る' : 'Read more / 詳しく見る') : '',
    pal: [hex(g.accent, '#1F3FB0'), hex(g.accent2, '#C8432B')],
    motif: MOTIFS.includes(g.motif) ? g.motif : 'sun',
  };
}

export default {
  async fetch(req, env) {
    const origin = req.headers.get('origin') || '';
    const allowed = (env.ALLOWED_ORIGINS || '').split(',').map(s => s.trim());
    const cors = {
      'access-control-allow-origin': allowed.includes(origin) ? origin : allowed[0] || '*',
      'access-control-allow-methods': 'GET,POST,PUT,DELETE,OPTIONS',
      'access-control-allow-headers': 'content-type,authorization',
      'access-control-max-age': '86400', vary: 'origin',
    };
    const json = (o, status = 200) => new Response(JSON.stringify(o), { status, headers: { ...cors, 'content-type': 'application/json', 'cache-control': 'no-store' } });
    if (req.method === 'OPTIONS') return new Response(null, { headers: cors });

    const { pathname } = new URL(req.url);
    try {
      if (req.method === 'GET' && pathname === '/state') return json(await loadState(env));
      if (req.method === 'GET' && pathname === '/quota') return json(quotaInfo(await quota(env)));
      if (!authed(req, env)) return json({ error: 'Wrong password' }, 401);
      if (req.method === 'POST' && pathname === '/auth') return json({ ok: true });

      const body = req.method === 'DELETE' ? {} : await req.json().catch(() => ({}));
      const s = await loadState(env);

      if (req.method === 'PUT' && pathname === '/assign') {
        if (body.all && typeof body.all === 'object') {
          for (const [k, v] of Object.entries(body.all)) if (/^[\w-]{1,64}$/.test(k) && SHELVES.includes(v)) s.assign[k] = v;
          return json(await saveState(env, s));
        }
        const id = str(body.id, 64);
        if (!id || !SHELVES.includes(body.to)) return json({ error: 'Bad move' }, 400);
        s.assign[id] = body.to;
        return json(await saveState(env, s));
      }
      if (req.method === 'POST' && pathname === '/books') {
        const query = str(body.query, 600), shelf = SHELVES.includes(body.shelf) ? body.shelf : 'reading';
        if (!query) return json({ error: 'Type a book title' }, 400);
        if (s.books.length >= 300) return json({ error: 'Shelf is full' }, 400);
        const q = await quota(env), info = quotaInfo(q);
        if (!info.left) return json({ error: `All ${RPD} Gemini requests for today are used. They reset at midnight Pacific time.`, quota: info }, 429);
        if (info.waitSec) return json({ error: `Gemini allows ${RPM} requests a minute. Try again in ${info.waitSec}s.`, quota: info }, 429);
        q.used++; q.recent.push(Date.now());
        await env.SHELF.put('quota', JSON.stringify(q));   // count before calling, so failed calls are counted too
        const g = await askGemini(env, query);
        const added = [], skipped = [];
        for (const e of (Array.isArray(g.books) ? g.books : []).slice(0, 8)) {
          if (!e.found || !str(e.author, 80)) { skipped.push(`${str(e.title, 80) || 'one title'} (not found)`); continue; }
          const book = toBook(e, s.books);
          if (s.books.some(b => b.t.toLowerCase() === book.t.toLowerCase() && b.au.toLowerCase() === book.au.toLowerCase())) { skipped.push(`${book.t} (already on the shelf)`); continue; }
          s.books.push(book); s.assign[book.id] = shelf; added.push(book);
        }
        const out = { added, skipped, quota: quotaInfo(q) };
        if (!added.length) return json({ ...out, error: skipped.length ? 'Nothing added: ' + skipped.join(', ') + '. Try adding the author.' : 'Gemini returned no books.' }, 404);
        return json({ ...out, state: await saveState(env, s) });
      }
      const del = pathname.match(/^\/books\/([\w-]{1,64})$/);
      if (req.method === 'DELETE' && del) {
        s.books = s.books.filter(b => b.id !== del[1]); delete s.assign[del[1]];
        return json(await saveState(env, s));
      }
      return json({ error: 'Not found' }, 404);
    } catch (e) {
      return json({ error: String(e.message || e).slice(0, 300) }, 500);
    }
  },
};
