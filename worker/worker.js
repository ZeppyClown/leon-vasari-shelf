// Shelf sync + Gemini "add a book" agent. Secrets: GEMINI_KEY, EDIT_PASSWORD. KV binding: SHELF.
const SHELVES = ['read', 'rec', 'reading'];
const MOTIFS = ['sun', 'waves', 'mountain', 'rings', 'stripes', 'moon', 'tree', 'grid'];

const SYSTEM = `You catalogue real, published books for a personal bookshelf website.
The user may name one book or several (separated by commas, semicolons, "and" or new lines). Return one entry in "books" per requested book, in the order given, at most 8.
For each, identify the real book and return accurate facts. Use Google Search to confirm details, especially for recent books. If you still cannot identify one, set found=false for that entry, put the user's words in title and leave the other fields empty.
Rules:
- title: the official English title. author: primary author(s) as printed.
- year: first publication year. genre: one or two words (e.g. "Memoir", "Self-help", "Literary fiction").
- pages: typical print page count (integer).
- synopsis: one sentence, at most 170 characters, no spoilers, in the calm tone of a museum caption.
- credit: one sentence naming author and any co-author or origin (e.g. based on a lecture).
- link: an official https URL strongly associated with the book (author talk on YouTube or the publisher/author page) only if you are certain it exists, otherwise "".
- accent and accent2: two hex colours that evoke the book's real cover, legible on cream paper (#E6DBC4); accent darker.
- motif: the simple shape that best evokes the book.`;

const BOOK = {
  type: 'OBJECT',
  properties: {
    found: { type: 'BOOLEAN' }, title: { type: 'STRING' }, author: { type: 'STRING' },
    year: { type: 'INTEGER' }, genre: { type: 'STRING' }, pages: { type: 'INTEGER' },
    synopsis: { type: 'STRING' }, credit: { type: 'STRING' }, link: { type: 'STRING' },
    accent: { type: 'STRING' }, accent2: { type: 'STRING' }, motif: { type: 'STRING', enum: MOTIFS },
  },
  required: ['found', 'title', 'author', 'year', 'genre', 'pages', 'synopsis', 'credit', 'link', 'accent', 'accent2', 'motif'],
};
const SCHEMA = { type: 'OBJECT', properties: { books: { type: 'ARRAY', items: BOOK } }, required: ['books'] };

// Gemini 4 Hydrogen limits: 1,000 requests/minute, 10,000/day (resets at midnight Pacific). We stay under them ourselves.
const RPM = 1000, RPD = 10000;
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

const same = (a, b) => { if (!b || a.length !== b.length) return false; let d = 0; for (let i = 0; i < b.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i); return d === 0; };
// Bearer is either the shelf password or a session token issued after a Face ID / passkey sign-in.
async function authed(req, env) {
  const got = (req.headers.get('authorization') || '').replace(/^Bearer /, '');
  if (same(got, env.EDIT_PASSWORD || '')) return true;
  return /^s_[\w-]{43}$/.test(got) && !!(await env.SHELF.get('sess:' + got));
}

/* --- passkeys (WebAuthn) --- */
const b64u = buf => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const unb64u = s => Uint8Array.from(atob(String(s).replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - String(s).length % 4) % 4)), c => c.charCodeAt(0));
const rand = n => b64u(crypto.getRandomValues(new Uint8Array(n)));
const sha256 = async d => new Uint8Array(await crypto.subtle.digest('SHA-256', typeof d === 'string' ? new TextEncoder().encode(d) : d));
async function newChallenge(env, kind) { const c = rand(32); await env.SHELF.put('ch:' + c, kind, { expirationTtl: 300 }); return c; }
async function takeChallenge(env, c, kind) {
  if (!/^[\w-]{43}$/.test(String(c)) || (await env.SHELF.get('ch:' + c)) !== kind) return false;
  await env.SHELF.delete('ch:' + c); return true;
}
function checkClient(clientDataB64, challenge, type, allowed) {
  const cd = JSON.parse(new TextDecoder().decode(unb64u(clientDataB64)));
  if (cd.type !== type || cd.challenge !== challenge || !allowed.includes(cd.origin)) throw new Error('Passkey check failed');
  return new URL(cd.origin).hostname;
}
function derToRaw(der) { // ECDSA DER signature -> r||s (64 bytes) for WebCrypto
  let i = 2; const fix = x => { while (x.length > 32 && x[0] === 0) x = x.slice(1); const o = new Uint8Array(32); o.set(x, 32 - x.length); return o; };
  const rl = der[i + 1], r = der.slice(i + 2, i + 2 + rl); i += 2 + rl;
  const sl = der[i + 1], s = der.slice(i + 2, i + 2 + sl);
  const out = new Uint8Array(64); out.set(fix(r)); out.set(fix(s), 32); return out;
}
async function verifyLogin(env, body, allowed) {
  if (!(await takeChallenge(env, body.challenge, 'get'))) throw new Error('Face ID request expired, try again');
  const rpId = checkClient(body.clientDataJSON, body.challenge, 'webauthn.get', allowed);
  const keys = (await env.SHELF.get('passkeys', 'json')) || [];
  const k = keys.find(x => x.id === body.id); if (!k) throw new Error('This passkey is not registered for the shelf');
  const auth = unb64u(body.authenticatorData), rpHash = await sha256(rpId);
  if (auth.length < 37 || rpHash.some((b, j) => b !== auth[j]) || !(auth[32] & 1) || !(auth[32] & 4)) throw new Error('Passkey check failed');
  const data = new Uint8Array([...auth, ...(await sha256(unb64u(body.clientDataJSON)))]);
  const ec = k.alg === -7, algo = ec ? { name: 'ECDSA', namedCurve: 'P-256' } : { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' };
  const key = await crypto.subtle.importKey('spki', unb64u(k.pk), algo, false, ['verify']);
  const sig = unb64u(body.signature);
  const ok = await crypto.subtle.verify(ec ? { name: 'ECDSA', hash: 'SHA-256' } : algo, key, ec ? derToRaw(sig) : sig, data);
  if (!ok) throw new Error('Passkey signature did not match');
}

// Google Search grounding lets Gemini find books newer than its training data; plain call is the fallback.
async function askGemini(env, query, search = true) {
  const model = env.GEMINI_MODEL || 'gemini-4-hydrogen';
  const r = await fetch(`${env.GEMINI_BASE || "https://generativelanguage.googleapis.com"}/v1beta/models/${model}:generateContent`, {
    method: 'POST', signal: AbortSignal.timeout(40000),
    headers: { 'content-type': 'application/json', 'x-goog-api-key': env.GEMINI_KEY },
    body: JSON.stringify({
      systemInstruction: { parts: [{ text: SYSTEM }] },
      contents: [{ role: 'user', parts: [{ text: query }] }],
      ...(search ? { tools: [{ google_search: {} }] } : {}),
      generationConfig: { responseMimeType: 'application/json', responseSchema: SCHEMA, temperature: 0.3 },
    }),
  });
  if (search && r.status >= 400 && r.status !== 429) return askGemini(env, query, false);
  if (r.status === 429) throw new Error('Gemini’s rate limit was reached. Try again in a minute, or tomorrow if today’s requests are used up.');
  if (!r.ok) throw new Error(`Gemini ${r.status}: ${(await r.text()).slice(0, 200)}`);
  const j = await r.json();
  const text = j.candidates?.[0]?.content?.parts?.map(p => p.text || '').join('') || '';
  try { return JSON.parse(text); } catch { throw new Error('Gemini sent back something unreadable. Please try again.'); }
}

/* --- book catalogues: Google Books + Open Library verify facts and supply real covers --- */
const norm = v => String(v || '').toLowerCase().normalize('NFKD').replace(/[^a-z0-9 ]/g, ' ').replace(/\s+/g, ' ').trim();
const mainTitle = t => String(t || '').split(/:\s| — | - /)[0];
const surname = a => norm(String(a || '').split(/,|&| and /)[0]).split(' ').pop();
const sameTitle = (a, b) => { const x = norm(mainTitle(a)), y = norm(mainTitle(b)); return !!x && !!y && (x === y || x.startsWith(y + ' ') || y.startsWith(x + ' ')); };
const IMG_HOSTS = ['covers.openlibrary.org', 'books.google.com', 'books.googleusercontent.com'];
const safeImg = u => { try { const x = new URL(String(u).replace(/^http:/, 'https:')); return x.protocol === 'https:' && IMG_HOSTS.includes(x.hostname) ? x.href : ''; } catch { return ''; } };
async function getJSON(url) {
  const r = await fetch(url, { signal: AbortSignal.timeout(8000), headers: { 'user-agent': 'leon-vasari-shelf/1.0 (personal bookshelf)' } });
  if (!r.ok) throw new Error('catalogue ' + r.status); return r.json();
}
async function openLibrary(t, au) {
  const j = await getJSON(`https://openlibrary.org/search.json?title=${encodeURIComponent(mainTitle(t))}&author=${encodeURIComponent(surname(au))}&limit=8&fields=key,title,author_name,first_publish_year,number_of_pages_median,isbn,cover_i,publisher`);
  const d = (j.docs || []).find(d => sameTitle(d.title, t) && (d.author_name || []).some(n => surname(n) === surname(au)));
  if (!d) return null;
  return { year: d.first_publish_year, pages: d.number_of_pages_median, publisher: d.publisher?.[0], isbn: d.isbn?.find(i => i.length === 13) || d.isbn?.[0],
    img: d.cover_i ? `https://covers.openlibrary.org/b/id/${d.cover_i}-L.jpg` : '', url: d.key ? 'https://openlibrary.org' + d.key : '' };
}
async function googleBooks(t, au, env) {
  const q = `intitle:${mainTitle(t)} inauthor:${surname(au)}`;
  const j = await getJSON(`https://www.googleapis.com/books/v1/volumes?q=${encodeURIComponent(q)}&maxResults=8&printType=books${env.BOOKS_KEY ? '&key=' + env.BOOKS_KEY : ''}`);
  const v = (j.items || []).map(i => i.volumeInfo || {}).find(v => sameTitle(v.title, t) && (v.authors || []).some(n => surname(n) === surname(au)));
  if (!v) return null;
  const il = v.imageLinks || {};
  return { year: parseInt(v.publishedDate), pages: v.pageCount, publisher: v.publisher, isbn: (v.industryIdentifiers || []).find(i => i.type === 'ISBN_13')?.identifier,
    img: (il.thumbnail || il.smallThumbnail || '').replace('&edge=curl', ''), url: v.infoLink || '' };
}
// Returns the Gemini entry with catalogue facts taking priority.
async function enrich(e, env) {
  const [gb, ol] = await Promise.all([googleBooks(e.title, e.author, env).catch(() => null), openLibrary(e.title, e.author).catch(() => null)]);
  if (!gb && !ol) return e;
  const years = [ol?.year, gb?.year].filter(y => Number.isInteger(y) && y > 0 && y < 2100);
  const pages = [gb?.pages, ol?.pages].find(p => Number.isInteger(p) && p > 0 && p < 10000);
  return { ...e, year: years.length ? Math.min(...years) : e.year, pages: pages || e.pages,     // earliest year = first publication
    link: e.link || gb?.url || ol?.url || '', _pub: gb?.publisher || ol?.publisher, _isbn: gb?.isbn || ol?.isbn,
    _img: safeImg(ol?.img) || safeImg(gb?.img), _src: [gb && 'Google Books', ol && 'Open Library'].filter(Boolean) };
}
const catFields = e => ({ pub: str(e._pub, 80), isbn: str(e._isbn, 20).replace(/[^0-9X]/gi, ''), img: safeImg(e._img), src: Array.isArray(e._src) ? e._src : [] });

function toBook(g, books) {
  const t = str(g.title, 160), au = str(g.author, 80);
  const base = (t.toLowerCase().normalize('NFKD').replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '') || 'book').slice(0, 32);
  let id = 'g-' + base, n = 2; while (books.some(b => b.id === id)) id = `g-${base}-${n++}`;
  let url = str(g.link, 300); try { if (new URL(url).protocol !== 'https:') url = ''; } catch { url = ''; }
  const yt = /youtu\.?be/.test(url);
  const y = Number.isInteger(g.year) && g.year > 0 && g.year < 2100 ? g.year : new Date().getFullYear();
  const pages = Number.isInteger(g.pages) && g.pages > 0 && g.pages < 10000 ? g.pages : 0;
  return {
    id, t, au, by: 'A book by ' + au, y, g: str(g.genre, 24) || 'Book', len: pages ? pages + ' pages' : '',
    syn: str(g.synopsis, 220), cr: str(g.credit, 220) || `Written by ${au}.`,
    url,
    cta: url ? (yt ? 'Watch the talk' : 'Read more') : '',
    pal: [hex(g.accent, '#1F3FB0'), hex(g.accent2, '#C8432B')],
    motif: MOTIFS.includes(g.motif) ? g.motif : 'sun',
    ...catFields(g),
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
      if (req.method === 'POST' && pathname === '/pk/options') return json({ challenge: await newChallenge(env, 'get') });
      if (req.method === 'POST' && pathname === '/pk/login') {
        const b = await req.json().catch(() => ({}));
        try { await verifyLogin(env, b, allowed); } catch (e) { return json({ error: e.message }, 401); }
        const token = 's_' + rand(32);
        await env.SHELF.put('sess:' + token, '1', { expirationTtl: 400 * 86400 });
        return json({ token });
      }
      if (!(await authed(req, env))) return json({ error: 'Wrong password, or your sign-in expired. Unlock again.' }, 401);
      if (req.method === 'POST' && pathname === '/pk/reg-options') return json({ challenge: await newChallenge(env, 'create'), userId: rand(16) });
      if (req.method === 'POST' && pathname === '/pk/register') {
        const b = await req.json().catch(() => ({}));
        if (!(await takeChallenge(env, b.challenge, 'create'))) return json({ error: 'Setup expired, try again' }, 400);
        try { checkClient(b.clientDataJSON, b.challenge, 'webauthn.create', allowed); } catch (e) { return json({ error: e.message }, 400); }
        if (![-7, -257].includes(b.alg) || !/^[\w-]{16,400}$/.test(String(b.id)) || !b.publicKey) return json({ error: 'Unsupported passkey' }, 400);
        const keys = (await env.SHELF.get('passkeys', 'json')) || [];
        if (keys.length >= 20) return json({ error: 'Too many passkeys' }, 400);
        keys.push({ id: b.id, pk: str(b.publicKey, 1200).replace(/\s/g, ''), alg: b.alg, at: Date.now() });
        await env.SHELF.put('passkeys', JSON.stringify(keys));
        return json({ ok: true });
      }
      if (req.method === 'POST' && pathname === '/auth') return json({ ok: true });

      const body = req.method === 'DELETE' ? {} : await req.json().catch(() => ({}));
      const s = await loadState(env);

      if (req.method === 'PUT' && pathname === '/assign') {
        if (body.all && typeof body.all === 'object') {
          for (const [k, v] of Object.entries(body.all).slice(0, 400)) if (/^[\w-]{1,64}$/.test(k) && SHELVES.includes(v)) s.assign[k] = v;
          return json(await saveState(env, s));
        }
        const id = str(body.id, 64);
        if (!/^[\w-]{1,64}$/.test(id) || !SHELVES.includes(body.to)) return json({ error: 'Bad move' }, 400);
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
        let g;
        try { g = await askGemini(env, query); }
        catch (e) { return json({ error: e.name === 'TimeoutError' ? 'Gemini took too long to answer. Please try again.' : e.message, quota: quotaInfo(q) }, 502); }
        const entries = await Promise.all((Array.isArray(g.books) ? g.books : []).slice(0, 8)
          .map(e => e && e.found && str(e.author, 80) ? enrich(e, env) : e));
        Object.assign(s, await loadState(env));   // re-read: moves made while Gemini was thinking must not be lost
        const added = [], skipped = [];
        for (const e of entries) {
          if (!e.found || !str(e.author, 80)) { skipped.push(`${str(e.title, 160) || 'one title'} (not found)`); continue; }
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
        const id = del[1];
        if (id.startsWith('g-')) {
          if (!s.books.some(b => b.id === id)) return json({ error: 'That book is already gone' }, 404);
          s.books = s.books.filter(b => b.id !== id); delete s.assign[id];
        } else {                                   // built-in books can't be deleted, only hidden (restorable)
          s.hidden = s.hidden || [];
          if (s.hidden.includes(id)) return json({ error: 'That book is already gone' }, 404);
          if (s.hidden.length >= 100) return json({ error: 'Too many removed books' }, 400);
          s.hidden.push(id);
        }
        if (s.notes) delete s.notes[id];
        return json(await saveState(env, s));
      }
      if (req.method === 'POST' && pathname === '/enrich') {          // backfill catalogue data for books added earlier
        const todo = s.books.filter(b => !b.src).slice(0, 25);
        const done = await Promise.all(todo.map(async b => {
          const e = await enrich({ title: b.t, author: b.au, year: b.y, pages: parseInt(b.len) || 0, link: b.url }, env);
          if (!e._src) return [b.id, { src: [] }];
          let url = str(e.link, 300); try { if (new URL(url).protocol !== 'https:') url = ''; } catch { url = ''; }
          return [b.id, { y: e.year, len: e.pages ? e.pages + ' pages' : b.len, url, cta: b.cta || (url ? 'Read more' : ''), ...catFields(e) }];
        }));
        Object.assign(s, await loadState(env));
        for (const [id, u] of done) { const b = s.books.find(x => x.id === id); if (b) Object.assign(b, u); }
        return json({ updated: done.filter(([, u]) => u.src.length).length, of: todo.length, state: await saveState(env, s) });
      }
      if (req.method === 'POST' && pathname === '/restore') {
        s.hidden = []; return json(await saveState(env, s));
      }
      if (req.method === 'PUT' && pathname === '/notes') {
        const id = str(body.id, 64);
        if (!/^[\w-]{1,64}$/.test(id)) return json({ error: 'Bad book' }, 400);
        s.notes = s.notes || {};
        if (!body.note) delete s.notes[id];
        else {
          if (Object.keys(s.notes).length >= 400 && !s.notes[id]) return json({ error: 'Too many reviews' }, 400);
          const n = body.note, r = Number.isInteger(n.r) && n.r >= 0 && n.r <= 5 ? n.r : 0;
          const long = (v, max) => String(v ?? '').replace(/\u0000/g, '').replace(/\r\n?/g, '\n').trim().slice(0, max);
          s.notes[id] = { r, d: /^\d{4}-\d{2}-\d{2}$/.test(n.d) ? n.d : '', take: str(n.take, 160), thoughts: long(n.thoughts, 3000), quote: long(n.quote, 500), at: Date.now() };
        }
        return json(await saveState(env, s));
      }
      return json({ error: 'Not found' }, 404);
    } catch (e) {
      return json({ error: String(e.message || e).slice(0, 300) }, 500);
    }
  },
};
