'use strict';

/**
 * Single sign-on (OpenID Connect) for hosted sites.
 *
 * One small "sign-in page" server (the hub, default port 4100) talks to the identity
 * provider — Google, Microsoft Entra ID, Okta, Auth0, Keycloak… — so only one redirect
 * address has to be registered with the provider, and signing in once covers every site.
 *
 *   visitor ─▶ site :3001 ──no session──▶ hub /login ──▶ provider ──▶ hub /callback
 *                 ▲                                                      │
 *                 └──── /.roweb/sso/finish?ticket=… (one-time, 60 s) ◀───┘
 *
 * Sessions are HMAC-signed cookies (key in data/sso-secret.key). Each carries a session id
 * so "sign out" ends it on every site at once. Who may enter is checked against the site's
 * current allow list on every request, so removing someone takes effect immediately.
 */

const http   = require('http');
const https  = require('https');
const crypto = require('crypto');
const fs     = require('fs');
const path   = require('path');

const DATA_DIR       = path.join(__dirname, '..', 'data');
const KEY_PATH       = path.join(DATA_DIR, 'sso-secret.key');
const REVOKED_PATH   = path.join(DATA_DIR, 'sso-revoked.json');
const SITE_PREFIX    = '/.roweb/sso/';
const HUB_COOKIE     = 'roweb_hub';
const BROWSER_COOKIE = 'roweb_hub_browser';
const LOGIN_MS       = 10 * 60 * 1000;  // time allowed to finish signing in at the provider
const TICKET_MS      = 60 * 1000;
const MAX_PENDING    = 5_000;
const MAX_TICKETS    = 5_000;
const DEFAULTS       = { port: 4100, loginSubdomain: 'login', sessionHours: 12 };
const HOST_RE        = /^[a-z0-9.-]+(?::\d{1,5})?$/;
const EMAIL_RE       = /^[^\s@]+@[a-z0-9.-]+\.[a-z]{2,}$/;
const DOMAIN_RE      = /^@[a-z0-9.-]+\.[a-z]{2,}$/;

// Signature algorithms accepted on ID tokens. Never "none" or HMAC (HS*).
const ALGS = {
  RS256: { kty: 'RSA', hash: 'sha256', opts: k => k },
  RS384: { kty: 'RSA', hash: 'sha384', opts: k => k },
  RS512: { kty: 'RSA', hash: 'sha512', opts: k => k },
  PS256: { kty: 'RSA', hash: 'sha256', opts: k => ({ key: k, padding: crypto.constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 }) },
  ES256: { kty: 'EC',  hash: 'sha256', opts: k => ({ key: k, dsaEncoding: 'ieee-p1363' }) },
  ES384: { kty: 'EC',  hash: 'sha384', opts: k => ({ key: k, dsaEncoding: 'ieee-p1363' }) },
};

// ── Allow lists ───────────────────────────────────────────────────────────────

// Returns the cleaned list, or an error string
function normalizeAllow(list) {
  if (!Array.isArray(list)) return 'Who can sign in must be a list.';
  const out = [];
  for (const raw of list) {
    const entry = String(raw || '').trim().toLowerCase();
    if (!entry) continue;
    if (entry !== '*' && !EMAIL_RE.test(entry) && !DOMAIN_RE.test(entry)) {
      return `"${entry}" isn't an email address, an @domain or *.`;
    }
    if (!out.includes(entry)) out.push(entry);
  }
  if (out.length === 0) return 'List at least one email address or @domain that may sign in.';
  return out;
}

function isAllowed(site, email) {
  const list = (site.sso && site.sso.allow) || [];
  email = String(email || '').toLowerCase();
  const domain = email.slice(email.lastIndexOf('@'));
  return list.some(e => e === '*' || e === email || (e.startsWith('@') && e === domain));
}

// ── Helpers ───────────────────────────────────────────────────────────────────

const rand = (n = 24) => crypto.randomBytes(n).toString('base64url');

function escapeHtml(s) {
  return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

function splitUrl(u) {
  const s = String(u || '/');
  const i = s.indexOf('?');
  return i === -1 ? [s, new URLSearchParams()] : [s.slice(0, i), new URLSearchParams(s.slice(i + 1))];
}

// Only same-site paths: "/x", never "//evil.com" or "/\evil.com"
function safeReturn(p) {
  const s = String(p || '');
  if (!s.startsWith('/') || s.startsWith('//') || s.startsWith('/\\') || s.length > 2000 || /[\x00-\x1f\\]/.test(s)) return '/';
  if (s.startsWith(SITE_PREFIX)) return '/';
  return s;
}

function parseCookies(req) {
  const out = Object.create(null);
  for (const part of String(req.headers.cookie || '').split(';')) {
    const i = part.indexOf('=');
    if (i === -1) continue;
    const k = part.slice(0, i).trim();
    if (!(k in out)) out[k] = part.slice(i + 1).trim();
  }
  return out;
}

function cookie(name, value, maxAgeSec, secure) {
  return `${name}=${value}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${Math.max(0, Math.floor(maxAgeSec))}${secure ? '; Secure' : ''}`;
}

function isLoopback(req) {
  const ip = req.socket.remoteAddress;
  return ip === '127.0.0.1' || ip === '::1' || ip === '::ffff:127.0.0.1';
}

// The address the visitor's browser is on. Tunnelled requests come from the local tunnel
// client, which passes the public host in X-Forwarded-Host (set by the tunnel server).
function viewOrigin(req) {
  const fwd = String(req.headers['x-forwarded-host'] || '').toLowerCase();
  if (isLoopback(req) && fwd) return HOST_RE.test(fwd) ? `https://${fwd}` : null;
  const host = String(req.headers.host || '').toLowerCase();
  return HOST_RE.test(host) ? `http://${host}` : null;
}

// Plain HTTP is only acceptable for a provider running on this machine (testing)
function secureUrl(u) {
  return u.protocol === 'https:' || (u.protocol === 'http:' && (u.hostname === 'localhost' || u.hostname === '127.0.0.1'));
}

function fetchJson(url, { method = 'GET', headers = {}, body } = {}) {
  return new Promise((resolve, reject) => {
    let u;
    try { u = new URL(url); } catch { return reject(new Error(`"${url}" is not a valid address.`)); }
    if (!secureUrl(u)) return reject(new Error(`Refusing to contact ${u.origin} without HTTPS.`));
    const mod = u.protocol === 'https:' ? https : http;
    const req = mod.request(u, {
      method,
      timeout: 10_000,
      headers: {
        Accept: 'application/json',
        'User-Agent': 'RoWeb-SSO',
        ...headers,
        ...(body !== undefined ? { 'Content-Length': Buffer.byteLength(body) } : {}),
      },
    }, res => {
      const chunks = [];
      let size = 0;
      res.on('data', ch => {
        size += ch.length;
        if (size > 1_000_000) req.destroy(new Error(`${u.host} sent too much data.`));
        else chunks.push(ch);
      });
      res.on('end', () => {
        let data;
        try { data = JSON.parse(Buffer.concat(chunks).toString('utf8')); } catch {
          return reject(new Error(`${u.host} answered with something other than JSON (HTTP ${res.statusCode}).`));
        }
        if (res.statusCode >= 400) {
          return reject(new Error(String(data.error_description || data.error || `HTTP ${res.statusCode} from ${u.host}`).slice(0, 300)));
        }
        resolve(data);
      });
    });
    req.on('timeout', () => req.destroy(new Error(`${u.host} did not answer in time.`)));
    req.on('error', reject);
    if (body !== undefined) req.write(body);
    req.end();
  });
}

// ── Pages ─────────────────────────────────────────────────────────────────────

// actions: [{ href, label, primary?, post? }] — all text is escaped here
function renderPage(title, message, actions = []) {
  const buttons = actions.map(a => a.post
    ? `<form method="post" action="${escapeHtml(a.href)}"><button class="${a.primary ? 'primary' : ''}">${escapeHtml(a.label)}</button></form>`
    : `<a class="btn${a.primary ? ' primary' : ''}" href="${escapeHtml(a.href)}">${escapeHtml(a.label)}</a>`).join('');
  return `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>${escapeHtml(title)}</title>
<style>
  body{margin:0;min-height:100vh;display:grid;place-items:center;padding:16px;box-sizing:border-box;
    font:16px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif;color:#1f2430;
    background:linear-gradient(135deg,#fbe3d6 0%,#f6efe9 45%,#dbe7f7 100%)}
  .card{background:rgba(255,255,255,.82);backdrop-filter:blur(12px);border-radius:18px;padding:2rem 2.2rem;
    max-width:440px;width:100%;box-shadow:0 10px 40px rgba(40,50,80,.12)}
  h1{font-size:1.3rem;font-weight:600;margin:0 0 .6rem}
  p{margin:.4rem 0;color:#4a5160}
  .actions{display:flex;flex-wrap:wrap;gap:.6rem;margin-top:1.3rem}
  .btn,button{display:inline-block;padding:.55rem 1.1rem;border-radius:10px;border:1px solid #d5d9e2;background:#fff;
    color:#1f2430;text-decoration:none;font:inherit;font-size:.95rem;cursor:pointer}
  .primary{background:#1f2430;color:#fff;border-color:#1f2430}
  form{margin:0}
  .brand{font-size:.75rem;letter-spacing:.08em;text-transform:uppercase;color:#8a90a0;margin-bottom:1rem}
  @media (prefers-color-scheme:dark){
    body{color:#e8eaf0;background:linear-gradient(135deg,#3a2a26 0%,#1d2029 50%,#1e2a3c 100%)}
    .card{background:rgba(30,33,42,.85)} p{color:#b9bfcc}
    .btn,button{background:#2a2e39;color:#e8eaf0;border-color:#3a3f4c}
    .primary{background:#e8eaf0;color:#1d2029;border-color:#e8eaf0}
  }
</style></head><body><main class="card">
<div class="brand">Bughao Lab · Sign-in</div>
<h1>${escapeHtml(title)}</h1>
${message}
${buttons ? `<div class="actions">${buttons}</div>` : ''}
</main></body></html>`;
}

function sendPage(res, status, title, message, actions) {
  const body = renderPage(title, message, actions);
  res.writeHead(status, {
    'Content-Type':   'text/html; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
    'Cache-Control':  'no-store',
  });
  res.end(body);
}

function redirect(res, location, cookies) {
  const headers = { Location: location, 'Cache-Control': 'no-store', 'Referrer-Policy': 'no-referrer' };
  if (cookies && cookies.length) headers['Set-Cookie'] = cookies;
  res.writeHead(302, headers);
  res.end();
}

function setHubHeaders(res) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Content-Security-Policy',
    "default-src 'none'; style-src 'unsafe-inline'; img-src data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'");
}

// ── Main ──────────────────────────────────────────────────────────────────────

function createSso(siteManager) {
  let key        = loadKey();
  const revoked  = loadRevoked();   // session id → expiry (ms)
  const pending  = new Map();       // state → in-progress sign-in
  const tickets  = new Map();       // ticket → hand-off from the hub to a site
  let discovered = null;            // { issuer, at, doc }
  let jwks       = null;            // { uri, at, keys }
  let hub        = null;

  const settings   = () => ({ ...DEFAULTS, ...(siteManager.config.sso || {}) });
  const configured = (c = settings()) => !!(c.issuer && c.clientId && c.clientSecret);

  setInterval(() => {
    const now = Date.now();
    for (const [k, v] of pending) if (v.exp < now) pending.delete(k);
    for (const [k, v] of tickets) if (v.exp < now) tickets.delete(k);
    let changed = false;
    for (const [k, exp] of revoked) if (exp < now) { revoked.delete(k); changed = true; }
    if (changed) saveRevoked();
  }, 5 * 60 * 1000).unref();

  // ── Signing ────────────────────────────────────────────────────────────────

  function loadKey() {
    try {
      const k = Buffer.from(fs.readFileSync(KEY_PATH, 'utf8').trim(), 'base64');
      if (k.length >= 32) return k;
    } catch {}
    return newKey();
  }
  function newKey() {
    const k = crypto.randomBytes(32);
    fs.mkdirSync(DATA_DIR, { recursive: true });
    fs.writeFileSync(KEY_PATH, k.toString('base64'), { encoding: 'utf8', mode: 0o600 });
    return k;
  }
  // `kind` is part of the signature, so a hub cookie can't be replayed as a site cookie
  const mac = (kind, body) => crypto.createHmac('sha256', key).update(`${kind}|${body}`).digest('base64url');

  function seal(kind, data) {
    const body = Buffer.from(JSON.stringify(data), 'utf8').toString('base64url');
    return `${body}.${mac(kind, body)}`;
  }
  function unseal(kind, token) {
    if (typeof token !== 'string') return null;
    const i = token.indexOf('.');
    if (i < 1) return null;
    const body = token.slice(0, i);
    const got  = Buffer.from(token.slice(i + 1));
    const want = Buffer.from(mac(kind, body));
    if (got.length !== want.length || !crypto.timingSafeEqual(got, want)) return null;
    let data;
    try { data = JSON.parse(Buffer.from(body, 'base64url').toString('utf8')); } catch { return null; }
    if (!data || typeof data.exp !== 'number' || data.exp < Date.now()) return null;
    if (!data.sid || revoked.has(data.sid)) return null;
    return data;
  }

  function loadRevoked() {
    try {
      const now = Date.now();
      return new Map(Object.entries(JSON.parse(fs.readFileSync(REVOKED_PATH, 'utf8'))).filter(([, exp]) => exp > now));
    } catch { return new Map(); }
  }
  function saveRevoked() {
    try {
      fs.mkdirSync(DATA_DIR, { recursive: true });
      fs.writeFileSync(REVOKED_PATH, JSON.stringify(Object.fromEntries(revoked)), 'utf8');
    } catch (err) { console.error(`[sso] Could not save signed-out sessions: ${err.message}`); }
  }
  function revoke(session) {
    revoked.set(session.sid, session.exp);
    saveRevoked();
  }

  // Bounded maps: when full, the oldest entry goes
  function putBounded(map, k, v, max) {
    map.set(k, v);
    if (map.size > max) map.delete(map.keys().next().value);
  }

  // ── Addresses ──────────────────────────────────────────────────────────────

  const localHub = () => `http://localhost:${settings().port}`;

  function publicHub() {
    const t = siteManager.activeTunnels.get(settings().port);
    try { return t ? new URL(t.publicUrl).origin : null; } catch { return null; }
  }

  // Local visitors use the local sign-in page; tunnelled visitors the public one
  const hubFor = origin => (origin.startsWith('https://') ? publicHub() : localHub());

  function siteOrigins(site) {
    const list = [`http://localhost:${site.port}`, `http://127.0.0.1:${site.port}`];
    const t = siteManager.activeTunnels.get(site.port);
    if (t) try { list.push(new URL(t.publicUrl).origin); } catch {}
    return list;
  }

  const ssoSite = port => siteManager.config.sites.find(s => s.port === port && s.sso && !s.paused);

  // The redirect addresses to register with the provider
  function redirectUris(tunnelDomain) {
    const c = settings();
    const list = [`${localHub()}/callback`];
    if (tunnelDomain) list.push(`https://${c.loginSubdomain}.${tunnelDomain}/callback`);
    return list;
  }

  // ── Provider metadata ──────────────────────────────────────────────────────

  async function discover(issuer, { cache = true } = {}) {
    const base = String(issuer || '').replace(/\/+$/, '');
    if (cache && discovered && discovered.issuer === base && Date.now() - discovered.at < 3600_000) return discovered.doc;
    const doc = await fetchJson(`${base}/.well-known/openid-configuration`);
    if (String(doc.issuer || '').replace(/\/+$/, '') !== base) {
      throw new Error(`The provider calls itself "${doc.issuer}", not "${issuer}". Use exactly that as the issuer.`);
    }
    for (const k of ['authorization_endpoint', 'token_endpoint', 'jwks_uri']) {
      let u;
      try { u = new URL(doc[k]); } catch { throw new Error(`The provider's settings have no valid ${k}.`); }
      if (!secureUrl(u)) throw new Error(`The provider's ${k} doesn't use HTTPS.`);
    }
    if (cache) discovered = { issuer: base, at: Date.now(), doc };
    return doc;
  }

  async function findKey(doc, kid, kty, alg) {
    const pick = () => (jwks && jwks.uri === doc.jwks_uri ? jwks.keys : []).find(k =>
      k.kty === kty && k.use !== 'enc' && (!k.alg || k.alg === alg) && (kid ? k.kid === kid : true));
    let jwk = pick();
    // Providers rotate keys; refetch for an unknown key id, but at most once a minute
    if (!jwk && (!jwks || jwks.uri !== doc.jwks_uri || Date.now() - jwks.at > 60_000)) {
      const set = await fetchJson(doc.jwks_uri);
      jwks = { uri: doc.jwks_uri, at: Date.now(), keys: Array.isArray(set.keys) ? set.keys : [] };
      jwk = pick();
    }
    if (!jwk) throw new Error('The sign-in token was signed with a key the provider does not publish.');
    return jwk;
  }

  async function verifyIdToken(token, doc, c, nonce) {
    const parts = String(token).split('.');
    if (parts.length !== 3) throw new Error('The provider sent a malformed sign-in token.');
    let header, claims;
    try {
      header = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8'));
      claims = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
    } catch { throw new Error('The provider sent a malformed sign-in token.'); }

    const alg = ALGS[header.alg];
    if (!alg) throw new Error(`The sign-in token uses an unsupported signature (${String(header.alg).slice(0, 20)}).`);
    const jwk = await findKey(doc, header.kid, alg.kty, header.alg);
    const pub = crypto.createPublicKey({ key: jwk, format: 'jwk' });
    const ok  = crypto.verify(alg.hash, Buffer.from(`${parts[0]}.${parts[1]}`), alg.opts(pub), Buffer.from(parts[2], 'base64url'));
    if (!ok) throw new Error('The sign-in token\'s signature is not valid.');

    const now = Math.floor(Date.now() / 1000);
    // Google also uses the scheme-less form of its issuer
    const issuers = [doc.issuer, ...(doc.issuer === 'https://accounts.google.com' ? ['accounts.google.com'] : [])];
    if (!issuers.includes(claims.iss)) throw new Error('The sign-in token was issued by a different provider.');
    const aud = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
    if (!aud.includes(c.clientId) || (aud.length > 1 && claims.azp !== c.clientId)) throw new Error('The sign-in token was meant for a different app.');
    if (typeof claims.exp !== 'number' || claims.exp < now - 60) throw new Error('The sign-in token has expired. Try again.');
    if (typeof claims.iat === 'number' && claims.iat > now + 300) throw new Error('The sign-in token is dated in the future — check this PC\'s clock.');
    if (claims.nonce !== nonce) throw new Error('The sign-in token does not belong to this sign-in attempt.');

    const email = String(claims.email || '').toLowerCase();
    if (!EMAIL_RE.test(email)) throw new Error('The provider did not share an email address. Make sure the "email" scope/claim is enabled.');
    if (claims.email_verified === false || claims.email_verified === 'false') throw new Error(`${email} has not been verified with the provider.`);
    return { email, name: String(claims.name || email).slice(0, 200) };
  }

  async function redeemCode(code, p, c) {
    const doc = await discover(c.issuer);
    const form = {
      grant_type:    'authorization_code',
      code:          String(code || ''),
      redirect_uri:  p.redirectUri,
      code_verifier: p.verifier,
      client_id:     c.clientId,
    };
    const headers = { 'Content-Type': 'application/x-www-form-urlencoded' };
    const methods = doc.token_endpoint_auth_methods_supported;
    // The spec's default is HTTP Basic; send the secret in the body only if that's all the provider takes
    if (Array.isArray(methods) && !methods.includes('client_secret_basic') && methods.includes('client_secret_post')) {
      form.client_secret = c.clientSecret;
    } else {
      const enc = encodeURIComponent;
      headers.Authorization = 'Basic ' + Buffer.from(`${enc(c.clientId)}:${enc(c.clientSecret)}`).toString('base64');
    }
    const tok = await fetchJson(doc.token_endpoint, { method: 'POST', headers, body: new URLSearchParams(form).toString() });
    if (!tok.id_token) throw new Error('The provider returned no ID token — is "openid" allowed for this app?');
    return verifyIdToken(tok.id_token, doc, c, p.nonce);
  }

  // ── Site side ──────────────────────────────────────────────────────────────

  // Resolves true if the request may be served; otherwise answers it and resolves false.
  async function checkSite(req, res, site) {
    const c = settings();
    const [pathname, params] = splitUrl(req.url);

    if (!configured(c)) {
      sendPage(res, 503, 'Sign-in isn\'t set up yet', '<p>This site needs single sign-on, but the site owner hasn\'t finished setting it up.</p>');
      return false;
    }
    const origin = viewOrigin(req);
    if (!origin) {
      sendPage(res, 400, 'Unrecognised address', '<p>Open this site at its usual address.</p>');
      return false;
    }
    const cookieName = `roweb_sso_${site.port}`;
    const secure     = origin.startsWith('https://');
    const hub        = hubFor(origin);

    if (pathname === SITE_PREFIX + 'finish') {
      const id = params.get('ticket') || '';
      const t  = tickets.get(id);
      tickets.delete(id);
      if (!t || t.exp < Date.now() || t.port !== site.port || t.origin !== origin) {
        sendPage(res, 400, 'Sign-in link expired', '<p>That sign-in link was already used or has expired.</p>', [{ href: '/', label: 'Try again', primary: true }]);
        return false;
      }
      const session = { port: site.port, origin, email: t.email, name: t.name, sid: t.sid, exp: t.sessionExp };
      redirect(res, safeReturn(t.returnTo), [cookie(cookieName, seal('site', session), (t.sessionExp - Date.now()) / 1000, secure)]);
      return false;
    }

    if (pathname === SITE_PREFIX + 'logout') {
      const clear = [cookie(cookieName, '', 0, secure)];
      if (hub) redirect(res, `${hub}/logout`, clear);
      else { res.setHeader('Set-Cookie', clear); sendPage(res, 200, 'Signed out', '<p>You are signed out of this site.</p>'); }
      return false;
    }

    const session = unseal('site', parseCookies(req)[cookieName]);
    const valid   = session && session.port === site.port && session.origin === origin;

    if (valid && isAllowed(site, session.email)) {
      if (pathname === SITE_PREFIX + 'me') {
        const body = JSON.stringify({ email: session.email, name: session.name });
        res.writeHead(200, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
        res.end(body);
        return false;
      }
      // Keep shared caches from storing private pages, and re-check the session on every view
      res.setHeader('Cache-Control', 'private, no-cache');
      return true;
    }

    if (!hub) {
      sendPage(res, 503, 'Sign-in page is offline', '<p>This site\'s sign-in page isn\'t reachable from the internet right now. Ask the site owner to turn its tunnel off and on again.</p>');
      return false;
    }
    const loginUrl = `${hub}/login?` + new URLSearchParams({ site: String(site.port), origin, return: safeReturn(req.url) });

    if (valid) {
      sendPage(res, 403, 'No access',
        `<p>You're signed in as <b>${escapeHtml(session.email)}</b>, which doesn't have access to <b>${escapeHtml(site.name)}</b>.</p>`,
        [{ href: loginUrl + '&switch=1', label: 'Use another account', primary: true }, { href: SITE_PREFIX + 'logout', label: 'Sign out' }]);
      return false;
    }
    if (req.method !== 'GET' && req.method !== 'HEAD') {
      res.writeHead(401, { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store' });
      res.end('401 Unauthorized — sign in first.');
      return false;
    }
    // Providers refuse to be shown inside frames. No link here: a tab opened from the Site Manager's
    // sandboxed preview would inherit the sandbox, which providers reject too.
    if (req.headers['sec-fetch-dest'] === 'iframe') {
      sendPage(res, 401, 'Sign in to view this site',
        `<p><b>${escapeHtml(site.name)}</b> uses single sign-on. Open it in its own tab (<b>Open ↗</b> above) to sign in, then come back and press <b>Reload</b>.</p>`);
      return false;
    }
    redirect(res, loginUrl);
    return false;
  }

  // ── Sign-in page (hub) ─────────────────────────────────────────────────────

  function hubOrigin(req) {
    const port = settings().port;
    const fwd  = String(req.headers['x-forwarded-host'] || '').toLowerCase();
    if (isLoopback(req) && fwd) {
      const pub = publicHub();
      return pub && pub === `https://${fwd}` ? pub : null;
    }
    const host = String(req.headers.host || '').toLowerCase();
    if (host === `localhost:${port}`) return `http://localhost:${port}`;
    if (host === `127.0.0.1:${port}`) return `http://127.0.0.1:${port}`;
    return null; // anything else could be DNS rebinding
  }

  // Hands the signed-in visitor to the site with a one-time ticket
  function sendToSite(res, site, target, returnTo, session, extraCookies = []) {
    if (!isAllowed(site, session.email)) {
      res.setHeader('Set-Cookie', extraCookies);
      const again = `/login?` + new URLSearchParams({ site: String(site.port), origin: target, return: returnTo, switch: '1' });
      return sendPage(res, 403, 'No access',
        `<p>You're signed in as <b>${escapeHtml(session.email)}</b>, which doesn't have access to <b>${escapeHtml(site.name)}</b>.</p>
         <p>Ask the site owner to add you, or use another account.</p>`,
        [{ href: again, label: 'Use another account', primary: true }, { href: '/logout', label: 'Sign out', post: true }]);
    }
    const ticket = rand(32);
    putBounded(tickets, ticket, {
      port: site.port, origin: target, returnTo,
      email: session.email, name: session.name, sid: session.sid, sessionExp: session.exp,
      exp: Date.now() + TICKET_MS,
    }, MAX_TICKETS);
    redirect(res, `${target}${SITE_PREFIX}finish?ticket=${ticket}`, extraCookies);
  }

  async function hubHandler(req, res) {
    setHubHeaders(res);
    const c = settings();
    const [pathname, params] = splitUrl(req.url);
    const origin = hubOrigin(req);
    if (!origin) return sendPage(res, 403, 'Wrong address', '<p>Open the sign-in page at its usual address.</p>');
    // One address per browser, so cookies and the registered redirect address line up
    if (origin.startsWith('http://127.0.0.1:')) return redirect(res, localHub() + safeReturn(req.url));

    const secure  = origin.startsWith('https://');
    const cookies = parseCookies(req);
    const allowedMethod = req.method === 'GET' || req.method === 'HEAD' || (req.method === 'POST' && pathname === '/logout');
    if (!allowedMethod) {
      res.writeHead(405, { Allow: 'GET, HEAD' });
      return res.end();
    }

    if (pathname === '/login') {
      const site = ssoSite(Number(params.get('site')));
      if (!site) return sendPage(res, 404, 'Unknown site', '<p>That site doesn\'t exist or doesn\'t use single sign-on.</p>');
      const target = params.get('origin') || '';
      if (!siteOrigins(site).includes(target) || hubFor(target) !== origin) {
        return sendPage(res, 400, 'Unrecognised address', '<p>Open the site at its usual address and try again.</p>');
      }
      const returnTo = safeReturn(params.get('return'));
      const session  = unseal('hub', cookies[HUB_COOKIE]);
      if (session && !params.has('switch')) return sendToSite(res, site, target, returnTo, session);
      return beginLogin(req, res, origin, c, { port: site.port, origin: target, returnTo }, params.has('switch'), cookies);
    }

    if (pathname === '/callback') {
      const state = params.get('state') || '';
      let p = pending.get(state);
      // Consumed only by the browser that started it, so a stray copy of the link can't cancel it
      if (p && p.browser === cookies[BROWSER_COOKIE]) pending.delete(state);
      else p = null;
      if (!p || p.exp < Date.now() || p.redirectUri !== `${origin}/callback`) {
        return sendPage(res, 400, 'Sign-in expired',
          '<p>This sign-in took too long, was already completed, or was started in a different browser.</p>',
          p ? [{ href: `${p.origin}${p.returnTo}`, label: 'Try again', primary: true }] : []);
      }
      const site = ssoSite(p.port);
      if (!site) return sendPage(res, 404, 'Unknown site', '<p>That site no longer uses single sign-on.</p>');
      if (params.get('error')) {
        const why = params.get('error_description') || params.get('error');
        return sendPage(res, 403, 'Sign-in didn\'t complete', `<p>The provider said: ${escapeHtml(String(why).slice(0, 300))}</p>`,
          [{ href: `${p.origin}${p.returnTo}`, label: 'Try again', primary: true }]);
      }
      let user;
      try {
        user = await redeemCode(params.get('code'), p, c);
      } catch (err) {
        console.error(`[sso] Sign-in failed: ${err.message}`);
        return sendPage(res, 502, 'Sign-in failed', `<p>${escapeHtml(err.message)}</p>`,
          [{ href: `${p.origin}${p.returnTo}`, label: 'Try again', primary: true }]);
      }
      const hours   = Math.min(720, Math.max(1, Number(c.sessionHours) || DEFAULTS.sessionHours));
      const session = { email: user.email, name: user.name, sid: rand(16), exp: Date.now() + hours * 3600_000 };
      console.log(`[sso] ${user.email} signed in${isAllowed(site, user.email) ? '' : ` (no access to "${site.name}")`}`);
      return sendToSite(res, site, p.origin, p.returnTo, session, [cookie(HUB_COOKIE, seal('hub', session), hours * 3600, secure)]);
    }

    if (pathname === '/logout') {
      const session = unseal('hub', cookies[HUB_COOKIE]);
      if (session) { revoke(session); console.log(`[sso] ${session.email} signed out`); }
      res.setHeader('Set-Cookie', [cookie(HUB_COOKIE, '', 0, secure)]);
      return sendPage(res, 200, 'Signed out', '<p>You\'re signed out of every site that uses this sign-in.</p>');
    }

    if (pathname === '/') {
      const session = unseal('hub', cookies[HUB_COOKIE]);
      return session
        ? sendPage(res, 200, 'You\'re signed in', `<p>Signed in as <b>${escapeHtml(session.email)}</b>.</p>`,
            [{ href: '/logout', label: 'Sign out of all sites', primary: true, post: true }])
        : sendPage(res, 200, 'Not signed in', '<p>Open one of the sites to sign in.</p>');
    }

    sendPage(res, 404, 'Not found', '<p>There\'s nothing here.</p>');
  }

  async function beginLogin(req, res, origin, c, dest, forceChoice, cookies) {
    let doc;
    try {
      doc = await discover(c.issuer);
    } catch (err) {
      console.error(`[sso] Provider unreachable: ${err.message}`);
      return sendPage(res, 502, 'Sign-in provider unreachable', `<p>${escapeHtml(err.message)}</p>`);
    }
    const secure   = origin.startsWith('https://');
    const browser  = cookies[BROWSER_COOKIE] && /^[A-Za-z0-9_-]{20,64}$/.test(cookies[BROWSER_COOKIE]) ? cookies[BROWSER_COOKIE] : rand(24);
    const state    = rand();
    const nonce    = rand();
    const verifier = rand(32);
    putBounded(pending, state, {
      ...dest, nonce, verifier, browser,
      redirectUri: `${origin}/callback`,
      exp: Date.now() + LOGIN_MS,
    }, MAX_PENDING);

    const q = new URLSearchParams({
      response_type:         'code',
      client_id:             c.clientId,
      redirect_uri:          `${origin}/callback`,
      scope:                 'openid email profile',
      state,
      nonce,
      code_challenge:        crypto.createHash('sha256').update(verifier).digest('base64url'),
      code_challenge_method: 'S256',
    });
    if (forceChoice) q.set('prompt', 'select_account');
    const sep = doc.authorization_endpoint.includes('?') ? '&' : '?';
    // Ties the sign-in to this browser, so a link started elsewhere can't finish here (login CSRF)
    redirect(res, doc.authorization_endpoint + sep + q, [cookie(BROWSER_COOKIE, browser, LOGIN_MS / 1000, secure)]);
  }

  // ── Lifecycle ──────────────────────────────────────────────────────────────

  function start() {
    const c = settings();
    if (!configured(c) || hub) return Promise.resolve(!!hub);
    return new Promise(resolve => {
      const srv = http.createServer((req, res) => {
        hubHandler(req, res).catch(err => {
          console.error(`[sso] ${err.message}`);
          if (!res.headersSent) sendPage(res, 500, 'Something went wrong', '<p>Please try again.</p>');
        });
      });
      srv.requestTimeout = 30_000;
      srv.headersTimeout = 10_000;
      srv.once('error', err => {
        console.error(`[sso] Couldn't start the sign-in page on port ${c.port}: ${err.message}`);
        resolve(false);
      });
      // Loopback only: the tunnel client reaches it there, and nothing else needs to
      srv.listen(c.port, '127.0.0.1', () => {
        hub = srv;
        console.log(`Sign-in page  → http://localhost:${c.port}  (single sign-on via ${c.issuer})`);
        resolve(true);
      });
    });
  }

  function stop() {
    return new Promise(resolve => {
      if (!hub) return resolve();
      const srv = hub;
      hub = null;
      srv.close(() => resolve());
      srv.closeAllConnections();
    });
  }

  async function restart() {
    await stop();
    discovered = null;
    jwks = null;
    pending.clear();
    return start();
  }

  // New signing key: every existing session, on every site, stops working
  function signOutEveryone() {
    key = newKey();
    tickets.clear();
    revoked.clear();
    saveRevoked();
  }

  return {
    checkSite, start, stop, restart, signOutEveryone, settings, configured, redirectUris,
    isRunning: () => !!hub,
    testIssuer: issuer => discover(issuer, { cache: false }),
  };
}

module.exports = { createSso, normalizeAllow, isAllowed, SSO_DEFAULTS: DEFAULTS, SITE_PREFIX };
