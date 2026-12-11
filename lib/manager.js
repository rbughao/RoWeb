'use strict';

const http = require('http');
const net  = require('net');
const fs   = require('fs');
const path = require('path');
const { getMime }           = require('./mimeTypes');
const { checkAuth, normalizeRulePath } = require('./auth');
const { setManagerHeaders } = require('./securityHeaders');
const { rootProblem }       = require('./fileServer');
const { KNOWN_DEFAULTS }    = require('./passwords');
const { startTunnel }       = require('../tunnel/client');
const { normalizeAllow }    = require('./sso');

const UI_ROOT          = path.join(__dirname, '..', 'sites', 'manager');
const TUNNEL_CFG_PATH  = path.join(__dirname, '..', 'tunnel', 'tunnel-config.json');
const MIN_PASSWORD     = 8;
const SUBDOMAIN_RE     = /^[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?$/;

function createManagerServer(port, host, siteManager) {
  const managerCfg   = siteManager.config.manager;
  const authConfig   = managerCfg.auth;
  const allowedHosts = (managerCfg.allowedHosts || []).map(h => String(h).toLowerCase());

  const server = http.createServer(async (req, res) => {
    // Blocks DNS-rebinding: a malicious hostname resolving to 127.0.0.1 won't match
    const hostname = allowedHostname(req.headers.host, allowedHosts);
    setManagerHeaders(res, hostname);
    if (!hostname) {
      res.writeHead(403, { 'Content-Type': 'text/plain' });
      return res.end('403 Forbidden — host not allowed. Add it to manager.allowedHosts in config.json.');
    }

    try {
      if (!(await checkAuth(req, res, authConfig))) return;
    } catch (err) {
      console.error(`[manager] ${err.message}`);
      return jsonResponse(res, 500, { ok: false, error: 'Internal error' });
    }

    const urlPath = (req.url || '/').split('?')[0];

    if (urlPath.startsWith('/api/')) {
      // Cross-site pages can't set a custom header without a CORS preflight, which we never grant
      if (req.method !== 'GET' && req.method !== 'HEAD') {
        const origin = req.headers.origin;
        if (req.headers['x-requested-with'] !== 'RoWeb' || (origin && !sameOrigin(origin, req.headers.host))) {
          return jsonResponse(res, 403, { ok: false, error: 'Cross-site request blocked.' });
        }
      }
      return handleAPI(req, res, urlPath, siteManager, port);
    }

    serveStatic(res, urlPath);
  });

  server.requestTimeout = 30_000;
  server.headersTimeout = 10_000;
  server.listen(port, host);
  return server;
}

// Returns the request's hostname if it's localhost, an IP literal or explicitly allowed; else null
function allowedHostname(hostHeader, allowedHosts) {
  const host = String(hostHeader || '').toLowerCase().replace(/:\d+$/, '').replace(/^\[|\]$/g, '');
  const ok = host === 'localhost' || net.isIP(host) !== 0 || (/^[a-z0-9.-]+$/.test(host) && allowedHosts.includes(host));
  return ok ? host : null;
}

function sameOrigin(origin, host) {
  try { return new URL(origin).host === String(host || '').toLowerCase(); } catch { return false; }
}

// ── API ──────────────────────────────────────────────────────────────────────

function handleAPI(req, res, pathname, siteManager, managerPort) {
  const parts = pathname.split('/').filter(Boolean); // e.g. ['api', 'sites', '3001']

  // ── Tunnel routes ─────────────────────────────────────────────────────────

  if (req.method === 'GET' && parts[1] === 'tunnel' && parts[2] === 'config') {
    let cfg = {};
    try { cfg = JSON.parse(fs.readFileSync(TUNNEL_CFG_PATH, 'utf8')); } catch {}
    return jsonResponse(res, 200, { ok: true, config: cfg });
  }

  if (req.method === 'PUT' && parts[1] === 'tunnel' && parts[2] === 'config') {
    readJson(req, res, (cfg) => {
      const s = cfg.server || {};
      const c = cfg.client || {};
      if (!isNonEmpty(s.domain))   return jsonResponse(res, 400, { ok: false, error: 'Domain is required.' });
      if (!isNonEmpty(s.certFile)) return jsonResponse(res, 400, { ok: false, error: 'TLS certificate file path is required.' });
      if (!isNonEmpty(s.keyFile))  return jsonResponse(res, 400, { ok: false, error: 'TLS key file path is required.' });
      if (typeof s.token !== 'string' || s.token.length < 16) return jsonResponse(res, 400, { ok: false, error: 'Token must be at least 16 characters.' });
      if (s.token !== c.token)     return jsonResponse(res, 400, { ok: false, error: 'Server and client tokens must match.' });

      cfg.server = { ...s, controlPort: parseInt(s.controlPort || 7000, 10) };
      cfg.client = { ...c, controlPort: parseInt(c.controlPort || s.controlPort || 7000, 10), tls: c.tls !== false, insecure: !!c.insecure };

      try {
        fs.writeFileSync(TUNNEL_CFG_PATH, JSON.stringify(cfg, null, 2), 'utf8');
        jsonResponse(res, 200, { ok: true });
      } catch (e) {
        jsonResponse(res, 500, { ok: false, error: `Could not write config: ${e.message}` });
      }
    });
    return;
  }

  if (req.method === 'POST' && parts[1] === 'tunnel' && parts.length === 3) {
    const port = parseInt(parts[2], 10);
    const site = siteManager.config.sites.find(s => s.port === port);
    if (!site) {
      return jsonResponse(res, 404, { ok: false, error: `No site is configured on port ${port}.` });
    }
    if (siteManager.activeTunnels.has(port)) {
      return jsonResponse(res, 400, { ok: false, error: `A tunnel for port ${port} is already active.` });
    }

    let tunnelCfg;
    try {
      tunnelCfg = JSON.parse(fs.readFileSync(TUNNEL_CFG_PATH, 'utf8'));
    } catch {
      return jsonResponse(res, 500, { ok: false, error: 'tunnel/tunnel-config.json not found. Fill it in before creating tunnels.' });
    }

    const c = tunnelCfg.client || {};
    if (!c.serverHost || !c.token) {
      return jsonResponse(res, 500, { ok: false, error: 'tunnel-config.json: client.serverHost and client.token are required.' });
    }

    if (site.paused) {
      return jsonResponse(res, 400, { ok: false, error: `"${site.name}" is paused — resume it before opening a tunnel.` });
    }
    const preferredSubdomain = site.tunnel ? site.tunnel.subdomain : null;

    (async () => {
      // Internet visitors of a single sign-on site need the sign-in page online too
      if (site.sso) {
        try {
          await ensureHubTunnel(siteManager, c);
        } catch (err) {
          return jsonResponse(res, 500, { ok: false, error: `The sign-in page couldn't go online: ${err.message}` });
        }
      }
      const { publicUrl, stop } = await startTunnel(tunnelOptions(c, port, preferredSubdomain));
      siteManager.activeTunnels.set(port, { publicUrl, stop });
      jsonResponse(res, 200, { ok: true, publicUrl, sites: siteManager.getSites() });
    })().catch(err => {
      if (site.sso) siteManager.releaseHubTunnel();
      if (!res.headersSent) jsonResponse(res, 500, { ok: false, error: err.message });
    });
    return;
  }

  if (req.method === 'DELETE' && parts[1] === 'tunnel' && parts.length === 3) {
    const port = parseInt(parts[2], 10);
    if (!siteManager.activeTunnels.has(port)) {
      return jsonResponse(res, 404, { ok: false, error: `No active tunnel for port ${port}.` });
    }
    siteManager.stopTunnel(port);
    return jsonResponse(res, 200, { ok: true, sites: siteManager.getSites() });
  }

  // ── Single sign-on routes ─────────────────────────────────────────────────

  if (parts[1] === 'sso') return handleSsoAPI(req, res, parts, siteManager, managerPort);

  // ── Site routes ───────────────────────────────────────────────────────────

  if (parts[1] !== 'sites') {
    return jsonResponse(res, 404, { ok: false, error: 'Not found' });
  }

  if (req.method === 'GET' && parts.length === 2) {
    return jsonResponse(res, 200, { ok: true, sites: siteManager.getSites(), managerPort });
  }

  // POST /api/sites/:port/pause | /resume
  if (req.method === 'POST' && parts.length === 4 && (parts[3] === 'pause' || parts[3] === 'resume')) {
    const port = parseInt(parts[2], 10);
    const action = parts[3] === 'pause' ? siteManager.pauseSite(port) : siteManager.resumeSite(port);
    action
      .then(() => jsonResponse(res, 200, { ok: true, sites: siteManager.getSites() }))
      .catch(e => jsonResponse(res, 400, {
        ok: false,
        error: e.code === 'EADDRINUSE' ? `Port ${port} is in use by another program, so the site can't resume.` : e.message,
      }));
    return;
  }

  if (req.method === 'POST' && parts.length === 2) {
    readJson(req, res, async (site) => {
      stripClientHashes(site);
      if (site && typeof site === 'object') delete site.paused; // new sites always start
      const validErr = validateSite(site, siteManager, null, managerPort);
      if (validErr) return jsonResponse(res, 400, { ok: false, error: validErr });

      try {
        await siteManager.addSite(site);
        jsonResponse(res, 200, { ok: true, sites: siteManager.getSites() });
      } catch (e) {
        jsonResponse(res, 400, { ok: false, error: e.message });
      }
    });
    return;
  }

  if (req.method === 'PUT' && parts.length === 3) {
    const oldPort = parseInt(parts[2], 10);
    readJson(req, res, async (site) => {
      const existing = siteManager.config.sites.find(s => s.port === oldPort);
      if (!existing) return jsonResponse(res, 404, { ok: false, error: `No site is configured on port ${oldPort}.` });
      stripClientHashes(site);
      keepExistingSecrets(site, existing);

      const validErr = validateSite(site, siteManager, oldPort, managerPort);
      if (validErr) return jsonResponse(res, 400, { ok: false, error: validErr });

      try {
        await siteManager.updateSite(oldPort, site);
        // A site that gained single sign-on while online needs the public sign-in page
        if (site.sso && siteManager.activeTunnels.has(site.port)) {
          await ensureHubTunnel(siteManager, readTunnelClient()).catch(err => console.error(`[sso] ${err.message}`));
        } else if (siteManager.activeTunnels.has(site.port)) {
          siteManager.releaseHubTunnel();
        }
        jsonResponse(res, 200, { ok: true, sites: siteManager.getSites() });
      } catch (e) {
        jsonResponse(res, 400, { ok: false, error: e.message });
      }
    });
    return;
  }

  if (req.method === 'DELETE' && parts.length === 3) {
    const port = parseInt(parts[2], 10);
    if (port === managerPort) {
      return jsonResponse(res, 400, { ok: false, error: 'Cannot delete the manager port.' });
    }
    siteManager.removeSite(port)
      .then(() => jsonResponse(res, 200, { ok: true, sites: siteManager.getSites() }))
      .catch(e => jsonResponse(res, 400, { ok: false, error: e.message }));
    return;
  }

  jsonResponse(res, 404, { ok: false, error: 'Not found' });
}

// Only the server may produce hashes; anything a client sends under that name is discarded
function stripClientHashes(site) {
  if (!site || typeof site !== 'object') return;
  if (site.auth && typeof site.auth === 'object') delete site.auth.passHash;
  if (Array.isArray(site.protectedPaths)) {
    for (const rule of site.protectedPaths) if (rule && typeof rule === 'object') delete rule.passHash;
  }
}

// The UI never receives passwords, so a blank password on edit means "keep the current one".
// Config-only fields the form doesn't know about are carried over too.
function keepExistingSecrets(site, existing) {
  if (!site || typeof site !== 'object') return;
  const keep = (target, source) => {
    if (!source) return;
    if (source.passHash) target.passHash = source.passHash;
    else if (source.pass) target.pass = source.pass;
  };
  if (site.auth && typeof site.auth === 'object' && !site.auth.pass) keep(site.auth, existing.auth);
  if (Array.isArray(site.protectedPaths)) {
    for (const rule of site.protectedPaths) {
      if (!rule || typeof rule !== 'object' || rule.pass) continue;
      keep(rule, (existing.protectedPaths || []).find(r => normalizeRulePath(r.path) === normalizeRulePath(rule.path)));
    }
  }
  // Pausing is controlled only by the pause/resume endpoints; an edit keeps the current state
  delete site.paused;
  for (const k of ['host', 'tunnel', 'paused', 'sso']) {
    if (existing[k] !== undefined && site[k] === undefined) site[k] = existing[k];
  }
}

// Only newly typed passwords are checked; kept ones arrive as passHash
function passwordProblem(entry, label) {
  if (entry.passHash && !entry.pass) return null;
  if (!isNonEmpty(entry.pass)) return `${label} needs a password.`;
  if (entry.pass.length < MIN_PASSWORD) return `${label}: password must be at least ${MIN_PASSWORD} characters.`;
  if (KNOWN_DEFAULTS.includes(entry.pass)) return `${label}: that password is publicly known — choose another.`;
  return null;
}

function isNonEmpty(v) {
  return typeof v === 'string' && v.trim() !== '';
}

function validateSite(site, siteManager, editingPort, managerPort) {
  if (!site || typeof site !== 'object' || Array.isArray(site)) return 'Invalid site data.';
  if (!isNonEmpty(site.name)) return 'Site name is required.';
  const port = typeof site.port === 'string' ? parseInt(site.port, 10) : site.port;
  if (!Number.isInteger(port) || port < 1 || port > 65535) return 'A valid port (1–65535) is required.';
  site.port = port;
  if (!isNonEmpty(site.root)) return 'Root directory is required.';
  if (site.index !== undefined && !isNonEmpty(site.index)) return 'Index file must be a file name.';
  if (site.host !== undefined && site.host !== 'localhost' && !net.isIP(String(site.host))) return 'Host must be an IP address or "localhost".';

  const rootErr = rootProblem(site.root, {
    projectDir: siteManager.projectDir,
    sitesDir:   siteManager.sitesDir,
    otherRoots: siteManager.config.sites.filter(s => s.port !== editingPort).map(s => s.root),
  });
  if (rootErr) return rootErr;

  if (site.sso === null) delete site.sso;
  if (site.sso !== undefined) {
    if (!site.sso || typeof site.sso !== 'object') return 'Invalid single sign-on settings.';
    const allow = normalizeAllow(site.sso.allow);
    if (typeof allow === 'string') return allow;
    if (site.auth) return 'Choose either a password or single sign-on for the whole site, not both.';
    if (!siteManager.sso.configured()) return 'Set up single sign-on first (Single Sign-On in the sidebar).';
    site.sso = { allow };
  }

  if (site.auth !== undefined) {
    if (!site.auth || typeof site.auth !== 'object') return 'Invalid auth settings.';
    if (!isNonEmpty(site.auth.user)) return 'Auth username is required.';
    const pwErr = passwordProblem(site.auth, 'Site login');
    if (pwErr) return pwErr;
  }

  if (site.protectedPaths !== undefined) {
    if (!Array.isArray(site.protectedPaths)) return 'Protected URLs must be a list.';
    const seen = new Set();
    for (const rule of site.protectedPaths) {
      if (!rule || typeof rule !== 'object') return 'Invalid protected URL entry.';
      if (!isNonEmpty(rule.path) || !rule.path.trim().startsWith('/')) return 'Each protected URL must start with "/" (e.g. /reports).';
      if (rule.path.includes('..')) return `Protected URL ${rule.path} must not contain "..".`;
      if (!isNonEmpty(rule.user)) return `Protected URL ${rule.path} needs a username.`;
      const pwErr = passwordProblem(rule, `Protected URL ${rule.path}`);
      if (pwErr) return pwErr;
      rule.path = rule.path.trim();
      const key = normalizeRulePath(rule.path);
      if (seen.has(key)) return `Protected URL ${rule.path} is listed twice.`;
      seen.add(key);
    }
    if (site.protectedPaths.length === 0) delete site.protectedPaths;
  }

  // Optional fixed tunnel address; the form sends tunnel: null to clear it
  if (site.tunnel === null) delete site.tunnel;
  if (site.tunnel !== undefined) {
    if (!site.tunnel || typeof site.tunnel !== 'object') return 'Invalid tunnel settings.';
    const sub = String(site.tunnel.subdomain || '').trim().toLowerCase();
    if (!sub) {
      delete site.tunnel;
    } else {
      if (!SUBDOMAIN_RE.test(sub)) return 'Tunnel address may use only letters, numbers and hyphens (up to 32), and can\'t start or end with a hyphen.';
      const taken = siteManager.config.sites.find(s => s.port !== editingPort && s.tunnel && String(s.tunnel.subdomain || '').toLowerCase() === sub);
      if (taken) return `Tunnel address "${sub}" is already used by "${taken.name}".`;
      if (siteManager.config.sso && sub === siteManager.sso.settings().loginSubdomain) return `Tunnel address "${sub}" is used by the sign-in page.`;
      site.tunnel = { subdomain: sub };
    }
  }

  if (port === managerPort) return `Port ${port} is used by the Site Manager itself.`;
  if (siteManager.config.sso && port === siteManager.sso.settings().port) return `Port ${port} is used by the single sign-on page.`;
  const conflict = siteManager.config.sites.find(s => s.port === port && s.port !== editingPort);
  if (conflict) return `Port ${port} is already in use by "${conflict.name}".`;
  return null;
}

// ── Tunnel helpers ────────────────────────────────────────────────────────────

function readTunnelClient() {
  try { return JSON.parse(fs.readFileSync(TUNNEL_CFG_PATH, 'utf8')).client || {}; } catch { return {}; }
}

function tunnelOptions(c, localPort, subdomain) {
  return {
    serverHost:  c.serverHost,
    controlPort: c.controlPort || 7000,
    token:       c.token,
    localPort,
    tls:         c.tls !== false,
    insecure:    !!c.insecure,
    subdomain,
  };
}

function readTunnelDomain() {
  try {
    const d = JSON.parse(fs.readFileSync(TUNNEL_CFG_PATH, 'utf8')).server.domain;
    return d && d !== 'yourdomain.com' ? String(d).toLowerCase() : '';
  } catch { return ''; }
}

// Puts the sign-in page online at https://<loginSubdomain>.<domain> (once)
async function ensureHubTunnel(siteManager, c) {
  const sso = siteManager.sso;
  const s   = sso.settings();
  if (!sso.isRunning()) throw new Error('single sign-on is not set up, or its sign-in page is not running.');
  if (siteManager.activeTunnels.has(s.port)) return;
  if (!c.serverHost || !c.token) throw new Error('the tunnel is not configured.');
  const { publicUrl, stop } = await startTunnel(tunnelOptions(c, s.port, s.loginSubdomain));
  if (new URL(publicUrl).hostname.split('.')[0] !== s.loginSubdomain) {
    stop();
    throw new Error(`the tunnel server gave it ${publicUrl} instead of the "${s.loginSubdomain}" address registered with your provider.`);
  }
  siteManager.activeTunnels.set(s.port, { publicUrl, stop });
}

// ── Single sign-on API ────────────────────────────────────────────────────────

const ISSUER_PRESETS = {
  google: 'https://accounts.google.com',
};

function ssoView(siteManager) {
  const sso = siteManager.sso;
  const { clientSecret, ...rest } = sso.settings();
  const domain = readTunnelDomain();
  return {
    ok: true,
    config:       { ...rest, hasSecret: !!clientSecret },
    configured:   sso.configured(),
    running:      sso.isRunning(),
    redirectUris: sso.redirectUris(domain),
    tunnelDomain: domain,
    sitesUsing:   siteManager.config.sites.filter(s => s.sso).map(s => s.name),
  };
}

function handleSsoAPI(req, res, parts, siteManager, managerPort) {
  const sso = siteManager.sso;

  if (req.method === 'GET' && parts[2] === 'config' && parts.length === 3) {
    return jsonResponse(res, 200, ssoView(siteManager));
  }

  if (req.method === 'PUT' && parts[2] === 'config' && parts.length === 3) {
    readJson(req, res, async (body) => {
      if (!body || typeof body !== 'object') return jsonResponse(res, 400, { ok: false, error: 'Invalid settings.' });
      const old = siteManager.config.sso || {};
      const issuer = String(ISSUER_PRESETS[body.issuer] || body.issuer || '').trim().replace(/\/+$/, '');
      const clientId = String(body.clientId || '').trim();
      const clientSecret = isNonEmpty(body.clientSecret) ? body.clientSecret.trim() : old.clientSecret;
      const port = parseInt(body.port || 4100, 10);
      const loginSubdomain = String(body.loginSubdomain || 'login').trim().toLowerCase();
      const sessionHours = parseInt(body.sessionHours || 12, 10);

      let issuerUrl;
      try { issuerUrl = new URL(issuer); } catch { return jsonResponse(res, 400, { ok: false, error: 'Issuer must be a web address, e.g. https://accounts.google.com' }); }
      const local = issuerUrl.hostname === 'localhost' || issuerUrl.hostname === '127.0.0.1';
      if (issuerUrl.protocol !== 'https:' && !(local && issuerUrl.protocol === 'http:')) return jsonResponse(res, 400, { ok: false, error: 'Issuer must start with https://' });
      if (!clientId) return jsonResponse(res, 400, { ok: false, error: 'Client ID is required.' });
      if (!clientSecret) return jsonResponse(res, 400, { ok: false, error: 'Client secret is required.' });
      if (!Number.isInteger(port) || port < 1 || port > 65535) return jsonResponse(res, 400, { ok: false, error: 'Sign-in page port must be 1–65535.' });
      if (port === managerPort) return jsonResponse(res, 400, { ok: false, error: `Port ${port} is used by the Site Manager.` });
      const clash = siteManager.config.sites.find(s => s.port === port);
      if (clash) return jsonResponse(res, 400, { ok: false, error: `Port ${port} is used by "${clash.name}".` });
      if (!SUBDOMAIN_RE.test(loginSubdomain)) return jsonResponse(res, 400, { ok: false, error: 'Public sign-in address may use only letters, numbers and hyphens.' });
      const subClash = siteManager.config.sites.find(s => s.tunnel && s.tunnel.subdomain === loginSubdomain);
      if (subClash) return jsonResponse(res, 400, { ok: false, error: `Tunnel address "${loginSubdomain}" is used by "${subClash.name}".` });
      if (!Number.isInteger(sessionHours) || sessionHours < 1 || sessionHours > 720) return jsonResponse(res, 400, { ok: false, error: 'Stay signed in must be 1–720 hours.' });

      // Catch typos now rather than when a visitor tries to sign in
      try {
        await sso.testIssuer(issuer);
      } catch (err) {
        return jsonResponse(res, 400, { ok: false, error: `Couldn't read the provider's settings at ${issuer}: ${err.message}` });
      }

      const oldPort = sso.settings().port;
      siteManager.stopTunnel(oldPort);
      siteManager.config.sso = { issuer, clientId, clientSecret, port, loginSubdomain, sessionHours };
      siteManager.writeConfig();
      const started = await sso.restart();
      if (!started) return jsonResponse(res, 500, { ok: false, error: `Saved, but the sign-in page couldn't start on port ${port} — is another program using it?` });

      // Sites already online keep working for internet visitors
      if (siteManager.config.sites.some(s => s.sso && siteManager.activeTunnels.has(s.port))) {
        await ensureHubTunnel(siteManager, readTunnelClient()).catch(err => console.error(`[sso] ${err.message}`));
      }
      jsonResponse(res, 200, ssoView(siteManager));
    });
    return;
  }

  if (req.method === 'POST' && parts[2] === 'signout-all' && parts.length === 3) {
    sso.signOutEveryone();
    console.log('[sso] Everyone was signed out from the Site Manager.');
    return jsonResponse(res, 200, { ok: true });
  }

  jsonResponse(res, 404, { ok: false, error: 'Not found' });
}

// ── Static file serving ───────────────────────────────────────────────────────

function serveStatic(res, urlPath) {
  if (urlPath.includes('..')) {
    res.writeHead(403, { 'Content-Type': 'text/plain' });
    return res.end('403 Forbidden');
  }
  const filePath = urlPath === '/'
    ? path.join(UI_ROOT, 'index.html')
    : path.join(UI_ROOT, urlPath.replace(/^\//, ''));

  fs.readFile(filePath, (err, data) => {
    if (err) {
      res.writeHead(404, { 'Content-Type': 'text/plain' });
      return res.end('404 Not Found');
    }
    res.writeHead(200, { 'Content-Type': getMime(path.extname(filePath)), 'Content-Length': data.length });
    res.end(data);
  });
}

// ── Helpers ───────────────────────────────────────────────────────────────────

function readJson(req, res, cb) {
  let body = '';
  req.on('data', chunk => { body += chunk; if (body.length > 1e6) req.destroy(); });
  req.on('error', () => jsonResponse(res, 400, { ok: false, error: 'Could not read request body' }));
  req.on('end', () => {
    let data;
    try { data = JSON.parse(body); } catch { return jsonResponse(res, 400, { ok: false, error: 'Invalid JSON' }); }
    Promise.resolve(cb(data)).catch(err => {
      if (!res.headersSent) jsonResponse(res, 500, { ok: false, error: err.message });
    });
  });
}

function jsonResponse(res, status, data) {
  const body = JSON.stringify(data);
  res.writeHead(status, {
    'Content-Type':   'application/json',
    'Content-Length': Buffer.byteLength(body),
    'Cache-Control':  'no-store',
  });
  res.end(body);
}

module.exports = { createManagerServer, SUBDOMAIN_RE };
