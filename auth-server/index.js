'use strict';

const crypto = require('crypto');
const express = require('express');

const PORT = Number(process.env.PORT) || 3000;
const DISCORD_CLIENT_ID = process.env.DISCORD_CLIENT_ID || '';
const DISCORD_CLIENT_SECRET = process.env.DISCORD_CLIENT_SECRET || '';
const DISCORD_BOT_TOKEN = process.env.DISCORD_BOT_TOKEN || '';
const DISCORD_GUILD_ID = process.env.DISCORD_GUILD_ID || '';
const SESSION_SECRET = process.env.SESSION_SECRET || '';
const REDIRECT_URI = process.env.REDIRECT_URI || '';
const REQUIRED_ROLE_IDS = (process.env.REQUIRED_ROLE_IDS || '')
  .split(',')
  .map((id) => id.trim())
  .filter(Boolean);

const STATE_TTL_MS = 5 * 60 * 1000;
const SESSION_TTL_MS = 30 * 60 * 1000;

function hasRequiredConfig() {
  return Boolean(
    DISCORD_CLIENT_ID &&
    DISCORD_CLIENT_SECRET &&
    DISCORD_BOT_TOKEN &&
    DISCORD_GUILD_ID &&
    SESSION_SECRET &&
    REDIRECT_URI &&
    REQUIRED_ROLE_IDS.length > 0
  );
}

function base64UrlEncode(input) {
  return Buffer.from(input)
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/g, '');
}

function base64UrlDecode(input) {
  const normalized = input.replace(/-/g, '+').replace(/_/g, '/');
  const pad = normalized.length % 4 === 0 ? '' : '='.repeat(4 - (normalized.length % 4));
  return Buffer.from(normalized + pad, 'base64').toString('utf8');
}

function signPayload(payloadObj) {
  const encoded = base64UrlEncode(JSON.stringify(payloadObj));
  const sig = crypto
    .createHmac('sha256', SESSION_SECRET)
    .update(encoded)
    .digest();
  return `${encoded}.${base64UrlEncode(sig)}`;
}

function verifySignedPayload(token) {
  if (typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 2) return null;

  const [encoded, sigB64] = parts;
  if (!encoded || !sigB64) return null;

  const expectedSig = crypto
    .createHmac('sha256', SESSION_SECRET)
    .update(encoded)
    .digest();
  const expectedB64 = base64UrlEncode(expectedSig);

  const a = Buffer.from(sigB64, 'utf8');
  const b = Buffer.from(expectedB64, 'utf8');
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return null;
  }

  let payload;
  try {
    payload = JSON.parse(base64UrlDecode(encoded));
  } catch {
    return null;
  }

  if (!payload || typeof payload.exp !== 'number' || Date.now() > payload.exp) {
    return null;
  }
  return payload;
}

function escapeHtml(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function renderErrorPage(title, message) {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>${escapeHtml(title)}</title>
  <style>
    body { margin: 0; min-height: 100vh; display: flex; align-items: center; justify-content: center;
           background: #0b0814; color: #f5f3ff; font-family: 'Segoe UI', sans-serif; }
    .card { width: 420px; padding: 28px; border-radius: 16px;
            background: rgba(24, 18, 42, 0.96); border: 1px solid rgba(244, 63, 94, 0.4);
            box-shadow: 0 24px 60px rgba(0, 0, 0, 0.6); }
    h1 { margin: 0 0 10px; font-size: 18px; color: #fda4af; }
    p { margin: 0; font-size: 13px; line-height: 1.6; color: #c4b5fd; }
  </style>
</head>
<body>
  <div class="card">
    <h1>${escapeHtml(title)}</h1>
    <p>${escapeHtml(message)}</p>
  </div>
</body>
</html>`;
}

async function checkDiscordGuildRole(userId) {
  const url = `https://discord.com/api/v10/guilds/${encodeURIComponent(DISCORD_GUILD_ID)}/members/${encodeURIComponent(userId)}`;
  const res = await fetch(url, {
    method: 'GET',
    headers: {
      Authorization: `Bot ${DISCORD_BOT_TOKEN}`,
    },
  });

  if (res.status === 404) {
    return { ok: false, status: 403, reason: 'User is not a member of the required Discord server.' };
  }
  if (!res.ok) {
    return { ok: false, status: 502, reason: `Discord guild check failed (${res.status}).` };
  }

  const member = await res.json();
  const roles = Array.isArray(member.roles) ? member.roles : [];
  const hasRole = REQUIRED_ROLE_IDS.some((reqId) => roles.includes(reqId));
  if (!hasRole) {
    return { ok: false, status: 403, reason: 'Missing required Discord role for STARLIGHT access.' };
  }

  return { ok: true, status: 200, roles };
}

const app = express();
app.disable('x-powered-by');
app.use(express.json({ limit: '16kb' }));

app.get('/health', (_req, res) => {
  res.json({ ok: true });
});

app.get('/auth/discord/login', (req, res) => {
  if (!hasRequiredConfig()) {
    return res.status(500).send(renderErrorPage('Server Misconfigured', 'Auth environment variables are incomplete.'));
  }

  const state = typeof req.query.state === 'string' ? req.query.state.trim() : '';
  const port = Number(req.query.port);

  if (!state || state.length > 128 || !/^[a-zA-Z0-9_-]+$/.test(state)) {
    return res.status(400).send(renderErrorPage('Invalid Request', 'Missing or invalid CSRF state parameter.'));
  }
  if (!Number.isInteger(port) || port < 1024 || port > 65535) {
    return res.status(400).send(renderErrorPage('Invalid Port', 'Loopback callback port must be between 1024 and 65535.'));
  }

  const signedState = signPayload({
    s: state,
    p: port,
    exp: Date.now() + STATE_TTL_MS,
  });

  const params = new URLSearchParams({
    client_id: DISCORD_CLIENT_ID,
    redirect_uri: REDIRECT_URI,
    response_type: 'code',
    scope: 'identify',
    state: signedState,
  });

  return res.redirect(`https://discord.com/api/oauth2/authorize?${params.toString()}`);
});

app.get('/auth/discord/callback', async (req, res) => {
  if (!hasRequiredConfig()) {
    return res.status(500).send(renderErrorPage('Server Misconfigured', 'Auth environment variables are incomplete.'));
  }

  const code = typeof req.query.code === 'string' ? req.query.code : '';
  const signedState = typeof req.query.state === 'string' ? req.query.state : '';

  const statePayload = verifySignedPayload(signedState);
  if (!statePayload || typeof statePayload.s !== 'string' || !Number.isInteger(statePayload.p)) {
    return res.status(400).send(renderErrorPage('Invalid Session State', 'The login state expired or failed verification. Please retry from STARLIGHT.'));
  }

  if (!code) {
    return res.status(400).send(renderErrorPage('Authorization Cancelled', 'Discord did not return an authorization code.'));
  }

  try {
    const tokenRes = await fetch('https://discord.com/api/oauth2/token', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      body: new URLSearchParams({
        client_id: DISCORD_CLIENT_ID,
        client_secret: DISCORD_CLIENT_SECRET,
        grant_type: 'authorization_code',
        code,
        redirect_uri: REDIRECT_URI,
      }).toString(),
    });

    if (!tokenRes.ok) {
      return res.status(401).send(renderErrorPage('Discord Token Exchange Failed', 'Could not exchange authorization code with Discord.'));
    }

    const tokenJson = await tokenRes.json();
    const accessToken = tokenJson.access_token;
    if (!accessToken) {
      return res.status(401).send(renderErrorPage('Discord Token Missing', 'Discord returned no access token.'));
    }

    const userRes = await fetch('https://discord.com/api/users/@me', {
      method: 'GET',
      headers: {
        Authorization: `Bearer ${accessToken}`,
      },
    });

    if (!userRes.ok) {
      return res.status(401).send(renderErrorPage('Profile Fetch Failed', 'Could not read your Discord profile.'));
    }

    const userJson = await userRes.json();
    const userId = userJson.id;
    const username = userJson.username || userJson.global_name || 'Member';
    if (!userId) {
      return res.status(401).send(renderErrorPage('Invalid Profile', 'Discord profile did not include a user ID.'));
    }

    const roleCheck = await checkDiscordGuildRole(userId);
    if (!roleCheck.ok) {
      return res.status(roleCheck.status).send(renderErrorPage('Access Denied', roleCheck.reason));
    }

    const sessionToken = signPayload({
      sub: userId,
      user: username,
      iat: Date.now(),
      exp: Date.now() + SESSION_TTL_MS,
    });

    const callbackUrl = new URL(`http://127.0.0.1:${statePayload.p}/callback`);
    callbackUrl.searchParams.set('token', sessionToken);
    callbackUrl.searchParams.set('user', username);
    callbackUrl.searchParams.set('state', statePayload.s);

    return res.redirect(callbackUrl.toString());
  } catch (err) {
    console.error('[auth/callback] error:', err && err.message ? err.message : err);
    return res.status(500).send(renderErrorPage('Authentication Error', 'An unexpected error occurred while verifying your Discord account.'));
  }
});

app.post('/auth/verify', async (req, res) => {
  if (!hasRequiredConfig()) {
    return res.status(500).json({ ok: false, error: 'server_misconfigured' });
  }

  let token = '';
  if (req.body && typeof req.body.token === 'string') {
    token = req.body.token.trim();
  } else if (typeof req.headers.authorization === 'string' && req.headers.authorization.startsWith('Bearer ')) {
    token = req.headers.authorization.slice(7).trim();
  }

  const payload = verifySignedPayload(token);
  if (!payload || typeof payload.sub !== 'string') {
    return res.status(401).json({ ok: false, error: 'invalid_or_expired_token' });
  }

  try {
    const roleCheck = await checkDiscordGuildRole(payload.sub);
    if (!roleCheck.ok) {
      return res.status(roleCheck.status).json({ ok: false, error: 'role_revoked_or_missing' });
    }
    return res.json({
      ok: true,
      userId: payload.sub,
      username: payload.user || 'Member',
      exp: payload.exp,
    });
  } catch (err) {
    console.error('[auth/verify] error:', err && err.message ? err.message : err);
    return res.status(502).json({ ok: false, error: 'discord_verification_unavailable' });
  }
});

app.listen(PORT, () => {
  console.log(`STARLIGHT auth server listening on port ${PORT}`);
});
