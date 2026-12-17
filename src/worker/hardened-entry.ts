import type { Env } from '../types';
import app from './index';

// Re-export Durable Object classes to stay 100% compatible with upstream migrations (v1..v6).
export { MCPExecutionDO, SSHSessionDO, SSHShareDO, UserDBDO } from './index';
export { RdpAuthorityDO } from './rdp-device-auth';

export interface HardenedEnv extends Env {
  ALLOWED_ACCESS_AUD?: string;
  ALLOWED_ACCESS_EMAIL?: string;
}

const SESSION_MAX_AGE_SECONDS = 12 * 60 * 60; // 12 hours
const SESSION_MAX_AGE_MS = SESSION_MAX_AGE_SECONDS * 1000;
const SESSION_CLOCK_SKEW_MS = 60 * 1000;
const ACCESS_IDENTITY_TIMEOUT_MS = 4000;

const BASE_SECURITY_HEADERS: Readonly<Record<string, string>> = {
  'X-Robots-Tag': 'noindex, nofollow, noarchive, nosnippet',
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
  'Strict-Transport-Security': 'max-age=31536000; includeSubDomains; preload',
  'Permissions-Policy':
    'camera=(), microphone=(), geolocation=(), payment=(), usb=(), serial=(), hid=(), bluetooth=()',
};

const HARDENED_HTML_CSP =
  "object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'";

const textEncoder = new TextEncoder();

function timingSafeEqualString(a: string, b: string): boolean {
  const aBytes = textEncoder.encode(a);
  const bBytes = textEncoder.encode(b);
  const maxLen = Math.max(aBytes.length, bBytes.length);
  let diff = aBytes.length ^ bBytes.length;
  for (let i = 0; i < maxLen; i++) {
    diff |= (aBytes[i] ?? 0) ^ (bBytes[i] ?? 0);
  }
  return diff === 0;
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

async function importSessionHmacKey(env: HardenedEnv): Promise<CryptoKey> {
  // Bound to both ADMIN_PASSWORD_HASH and ALLOWED_ACCESS_AUD (both Cloudflare Worker Secrets).
  // Rotating ADMIN_PASSWORD_HASH automatically rotates this key and invalidates all sessions.
  const material = `${env.ADMIN_PASSWORD_HASH?.trim() ?? ''}\n${env.ALLOWED_ACCESS_AUD?.trim() ?? ''}`;
  return crypto.subtle.importKey(
    'raw',
    textEncoder.encode(material),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
}

async function hmacHex(key: CryptoKey, message: string): Promise<string> {
  const sig = await crypto.subtle.sign('HMAC', key, textEncoder.encode(message));
  return bytesToHex(new Uint8Array(sig));
}

async function signCookieEnvelope(
  key: CryptoKey,
  expMs: number,
  rawToken: string
): Promise<string> {
  const mac = await hmacHex(key, `cloudssh:hardened-cookie:v1\n${expMs}\n${rawToken}`);
  return `v1.${expMs}.${rawToken}.${mac}`;
}

async function hashSessionTokenForDb(key: CryptoKey, rawToken: string): Promise<string | null> {
  const colonIdx = rawToken.indexOf(':');
  if (colonIdx <= 0) return null;
  const routePrefix = rawToken.slice(0, colonIdx);
  if (routePrefix !== '-1' && !/^[1-9]\d{0,15}$/.test(routePrefix)) return null;
  const digest = await hmacHex(key, `cloudssh:hardened-session-db:v1\n${rawToken}`);
  // Matches upstream UserDBDO proposed-token format: `<github_id>:h:<64-hex>`
  return `${routePrefix}:h:${digest}`;
}

type UnwrapCookieResult = {
  cookieHeader: string | null;
  changed: boolean;
  rejectedReason?: 'invalid_envelope' | 'expired' | 'duplicate_session';
  expiredRawToken?: string;
};

async function unwrapIncomingSessionCookie(
  cookieHeader: string | null,
  hmacKey: CryptoKey
): Promise<UnwrapCookieResult> {
  if (!cookieHeader) return { cookieHeader: null, changed: false };

  const parts = cookieHeader.split(';');
  const otherParts: string[] = [];
  const sessionValues: string[] = [];

  for (const rawPart of parts) {
    const trimmed = rawPart.trim();
    if (!trimmed) continue;
    const eqIdx = trimmed.indexOf('=');
    if (eqIdx === -1) {
      otherParts.push(trimmed);
      continue;
    }
    const name = trimmed.slice(0, eqIdx).trim();
    const value = trimmed.slice(eqIdx + 1).trim();
    if (name === 'session') {
      sessionValues.push(value);
    } else {
      otherParts.push(trimmed);
    }
  }

  if (sessionValues.length === 0) {
    return { cookieHeader, changed: false };
  }

  const rebuiltWithoutSession = otherParts.length > 0 ? otherParts.join('; ') : null;

  // Reject duplicate session cookies to prevent cookie-shadowing parser differentials.
  if (sessionValues.length > 1) {
    return {
      cookieHeader: rebuiltWithoutSession,
      changed: true,
      rejectedReason: 'duplicate_session',
    };
  }

  const envelope = sessionValues[0];
  const segments = envelope.split('.');
  if (segments.length !== 4 || segments[0] !== 'v1') {
    return {
      cookieHeader: rebuiltWithoutSession,
      changed: true,
      rejectedReason: 'invalid_envelope',
    };
  }

  const [, expStr, rawToken, macHex] = segments;
  if (
    !/^\d{13,16}$/.test(expStr) ||
    !/^[0-9a-f]{64}$/.test(macHex) ||
    rawToken.length === 0 ||
    rawToken.length > 192 ||
    /[\s;.]/.test(rawToken)
  ) {
    return {
      cookieHeader: rebuiltWithoutSession,
      changed: true,
      rejectedReason: 'invalid_envelope',
    };
  }

  const expMs = Number(expStr);
  if (!Number.isSafeInteger(expMs)) {
    return {
      cookieHeader: rebuiltWithoutSession,
      changed: true,
      rejectedReason: 'invalid_envelope',
    };
  }

  const expectedMac = await hmacHex(hmacKey, `cloudssh:hardened-cookie:v1\n${expMs}\n${rawToken}`);
  if (!timingSafeEqualString(macHex, expectedMac)) {
    return {
      cookieHeader: rebuiltWithoutSession,
      changed: true,
      rejectedReason: 'invalid_envelope',
    };
  }

  const now = Date.now();
  // Enforce strict server-side 12-hour TTL (and reject absurd far-future timestamps).
  if (now >= expMs || expMs - now > SESSION_MAX_AGE_MS + SESSION_CLOCK_SKEW_MS) {
    return {
      cookieHeader: rebuiltWithoutSession,
      changed: true,
      rejectedReason: 'expired',
      expiredRawToken: rawToken,
    };
  }

  const rebuiltWithRaw = [...otherParts, `session=${rawToken}`].join('; ');
  return { cookieHeader: rebuiltWithRaw, changed: true };
}

function wrapUserDbStub(stub: DurableObjectStub, hmacKey: CryptoKey): DurableObjectStub {
  return new Proxy(stub, {
    get(target, prop) {
      if (prop === 'fetch') {
        return async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
          const urlStr =
            typeof input === 'string'
              ? input
              : input instanceof URL
                ? input.toString()
                : input.url;
          const method = (init?.method ?? (input instanceof Request ? input.method : 'GET')).toUpperCase();

          let pathname = '';
          try {
            pathname = new URL(urlStr).pathname;
          } catch {
            return target.fetch(input, init);
          }

          if (
            method !== 'POST' ||
            (pathname !== '/internal/session/create' &&
              pathname !== '/internal/session/verify' &&
              pathname !== '/internal/session/delete')
          ) {
            return target.fetch(input, init);
          }

          let body: Record<string, unknown>;
          try {
            if (init?.body !== undefined && init.body !== null) {
              body = JSON.parse(String(init.body)) as Record<string, unknown>;
            } else if (input instanceof Request) {
              body = (await input.json()) as Record<string, unknown>;
            } else {
              body = {};
            }
          } catch {
            return Response.json({ error: 'Invalid session request body' }, { status: 400 });
          }

          const rawToken = typeof body.token === 'string' ? body.token : '';
          const dbToken = await hashSessionTokenForDb(hmacKey, rawToken);
          if (!dbToken) {
            if (pathname === '/internal/session/verify') {
              return Response.json({ error: 'Invalid or expired session' }, { status: 401 });
            }
            if (pathname === '/internal/session/delete') {
              return Response.json({ success: true });
            }
            return Response.json({ error: 'Invalid session token' }, { status: 400 });
          }

          const forwardedReq = new Request(urlStr, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ ...body, token: dbToken }),
          });
          const res = await target.fetch(forwardedReq);

          if (pathname === '/internal/session/create' && res.ok) {
            const created = await res.json<{ token?: string; expires_at?: string }>();
            if (created.token !== dbToken) {
              return Response.json({ error: 'Session storage integrity error' }, { status: 500 });
            }
            // Return the raw token to auth.ts so Set-Cookie is then signed by applyResponseHardening;
            // only the HMAC-SHA256 hash (`-1:h:<hex>`) was persisted in UserDBDO SQLite.
            return Response.json({
              ...created,
              token: rawToken,
              expires_at: new Date(Date.now() + SESSION_MAX_AGE_MS).toISOString(),
            });
          }

          return res;
        };
      }

      const value = Reflect.get(target, prop, target);
      return typeof value === 'function' ? value.bind(target) : value;
    },
  });
}

function wrapUserDbNamespace(
  ns: DurableObjectNamespace,
  hmacKey: CryptoKey
): DurableObjectNamespace {
  return new Proxy(ns, {
    get(target, prop) {
      if (prop === 'get' || prop === 'getByName') {
        const original = Reflect.get(target, prop, target) as (...args: unknown[]) => DurableObjectStub;
        return (...args: unknown[]) => wrapUserDbStub(original.apply(target, args), hmacKey);
      }
      const value = Reflect.get(target, prop, target);
      return typeof value === 'function' ? value.bind(target) : value;
    },
  });
}

function makeHardenedJson(body: Record<string, unknown>, status: number): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=UTF-8',
      'Cache-Control': 'no-store',
      ...BASE_SECURITY_HEADERS,
    },
  });
}

function isDisabledRoute(url: URL): boolean {
  const path = url.pathname;

  // 1. Disable one-time SSH sharing (creation, listing, claiming, auditing, WS claim attach)
  if (
    path === '/api/share/claim' ||
    path === '/api/shares' ||
    path.startsWith('/api/shares/') ||
    /^\/api\/servers\/\d+\/shares(?:\/|$)/.test(path)
  ) {
    return true;
  }
  if (path === '/api/ssh' && (url.searchParams.has('share_ref') || url.searchParams.has('share_ticket'))) {
    return true;
  }

  // 2. Disable external MCP execution & management endpoints
  if (path === '/mcp' || path.startsWith('/mcp/') || path === '/api/mcp' || path.startsWith('/api/mcp/')) {
    return true;
  }

  // 3. Disable Windows RDP routes & preview endpoints
  if (
    path === '/rdp' ||
    path.startsWith('/rdp/') ||
    path === '/api/rdp' ||
    path.startsWith('/api/rdp/') ||
    path === '/__rdp-preview' ||
    path.startsWith('/__rdp-preview/')
  ) {
    return true;
  }

  // 4. Disable GitHub OAuth & Admin GitHub binding routes (strict standalone password + Access mode)
  if (
    path === '/api/auth/github' ||
    path === '/api/auth/callback' ||
    path === '/api/admin/github-binding' ||
    path.startsWith('/api/admin/github-binding/')
  ) {
    return true;
  }

  return false;
}

async function hardenSessionCookie(cookie: string, hmacKey: CryptoKey): Promise<string> {
  if (!/^session=/i.test(cookie.trim())) return cookie;

  // Keep logout cookie clearing (Max-Age=0) intact, only harden SameSite/flags
  const isClearing = /;\s*Max-Age=0(?:\s*;|$)/i.test(cookie);
  let hardened = cookie;

  if (!isClearing) {
    const match = /^(\s*session=)([^;]*)(.*)$/i.exec(hardened);
    if (match && match[2].trim()) {
      const rawToken = match[2].trim();
      const expMs = Date.now() + SESSION_MAX_AGE_MS;
      const signedValue = await signCookieEnvelope(hmacKey, expMs, rawToken);
      hardened = `${match[1]}${signedValue}${match[3]}`;
    }

    if (/;\s*Max-Age=\d+/i.test(hardened)) {
      hardened = hardened.replace(/;\s*Max-Age=\d+/i, `; Max-Age=${SESSION_MAX_AGE_SECONDS}`);
    } else {
      hardened += `; Max-Age=${SESSION_MAX_AGE_SECONDS}`;
    }
  }

  if (/;\s*SameSite=[A-Za-z]+/i.test(hardened)) {
    hardened = hardened.replace(/;\s*SameSite=[A-Za-z]+/i, '; SameSite=Strict');
  } else {
    hardened += '; SameSite=Strict';
  }

  if (!/;\s*HttpOnly(?:\s*;|$)/i.test(hardened)) {
    hardened += '; HttpOnly';
  }
  if (!/;\s*Secure(?:\s*;|$)/i.test(hardened)) {
    hardened += '; Secure';
  }

  return hardened;
}

type HeadersWithMultiSetCookie = Headers & {
  getSetCookie?: () => string[];
  getAll?: (name: string) => string[];
};

function getSetCookies(headers: Headers): string[] {
  const multi = headers as HeadersWithMultiSetCookie;
  if (typeof multi.getSetCookie === 'function') {
    return multi.getSetCookie();
  }
  if (typeof multi.getAll === 'function') {
    return multi.getAll('Set-Cookie');
  }
  const single = headers.get('Set-Cookie');
  return single ? [single] : [];
}

async function applyResponseHardening(
  response: Response,
  url: URL,
  hmacKey: CryptoKey
): Promise<Response> {
  // Never wrap or recreate WebSocket 101 Switching Protocols responses.
  if (response.status === 101 || (response as Response & { webSocket?: WebSocket | null }).webSocket) {
    return response;
  }

  const headers = new Headers(response.headers);

  for (const [key, value] of Object.entries(BASE_SECURITY_HEADERS)) {
    headers.set(key, value);
  }

  const contentType = headers.get('Content-Type') || '';
  if (contentType.toLowerCase().includes('text/html')) {
    headers.set('Content-Security-Policy', HARDENED_HTML_CSP);
  }

  if (url.pathname.startsWith('/api/')) {
    headers.set('Cache-Control', 'no-store');
  }

  const cookies = getSetCookies(response.headers);
  if (cookies.length > 0) {
    headers.delete('Set-Cookie');
    for (const cookie of cookies) {
      headers.append('Set-Cookie', await hardenSessionCookie(cookie, hmacKey));
    }
  }

  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

async function verifyHardenedAccess(
  request: Request,
  url: URL,
  env: HardenedEnv,
  ctx?: Pick<ExecutionContext, 'access'>
): Promise<{ ok: true; identity: Awaited<ReturnType<NonNullable<ExecutionContext['access']>['getIdentity']>> } | { ok: false; reason: string }> {
  // 1. Require exact expected hostname when BASE_URL is configured (blocks unexpected routes)
  if (env.BASE_URL) {
    try {
      const expectedHost = new URL(env.BASE_URL).host.toLowerCase();
      if (url.host.toLowerCase() !== expectedHost) {
        return { ok: false, reason: 'host_mismatch' };
      }
    } catch {
      return { ok: false, reason: 'invalid_base_url' };
    }
  }

  // 2. Fail closed if hardening env vars or admin password hash are missing
  const expectedAud = env.ALLOWED_ACCESS_AUD?.trim() ?? '';
  const expectedEmail = env.ALLOWED_ACCESS_EMAIL?.trim().toLowerCase() ?? '';
  const adminHash = env.ADMIN_PASSWORD_HASH?.trim() ?? '';
  if (!expectedAud || !expectedEmail || !adminHash) {
    return { ok: false, reason: 'hardening_misconfigured' };
  }

  // 3. Verify Cloudflare native runtime Access context (never trust raw HTTP headers)
  const access = ctx?.access;
  if (!access || typeof access.aud !== 'string' || !timingSafeEqualString(access.aud, expectedAud)) {
    return { ok: false, reason: 'access_aud_invalid' };
  }

  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    const identity = await Promise.race([
      access.getIdentity(),
      new Promise<undefined>((resolve) => {
        timer = setTimeout(() => resolve(undefined), ACCESS_IDENTITY_TIMEOUT_MS);
      }),
    ]);
    const actualEmail =
      typeof identity?.email === 'string' ? identity.email.trim().toLowerCase() : '';
    if (!actualEmail || !timingSafeEqualString(actualEmail, expectedEmail)) {
      return { ok: false, reason: 'access_email_denied' };
    }
    return { ok: true, identity };
  } catch {
    return { ok: false, reason: 'access_identity_error' };
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
}

export default {
  async fetch(
    request: Request,
    env: HardenedEnv,
    ctx?: Pick<ExecutionContext, 'access'> & Partial<Pick<ExecutionContext, 'waitUntil'>>
  ): Promise<Response> {
    let url: URL;
    try {
      url = new URL(request.url);
    } catch {
      return makeHardenedJson({ error: 'Bad Request' }, 400);
    }

    // Enforce HTTPS in production
    if (url.protocol !== 'https:') {
      return makeHardenedJson({ error: 'HTTPS Required' }, 403);
    }

    // Layer 1: Mandatory Cloudflare Access verification (AUD + owner email)
    const gate = await verifyHardenedAccess(request, url, env, ctx);
    if (!gate.ok) {
      console.warn(JSON.stringify({ event: 'hardened_gate_denied', reason: gate.reason, path: url.pathname }));
      return makeHardenedJson({ error: 'Forbidden' }, 403);
    }

    // Layer 2: Block disabled high-risk surfaces before reaching upstream router
    if (isDisabledRoute(url)) {
      return makeHardenedJson({ error: 'Not Found' }, 404);
    }

    // Layer 3: Derive per-secret HMAC key for server-side 12h session TTL & hashed DB session storage
    const hmacKey = await importSessionHmacKey(env);
    const wrappedUserDb = wrapUserDbNamespace(env.USER_DB, hmacKey);
    const hardenedEnv = new Proxy(env, {
      get(target, prop) {
        if (prop === 'USER_DB') return wrappedUserDb;
        const value = Reflect.get(target, prop, target);
        return typeof value === 'function' ? value.bind(target) : value;
      },
    });

    // Verify and unwrap incoming signed session cookie before forwarding to upstream app
    let forwardedRequest = request;
    const unwrapped = await unwrapIncomingSessionCookie(request.headers.get('Cookie'), hmacKey);
    if (unwrapped.changed) {
      const headers = new Headers(request.headers);
      if (unwrapped.cookieHeader) {
        headers.set('Cookie', unwrapped.cookieHeader);
      } else {
        headers.delete('Cookie');
      }
      forwardedRequest = new Request(request, { headers });
    }
    if (unwrapped.rejectedReason) {
      console.warn(
        JSON.stringify({
          event: 'hardened_session_rejected',
          reason: unwrapped.rejectedReason,
          path: url.pathname,
        })
      );
      // Best-effort async purge of expired session row from UserDBDO SQLite
      if (unwrapped.rejectedReason === 'expired' && unwrapped.expiredRawToken) {
        const routePrefix = unwrapped.expiredRawToken.split(':')[0];
        if (routePrefix === '-1') {
          const cleanup = wrappedUserDb
            .get(wrappedUserDb.idFromName(routePrefix))
            .fetch(
              new Request('http://internal/internal/session/delete', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ token: unwrapped.expiredRawToken }),
              })
            )
            .catch(() => null);
          if (typeof ctx?.waitUntil === 'function') {
            ctx.waitUntil(cleanup);
          }
        }
      }
    }

    // Reuse the verified Access identity for this invocation to avoid duplicate getIdentity() calls
    const forwardedCtx: Pick<ExecutionContext, 'access'> & Partial<Pick<ExecutionContext, 'waitUntil'>> = {
      access: ctx?.access
        ? {
            aud: ctx.access.aud,
            getIdentity: () => Promise.resolve(gate.identity),
          }
        : undefined,
      waitUntil: typeof ctx?.waitUntil === 'function' ? ctx.waitUntil.bind(ctx) : undefined,
    };

    // Invoke upstream CloudSSH without rdpAssets (disables RDP completely and avoids bundling WASM)
    let response = await app.fetch(forwardedRequest, hardenedEnv, forwardedCtx);

    // Layer 4: Sanitize /api/config so frontend cleanly hides disabled features
    if (url.pathname === '/api/config' && response.status === 200) {
      try {
        const config = await response.json<Record<string, unknown>>();
        config.sshSharingEnabled = false;
        config.rdpEnabled = false;
        config.rdpConnectorEnabled = false;
        config.adminGitHubBindingEnabled = false;
        config.githubAuthEnabled = false;
        response = Response.json(config, { status: 200 });
      } catch {
        return makeHardenedJson({ error: 'Internal Server Error' }, 500);
      }
    }

    // Layer 5: Sign & tighten session cookies and inject strict security headers
    return applyResponseHardening(response, url, hmacKey);
  },
};
