import type { Env } from '../types';
import app from './index';

// Re-export Durable Object classes to stay 100% compatible with upstream migrations (v1..v6).
export { MCPExecutionDO, SSHSessionDO, SSHShareDO, UserDBDO } from './index';
export { RdpAuthorityDO } from './rdp-device-auth';

export interface HardenedEnv extends Env {
  ALLOWED_ACCESS_AUD?: string;
  ALLOWED_ACCESS_EMAIL?: string;
  ALLOWED_CF_TEAM?: string;
}

const ACCESS_IDENTITY_TIMEOUT_MS = 4000;
const CF_TEAM_NAME_RE = /^[a-z0-9-]+$/;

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

function normalizeTeamName(raw: string): string | null {
  const cleaned = raw
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, '')
    .replace(/\.cloudflareaccess\.com$/, '');
  if (!cleaned || cleaned.length > 64 || !CF_TEAM_NAME_RE.test(cleaned)) {
    return null;
  }
  return cleaned;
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

  // 4. Disable password login, GitHub OAuth, and Admin GitHub binding (strict cf_access mode)
  if (
    path === '/api/auth/password/login' ||
    path === '/api/auth/github' ||
    path === '/api/auth/callback' ||
    path === '/api/admin/github-binding' ||
    path.startsWith('/api/admin/github-binding/')
  ) {
    return true;
  }

  return false;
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

function hardenCookieAttributes(cookie: string): string {
  if (!/^session=/i.test(cookie.trim())) return cookie;
  let hardened = cookie;
  if (/;\s*SameSite=[A-Za-z]+/i.test(hardened)) {
    hardened = hardened.replace(/;\s*SameSite=[A-Za-z]+/i, '; SameSite=Strict');
  } else {
    hardened += '; SameSite=Strict';
  }
  if (!/;\s*HttpOnly(?:\s*;|$)/i.test(hardened)) hardened += '; HttpOnly';
  if (!/;\s*Secure(?:\s*;|$)/i.test(hardened)) hardened += '; Secure';
  return hardened;
}

function applyResponseHardening(response: Response, url: URL): Response {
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
      headers.append('Set-Cookie', hardenCookieAttributes(cookie));
    }
  }

  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

async function verifyHardenedAccess(
  url: URL,
  env: HardenedEnv,
  ctx?: Pick<ExecutionContext, 'access'>
): Promise<
  | {
      ok: true;
      identity: Awaited<ReturnType<NonNullable<ExecutionContext['access']>['getIdentity']>>;
    }
  | { ok: false; reason: string }
> {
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

  // 2. Enforce strict cf_access mode (fail closed if misconfigured or if password mode overrides it)
  const expectedAud = env.ALLOWED_ACCESS_AUD?.trim() ?? '';
  const expectedEmail = env.ALLOWED_ACCESS_EMAIL?.trim().toLowerCase() ?? '';
  if (
    env.CF_ACCESS !== 'true' ||
    !expectedAud ||
    !expectedEmail ||
    (env.ADMIN_PASSWORD_HASH && env.ADMIN_PASSWORD_HASH.trim() !== '')
  ) {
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

async function sanitizeSshCaSignRequest(
  request: Request,
  url: URL,
  env: HardenedEnv
): Promise<{ ok: true; request: Request } | { ok: false; response: Response }> {
  if (request.headers.get('Origin') !== url.origin) {
    return { ok: false, response: makeHardenedJson({ error: 'Forbidden' }, 403) };
  }

  let body: { publicKey?: unknown; teamName?: unknown; token?: unknown };
  try {
    body = await request.json<{ publicKey?: unknown; teamName?: unknown; token?: unknown }>();
  } catch {
    return { ok: false, response: makeHardenedJson({ error: 'Invalid JSON body' }, 400) };
  }

  const requestedTeam =
    typeof body.teamName === 'string' ? normalizeTeamName(body.teamName) : null;
  if (!requestedTeam) {
    return { ok: false, response: makeHardenedJson({ error: 'Invalid team name' }, 400) };
  }

  // Pin Cloudflare Zero Trust team domain when ALLOWED_CF_TEAM secret is configured
  const expectedTeamRaw = env.ALLOWED_CF_TEAM?.trim() ?? '';
  if (expectedTeamRaw) {
    const expectedTeam = normalizeTeamName(expectedTeamRaw);
    if (!expectedTeam || !timingSafeEqualString(requestedTeam, expectedTeam)) {
      console.warn(JSON.stringify({ event: 'hardened_ssh_ca_denied', reason: 'team_mismatch' }));
      return { ok: false, response: makeHardenedJson({ error: 'Forbidden team' }, 403) };
    }
  }

  // Strip any body-supplied token so signing always uses the authenticated Access JWT from request headers/cookies
  const headers = new Headers(request.headers);
  headers.set('Content-Type', 'application/json');
  const cleanRequest = new Request(request.url, {
    method: 'POST',
    headers,
    body: JSON.stringify({
      publicKey: body.publicKey,
      teamName: requestedTeam,
    }),
  });
  return { ok: true, request: cleanRequest };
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

    // Layer 1: Mandatory Cloudflare Access verification (AUD + owner email + strict cf_access mode)
    const gate = await verifyHardenedAccess(url, env, ctx);
    if (!gate.ok) {
      console.warn(JSON.stringify({ event: 'hardened_gate_denied', reason: gate.reason, path: url.pathname }));
      return makeHardenedJson({ error: 'Forbidden' }, 403);
    }

    // Layer 2: Block disabled high-risk surfaces before reaching upstream router
    if (isDisabledRoute(url)) {
      return makeHardenedJson({ error: 'Not Found' }, 404);
    }

    // Layer 3: Pin Cloudflare SSH CA signing requests to the configured Zero Trust team
    let forwardedRequest = request;
    if (url.pathname === '/api/cf-ssh-ca/sign' && request.method === 'POST') {
      const sanitized = await sanitizeSshCaSignRequest(request, url, env);
      if (!sanitized.ok) return sanitized.response;
      forwardedRequest = sanitized.request;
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
    let response = await app.fetch(forwardedRequest, env, forwardedCtx);

    // Layer 4: Sanitize /api/config so frontend cleanly hides disabled features while enabling CF SSH CA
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

    // Layer 5: Inject strict security headers on all non-WebSocket responses
    return applyResponseHardening(response, url);
  },
};
