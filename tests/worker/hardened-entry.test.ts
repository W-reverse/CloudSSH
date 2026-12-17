import { describe, expect, it, vi } from 'vitest';
import hardenedWorker, { type HardenedEnv } from '../../src/worker/hardened-entry';

const VALID_AUD = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
const OWNER_EMAIL = 'owner@example.com';
const VALID_HASH =
  'pbkdf2$sha256$600000$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA';

function makeUserDbStub() {
  return {
    fetch: vi.fn(async (input: RequestInfo | URL) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url.includes('/internal/admin-github-binding')) {
        return Response.json({ binding: null });
      }
      if (url.includes('/internal/session/delete')) {
        return Response.json({ ok: true });
      }
      return Response.json({ ok: true });
    }),
  } as unknown as DurableObjectStub;
}

function makeEnv(overrides: Partial<HardenedEnv> = {}): HardenedEnv {
  const userDbStub = makeUserDbStub();
  return {
    SSH_SESSION: {} as DurableObjectNamespace,
    USER_DB: {
      idFromName: vi.fn((name: string) => name as unknown as DurableObjectId),
      get: vi.fn(() => userDbStub),
      getByName: vi.fn(() => userDbStub),
    } as unknown as DurableObjectNamespace,
    SSH_SHARE: {} as DurableObjectNamespace,
    MCP_EXECUTION: {} as DurableObjectNamespace,
    RDP_AUTHORITY: {} as DurableObjectNamespace,
    BASE_URL: 'https://ssh.example.com',
    REQUIRE_AUTH: 'true',
    IDLE_TIMEOUT: '15m',
    DEBUG_MODE: 'false',
    ALLOWED_ACCESS_AUD: VALID_AUD,
    ALLOWED_ACCESS_EMAIL: OWNER_EMAIL,
    ADMIN_PASSWORD_HASH: VALID_HASH,
    ...overrides,
  };
}

function makeCtx(aud = VALID_AUD, email: string | undefined = OWNER_EMAIL) {
  const getIdentity = vi.fn().mockResolvedValue(email ? { email } : {});
  return {
    access: { aud, getIdentity },
    waitUntil: vi.fn(),
  } as unknown as ExecutionContext;
}

describe('hardened-entry security controls', () => {
  it('blocks requests without Cloudflare Access context (fail closed)', async () => {
    const res = await hardenedWorker.fetch(new Request('https://ssh.example.com/api/config'), makeEnv());
    expect(res.status).toBe(403);
    expect(res.headers.get('X-Robots-Tag')).toContain('noindex');
    expect(res.headers.get('Cache-Control')).toBe('no-store');
  });

  it('blocks requests with mismatched Access AUD', async () => {
    const res = await hardenedWorker.fetch(
      new Request('https://ssh.example.com/api/config'),
      makeEnv(),
      makeCtx('wrong-aud', OWNER_EMAIL)
    );
    expect(res.status).toBe(403);
  });

  it('blocks requests with unauthorized Access email', async () => {
    const res = await hardenedWorker.fetch(
      new Request('https://ssh.example.com/api/config'),
      makeEnv(),
      makeCtx(VALID_AUD, 'attacker@example.com')
    );
    expect(res.status).toBe(403);
  });

  it('blocks requests with unexpected Host header / hostname', async () => {
    const res = await hardenedWorker.fetch(
      new Request('https://cloudssh.example.workers.dev/api/config'),
      makeEnv(),
      makeCtx()
    );
    expect(res.status).toBe(403);
  });

  it('blocks requests if ADMIN_PASSWORD_HASH is missing (fail closed)', async () => {
    const res = await hardenedWorker.fetch(
      new Request('https://ssh.example.com/api/config'),
      makeEnv({ ADMIN_PASSWORD_HASH: '' }),
      makeCtx()
    );
    expect(res.status).toBe(403);
  });

  it('blocks disabled surfaces: SSH sharing, MCP, RDP, and GitHub OAuth', async () => {
    const disabledUrls = [
      'https://ssh.example.com/api/share/claim',
      'https://ssh.example.com/api/shares/abc',
      'https://ssh.example.com/api/servers/1/shares',
      'https://ssh.example.com/api/ssh?share_ref=abc&share_ticket=def',
      'https://ssh.example.com/mcp',
      'https://ssh.example.com/api/mcp/config',
      'https://ssh.example.com/rdp/',
      'https://ssh.example.com/api/rdp/profiles',
      'https://ssh.example.com/api/auth/github',
      'https://ssh.example.com/api/auth/callback',
      'https://ssh.example.com/api/admin/github-binding',
    ];

    for (const url of disabledUrls) {
      const res = await hardenedWorker.fetch(new Request(url), makeEnv(), makeCtx());
      expect(res.status, `expected 404 for ${url}`).toBe(404);
      expect(res.headers.get('Cache-Control')).toBe('no-store');
    }
  });

  it('sanitizes /api/config and injects strict security headers for authorized owner', async () => {
    const ctx = makeCtx();
    const res = await hardenedWorker.fetch(
      new Request('https://ssh.example.com/api/config'),
      makeEnv(),
      ctx
    );
    expect(res.status).toBe(200);
    expect(res.headers.get('X-Robots-Tag')).toBe('noindex, nofollow, noarchive, nosnippet');
    expect(res.headers.get('X-Content-Type-Options')).toBe('nosniff');
    expect(res.headers.get('X-Frame-Options')).toBe('DENY');
    expect(res.headers.get('Referrer-Policy')).toBe('no-referrer');
    expect(res.headers.get('Strict-Transport-Security')).toContain('preload');
    expect(res.headers.get('Cache-Control')).toBe('no-store');

    const data = await res.json<Record<string, unknown>>();
    expect(data.authMode).toBe('password');
    expect(data.githubAuthRequired).toBe(true);
    expect(data.sshSharingEnabled).toBe(false);
    expect(data.rdpEnabled).toBe(false);
    expect(data.rdpConnectorEnabled).toBe(false);
    expect(data.githubAuthEnabled).toBe(false);
    expect(data.adminGitHubBindingEnabled).toBe(false);
    // Ensure getIdentity() is only invoked once per request
    expect((ctx.access as { getIdentity: ReturnType<typeof vi.fn> }).getIdentity).toHaveBeenCalledTimes(1);
  });

  it('adds hardened CSP and headers to root HTML response', async () => {
    const res = await hardenedWorker.fetch(
      new Request('https://ssh.example.com/'),
      makeEnv(),
      makeCtx()
    );
    expect(res.status).toBe(200);
    expect(res.headers.get('Content-Security-Policy')).toContain("form-action 'self'");
    expect(res.headers.get('X-Robots-Tag')).toContain('noindex');
    expect(res.headers.get('Permissions-Policy')).toContain('camera=()');
  });

  it('stores only HMAC-hashed session tokens in UserDBDO and enforces server-side 12h TTL', async () => {
    // 1. Test logout cookie keeps Max-Age=0 and gets SameSite=Strict
    const logoutRes = await hardenedWorker.fetch(
      new Request('https://ssh.example.com/api/auth/logout', { method: 'POST' }),
      makeEnv(),
      makeCtx()
    );
    expect(logoutRes.status).toBe(200);
    const logoutCookie = logoutRes.headers.get('Set-Cookie') || '';
    expect(logoutCookie).toContain('Max-Age=0');
    expect(logoutCookie).toContain('SameSite=Strict');

    // 2. Build stateful mock UserDBDO simulating real SQLite sessions table (7-day DB TTL)
    const keyBytes = new Uint8Array(32).fill(7);
    const keyB64 = Buffer.from(keyBytes).toString('base64url');
    const verifier = new Uint8Array(await crypto.subtle.digest('SHA-256', keyBytes));
    const verifierB64 = Buffer.from(verifier).toString('base64url');
    const saltB64 = Buffer.from(new Uint8Array(16).fill(1)).toString('base64url');
    const hash = `pbkdf2$sha256$600000$${saltB64}$${verifierB64}`;

    const storedSessionTokens = new Set<string>();
    const deletedSessionTokens: string[] = [];

    const customDbStub = {
      fetch: vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
        if (url.includes('/internal/admin-github-binding')) return Response.json({ binding: null });
        if (url.includes('/internal/login-throttle')) return Response.json({ allowed: true, retryAfterSec: 0 });
        if (url.includes('/internal/local-admin-user')) {
          return Response.json({ id: 1, github_id: -1, username: 'admin', avatar_url: null });
        }
        if (url.includes('/internal/session/create')) {
          const reqBody =
            typeof input === 'object' && 'json' in input
              ? await input.json<{ token: string }>()
              : JSON.parse(String(init?.body ?? '{}'));
          // Verify upstream UserDBDO proposed-token validation rule holds
          expect(reqBody.token.startsWith('-1:')).toBe(true);
          expect(/^[^:\s]+:[A-Za-z0-9_-]+(?::[A-Za-z0-9_-]+)?$/.test(reqBody.token)).toBe(true);
          storedSessionTokens.add(reqBody.token);
          return Response.json({
            token: reqBody.token,
            expires_at: new Date(Date.now() + 7 * 24 * 60 * 60 * 1000).toISOString(),
          });
        }
        if (url.includes('/internal/session/verify')) {
          const reqBody =
            typeof input === 'object' && 'json' in input
              ? await input.json<{ token: string }>()
              : JSON.parse(String(init?.body ?? '{}'));
          if (storedSessionTokens.has(reqBody.token)) {
            return Response.json({ id: 1, github_id: -1, username: 'admin', avatar_url: null });
          }
          return Response.json({ error: 'Invalid or expired session' }, { status: 401 });
        }
        if (url.includes('/internal/session/delete')) {
          const reqBody =
            typeof input === 'object' && 'json' in input
              ? await input.json<{ token: string }>()
              : JSON.parse(String(init?.body ?? '{}'));
          storedSessionTokens.delete(reqBody.token);
          deletedSessionTokens.push(reqBody.token);
          return Response.json({ success: true });
        }
        return Response.json({ ok: true });
      }),
    } as unknown as DurableObjectStub;

    const env = makeEnv({
      ADMIN_PASSWORD_HASH: hash,
      USER_DB: {
        idFromName: vi.fn((name: string) => name as unknown as DurableObjectId),
        get: vi.fn(() => customDbStub),
        getByName: vi.fn(() => customDbStub),
      } as unknown as DurableObjectNamespace,
    });

    vi.useFakeTimers();
    try {
      vi.setSystemTime(new Date('2026-12-17T00:00:00.000Z'));

      // 3. Login produces signed envelope cookie + hashed DB token only
      const loginRes = await hardenedWorker.fetch(
        new Request('https://ssh.example.com/api/auth/password/login', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Origin: 'https://ssh.example.com',
          },
          body: JSON.stringify({ key: keyB64 }),
        }),
        env,
        makeCtx()
      );
      expect(loginRes.status).toBe(200);
      const loginCookie = loginRes.headers.get('Set-Cookie') || '';
      expect(loginCookie).toContain('session=v1.');
      expect(loginCookie).toContain('Max-Age=43200');
      expect(loginCookie).toContain('SameSite=Strict');
      expect(loginCookie).toContain('HttpOnly');
      expect(loginCookie).toContain('Secure');

      const cookiePair = loginCookie.split(';')[0]; // session=v1.<exp>.<raw>.<mac>
      const cookieVal = cookiePair.slice('session='.length);
      const [ver, expStr, rawToken, macHex] = cookieVal.split('.');
      expect(ver).toBe('v1');
      expect(rawToken.startsWith('-1:')).toBe(true);
      expect(macHex).toMatch(/^[0-9a-f]{64}$/);

      // Database MUST store ONLY `-1:h:<64-hex>`, NEVER the raw token
      expect(storedSessionTokens.size).toBe(1);
      const [dbToken] = [...storedSessionTokens];
      expect(dbToken).toMatch(/^-1:h:[0-9a-f]{64}$/);
      expect(dbToken).not.toBe(rawToken);
      expect(dbToken).not.toContain(rawToken);

      // 4. Within 12h: authenticated /api/auth/me succeeds (preserving sibling cookies)
      const meOk = await hardenedWorker.fetch(
        new Request('https://ssh.example.com/api/auth/me', {
          headers: { Cookie: `CF_Authorization=eyJ.abc.def; ${cookiePair}` },
        }),
        env,
        makeCtx()
      );
      expect(meOk.status).toBe(200);

      // 5. Security attacks rejected before reaching UserDBDO:
      // 5a. Raw unsigned token rejected
      const rawReplay = await hardenedWorker.fetch(
        new Request('https://ssh.example.com/api/auth/me', {
          headers: { Cookie: `session=${rawToken}` },
        }),
        env,
        makeCtx()
      );
      expect(rawReplay.status).toBe(401);

      // 5b. Leaked DB hash replayed as cookie rejected
      const dbHashReplay = await hardenedWorker.fetch(
        new Request('https://ssh.example.com/api/auth/me', {
          headers: { Cookie: `session=${dbToken}` },
        }),
        env,
        makeCtx()
      );
      expect(dbHashReplay.status).toBe(401);

      // 5c. Tampered expiry timestamp rejected
      const tamperedExp = Number(expStr) + 60_000;
      const tamperedRes = await hardenedWorker.fetch(
        new Request('https://ssh.example.com/api/auth/me', {
          headers: { Cookie: `session=v1.${tamperedExp}.${rawToken}.${macHex}` },
        }),
        env,
        makeCtx()
      );
      expect(tamperedRes.status).toBe(401);

      // 5d. Duplicate session cookies rejected (cookie shadowing defense)
      const dupRes = await hardenedWorker.fetch(
        new Request('https://ssh.example.com/api/auth/me', {
          headers: { Cookie: `${cookiePair}; ${cookiePair}` },
        }),
        env,
        makeCtx()
      );
      expect(dupRes.status).toBe(401);

      // 6. Advance time past 12 hours (still well inside DB's 7-day TTL!):
      //    Server MUST reject with 401 AND schedule async purge of the DB row!
      vi.advanceTimersByTime(12 * 60 * 60 * 1000 + 1000);
      const waitUntilPromises: Promise<unknown>[] = [];
      const expiredCtx = makeCtx();
      (expiredCtx as unknown as { waitUntil: (p: Promise<unknown>) => void }).waitUntil = (p) => {
        waitUntilPromises.push(p);
      };
      const expiredRes = await hardenedWorker.fetch(
        new Request('https://ssh.example.com/api/auth/me', {
          headers: { Cookie: cookiePair },
        }),
        env,
        expiredCtx
      );
      expect(expiredRes.status).toBe(401);
      await Promise.all(waitUntilPromises);
      expect(deletedSessionTokens).toContain(dbToken);
      expect(storedSessionTokens.size).toBe(0);
    } finally {
      vi.useRealTimers();
    }
  });
});
