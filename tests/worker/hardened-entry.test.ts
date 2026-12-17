import { describe, expect, it, vi } from 'vitest';
import hardenedWorker, { type HardenedEnv } from '../../src/worker/hardened-entry';

const VALID_AUD = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
const OWNER_EMAIL = 'owner@example.com';
const ALLOWED_TEAM = 'example-team';

function makeUserDbStub() {
  return {
    fetch: vi.fn(async (input: RequestInfo | URL) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url.includes('/internal/access-user')) {
        return Response.json({ id: 1, github_id: -2, username: 'owner', avatar_url: null });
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
    CF_ACCESS: 'true',
    IDLE_TIMEOUT: '15m',
    DEBUG_MODE: 'false',
    ALLOWED_ACCESS_AUD: VALID_AUD,
    ALLOWED_ACCESS_EMAIL: OWNER_EMAIL,
    ALLOWED_CF_TEAM: ALLOWED_TEAM,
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

describe('hardened-entry strict cf_access + SSH CA controls', () => {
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

  it('fails closed if CF_ACCESS is not true or ADMIN_PASSWORD_HASH is accidentally set', async () => {
    const resNoFlag = await hardenedWorker.fetch(
      new Request('https://ssh.example.com/api/config'),
      makeEnv({ CF_ACCESS: 'false' }),
      makeCtx()
    );
    expect(resNoFlag.status).toBe(403);

    const resWithPwd = await hardenedWorker.fetch(
      new Request('https://ssh.example.com/api/config'),
      makeEnv({ ADMIN_PASSWORD_HASH: 'pbkdf2$sha256$600000$AAAA$BBBB' }),
      makeCtx()
    );
    expect(resWithPwd.status).toBe(403);
  });

  it('blocks disabled surfaces: SSH sharing, MCP, RDP, password login, and GitHub OAuth', async () => {
    const disabledUrls = [
      'https://ssh.example.com/api/share/claim',
      'https://ssh.example.com/api/shares/abc',
      'https://ssh.example.com/api/servers/1/shares',
      'https://ssh.example.com/api/ssh?share_ref=abc&share_ticket=def',
      'https://ssh.example.com/mcp',
      'https://ssh.example.com/api/mcp/config',
      'https://ssh.example.com/rdp/',
      'https://ssh.example.com/api/rdp/profiles',
      'https://ssh.example.com/api/auth/password/login',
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

  it('exposes cf_access mode (enabling Cloudflare SSH CA) while hiding disabled features', async () => {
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
    expect(data.authMode).toBe('cf_access');
    expect(data.cfAccessEmail).toBe(OWNER_EMAIL);
    expect(data.githubAuthRequired).toBe(true);
    expect(data.sshSharingEnabled).toBe(false);
    expect(data.rdpEnabled).toBe(false);
    expect(data.rdpConnectorEnabled).toBe(false);
    expect(data.githubAuthEnabled).toBe(false);
    expect(data.adminGitHubBindingEnabled).toBe(false);
    // Ensure getIdentity() is only invoked once per request
    expect((ctx.access as { getIdentity: ReturnType<typeof vi.fn> }).getIdentity).toHaveBeenCalledTimes(1);
  });

  it('adds hardened CSP and headers to root HTML response and supports Access logout', async () => {
    const htmlRes = await hardenedWorker.fetch(
      new Request('https://ssh.example.com/'),
      makeEnv(),
      makeCtx()
    );
    expect(htmlRes.status).toBe(200);
    expect(htmlRes.headers.get('Content-Security-Policy')).toContain("form-action 'self'");
    expect(htmlRes.headers.get('X-Robots-Tag')).toContain('noindex');
    expect(htmlRes.headers.get('Permissions-Policy')).toContain('camera=()');

    const logoutRes = await hardenedWorker.fetch(
      new Request('https://ssh.example.com/api/auth/logout', { method: 'POST' }),
      makeEnv(),
      makeCtx()
    );
    expect(logoutRes.status).toBe(200);
    const logoutJson = await logoutRes.json<Record<string, unknown>>();
    expect(logoutJson.authMode).toBe('cf_access');
    expect(logoutJson.logoutUrl).toBe('/cdn-cgi/access/logout');
    expect(logoutRes.headers.get('Set-Cookie')).toContain('SameSite=Strict');
  });

  it('pins /api/cf-ssh-ca/sign to ALLOWED_CF_TEAM and blocks cross-origin or spoofed token calls', async () => {
    // 1. Cross-origin rejected
    const crossOrigin = await hardenedWorker.fetch(
      new Request('https://ssh.example.com/api/cf-ssh-ca/sign', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Origin: 'https://evil.example.com' },
        body: JSON.stringify({ publicKey: 'ecdsa-sha2-nistp256 AAAA', teamName: ALLOWED_TEAM }),
      }),
      makeEnv(),
      makeCtx()
    );
    expect(crossOrigin.status).toBe(403);

    // 2. Wrong team domain rejected (prevents SSRF to arbitrary cloudflareaccess.com teams)
    const wrongTeam = await hardenedWorker.fetch(
      new Request('https://ssh.example.com/api/cf-ssh-ca/sign', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Origin: 'https://ssh.example.com' },
        body: JSON.stringify({ publicKey: 'ecdsa-sha2-nistp256 AAAA', teamName: 'other-team' }),
      }),
      makeEnv(),
      makeCtx()
    );
    expect(wrongTeam.status).toBe(403);

    // 3. Body-supplied spoofed token is stripped (request without Access JWT header/cookie returns 401)
    const spoofedToken = await hardenedWorker.fetch(
      new Request('https://ssh.example.com/api/cf-ssh-ca/sign', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Origin: 'https://ssh.example.com' },
        body: JSON.stringify({
          publicKey: 'ecdsa-sha2-nistp256 AAAA',
          teamName: ALLOWED_TEAM,
          token: 'forged-body-jwt',
        }),
      }),
      makeEnv(),
      makeCtx()
    );
    expect(spoofedToken.status).toBe(401);
  });
});
