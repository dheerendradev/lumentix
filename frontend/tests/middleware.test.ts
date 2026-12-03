import { describe, it, expect, vi, afterEach } from 'vitest';
import { NextRequest } from 'next/server';
import middleware, { config } from '@/middleware';

const ACCESS_TOKEN_COOKIE = 'lumentix_access_token';
const REFRESH_TOKEN_COOKIE = 'lumentix_refresh_token';

function encodeSegment(value: object): string {
  return Buffer.from(JSON.stringify(value)).toString('base64');
}

/** Builds an unsigned JWT - middleware only reads the payload, it never verifies. */
function buildToken(payload: Record<string, unknown>): string {
  return [encodeSegment({ alg: 'HS256', typ: 'JWT' }), encodeSegment(payload), 'signature'].join(
    '.',
  );
}

function tokenFor(role: string, secondsUntilExpiry = 3600): string {
  return buildToken({ role, exp: Math.floor(Date.now() / 1000) + secondsUntilExpiry });
}

function buildRequest(pathname: string, token?: string, refreshToken?: string): NextRequest {
  const headers = new Headers();
  const cookies: string[] = [];
  if (token) cookies.push(`${ACCESS_TOKEN_COOKIE}=${token}`);
  if (refreshToken) cookies.push(`${REFRESH_TOKEN_COOKIE}=${refreshToken}`);
  if (cookies.length) headers.set('cookie', cookies.join('; '));
  return new NextRequest(`https://lumentix.test${pathname}`, { headers });
}

/** Stubs the backend /auth/refresh call and returns the mock for assertions. */
function stubRefresh(body: unknown, status = 200) {
  const fetchMock = vi.fn(
    async () =>
      new Response(JSON.stringify(body), {
        status,
        headers: { 'content-type': 'application/json' },
      }),
  );
  vi.stubGlobal('fetch', fetchMock);
  return fetchMock;
}

afterEach(() => {
  vi.unstubAllGlobals();
});

describe('middleware', () => {
  describe('authentication redirect', () => {
    it('redirects to login when no token is present', async () => {
      const res = await middleware(buildRequest('/create'));
      const location = new URL(res.headers.get('location') as string);

      expect(res.status).toBe(307);
      expect(location.pathname).toBe('/login');
    });

    it('preserves the requested path as the redirect param', async () => {
      const res = await middleware(buildRequest('/my-tickets'));
      const location = new URL(res.headers.get('location') as string);

      expect(location.searchParams.get('redirect')).toBe('/my-tickets');
    });

    it('preserves the path and query string in the redirect param', async () => {
      const res = await middleware(buildRequest('/scheduling?view=week&day=3'));
      const location = new URL(res.headers.get('location') as string);

      expect(location.pathname).toBe('/login');
      expect(location.searchParams.get('redirect')).toBe('/scheduling?view=week&day=3');
    });

    it('redirects to login when the token is expired and no refresh cookie is present', async () => {
      const res = await middleware(buildRequest('/profile', tokenFor('EVENT_GOER', -60)));
      const location = new URL(res.headers.get('location') as string);

      expect(res.status).toBe(307);
      expect(location.pathname).toBe('/login');
    });

    it('redirects to login when the token is malformed', async () => {
      const res = await middleware(buildRequest('/profile', 'not-a-jwt'));
      const location = new URL(res.headers.get('location') as string);

      expect(location.pathname).toBe('/login');
    });

    it('redirects to login when the token has no exp claim', async () => {
      const res = await middleware(buildRequest('/profile', buildToken({ role: 'attendee' })));
      const location = new URL(res.headers.get('location') as string);

      expect(location.pathname).toBe('/login');
    });

    it('allows a valid token through to a non-role-guarded route', async () => {
      const res = await middleware(buildRequest('/profile', tokenFor('EVENT_GOER')));

      expect(res.headers.get('location')).toBeNull();
      expect(res.headers.get('x-middleware-next')).toBe('1');
    });
  });

  describe('silent refresh (#1782)', () => {
    it('refreshes and continues when the access token is expired but a refresh cookie is present', async () => {
      const fresh = tokenFor('EVENT_GOER');
      const fetchMock = stubRefresh({ access_token: fresh, refresh_token: 'new-refresh-token' });

      const res = await middleware(
        buildRequest('/profile', tokenFor('EVENT_GOER', -60), 'valid-refresh-cookie'),
      );

      expect(fetchMock).toHaveBeenCalledOnce();
      expect(res.headers.get('location')).toBeNull();
      expect(res.headers.get('x-middleware-next')).toBe('1');
      expect(res.cookies.get(ACCESS_TOKEN_COOKIE)?.value).toBe(fresh);
      expect(res.cookies.get(REFRESH_TOKEN_COOKIE)?.value).toBe('new-refresh-token');
    });

    it('refreshes when the access cookie is absent but a refresh cookie is present', async () => {
      const fresh = tokenFor('EVENT_GOER');
      stubRefresh({ access_token: fresh });

      const res = await middleware(buildRequest('/profile', undefined, 'valid-refresh-cookie'));

      expect(res.headers.get('x-middleware-next')).toBe('1');
      expect(res.cookies.get(ACCESS_TOKEN_COOKIE)?.value).toBe(fresh);
    });

    it('redirects to login when the refresh attempt fails', async () => {
      stubRefresh({ message: 'invalid refresh token' }, 401);

      const res = await middleware(
        buildRequest('/profile', tokenFor('EVENT_GOER', -60), 'stale-refresh-cookie'),
      );
      const location = new URL(res.headers.get('location') as string);

      expect(res.status).toBe(307);
      expect(location.pathname).toBe('/login');
    });

    it('enforces the role guard using the refreshed token', async () => {
      const fresh = tokenFor('EVENT_GOER');
      stubRefresh({ access_token: fresh });

      const res = await middleware(
        buildRequest('/organizer/dashboard', tokenFor('ORGANIZER', -60), 'valid-refresh-cookie'),
      );
      const location = new URL(res.headers.get('location') as string);

      // Refreshed token is an EVENT_GOER, so the organizer route is denied.
      expect(location.pathname).toBe('/');
    });
  });

  describe('organizer role guard', () => {
    it('allows an organizer through to /organizer', async () => {
      const res = await middleware(buildRequest('/organizer/dashboard', tokenFor('ORGANIZER')));

      expect(res.headers.get('location')).toBeNull();
      expect(res.headers.get('x-middleware-next')).toBe('1');
    });

    it('allows an admin through to /organizer', async () => {
      const res = await middleware(buildRequest('/organizer/dashboard', tokenFor('ADMIN')));

      expect(res.headers.get('x-middleware-next')).toBe('1');
    });

    it('redirects a non-organizer away from /organizer', async () => {
      const res = await middleware(buildRequest('/organizer/dashboard', tokenFor('EVENT_GOER')));
      const location = new URL(res.headers.get('location') as string);

      expect(res.status).toBe(307);
      expect(location.pathname).toBe('/');
      expect(location.searchParams.has('redirect')).toBe(false);
    });
  });

  describe('admin role guard', () => {
    it('allows an admin through to /admin', async () => {
      const res = await middleware(buildRequest('/admin/users', tokenFor('ADMIN')));

      expect(res.headers.get('x-middleware-next')).toBe('1');
    });

    it('redirects an organizer away from /admin', async () => {
      const res = await middleware(buildRequest('/admin/users', tokenFor('ORGANIZER')));
      const location = new URL(res.headers.get('location') as string);

      expect(location.pathname).toBe('/');
    });
  });

  describe('matcher coverage (#1622)', () => {
    it('lists every auth-only and organizer-only route in the matcher', () => {
      expect(config.matcher).toEqual(
        expect.arrayContaining([
          '/my-payments',
          '/reviews',
          '/scheduling',
          '/gamification',
          '/insurance',
          '/resale',
          '/events/:id/analytics',
          '/venues/:eventId/capacity',
        ]),
      );
    });

    const authOnlyPaths = [
      '/my-payments',
      '/reviews',
      '/scheduling',
      '/gamification',
      '/insurance',
      '/resale',
    ];

    const organizerOnlyPaths = ['/events/evt-1/analytics', '/venues/venue-1/capacity'];

    it.each([...authOnlyPaths, ...organizerOnlyPaths])(
      'redirects anonymous visitors from %s to login',
      async (pathname) => {
        const res = await middleware(buildRequest(pathname));
        const location = new URL(res.headers.get('location') as string);

        expect(res.status).toBe(307);
        expect(location.pathname).toBe('/login');
        expect(location.searchParams.get('redirect')).toBe(pathname);
      },
    );

    it.each(authOnlyPaths)('allows a signed-in attendee through %s', async (pathname) => {
      const res = await middleware(buildRequest(pathname, tokenFor('attendee')));

      expect(res.headers.get('x-middleware-next')).toBe('1');
    });

    it.each(organizerOnlyPaths)('allows an organizer through %s', async (pathname) => {
      const res = await middleware(buildRequest(pathname, tokenFor('organizer')));

      expect(res.headers.get('x-middleware-next')).toBe('1');
    });

    it.each(organizerOnlyPaths)('allows an admin through %s', async (pathname) => {
      const res = await middleware(buildRequest(pathname, tokenFor('admin')));

      expect(res.headers.get('x-middleware-next')).toBe('1');
    });

    it.each(organizerOnlyPaths)('redirects an attendee away from %s', async (pathname) => {
      const res = await middleware(buildRequest(pathname, tokenFor('attendee')));
      const location = new URL(res.headers.get('location') as string);

      expect(res.status).toBe(307);
      expect(location.pathname).toBe('/');
    });
  });
});
