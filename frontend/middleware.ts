import { NextRequest, NextResponse } from 'next/server';
import { isTokenExpired, decodeJwtRole } from '@/lib/auth/token';
import { setAuthCookies, REFRESH_TOKEN_COOKIE } from '@/lib/auth/cookies';
import { hasRole, ROLES } from '@/lib/auth/roles';

/**
 * Pages that require an authenticated user. `/events/:id/analytics` and
 * `/venues/:eventId/capacity` are additionally organizer/admin-only; their
 * backend controllers use JwtAuthGuard + RolesGuard(ORGANIZER).
 */
export const config = {
  matcher: [
    '/create',
    '/my-tickets',
    '/my-payments',
    '/reviews',
    '/scheduling',
    '/gamification',
    '/insurance',
    '/resale',
    '/profile',
    '/organizer/:path*',
    '/admin/:path*',
    '/events/:id/analytics',
    '/venues/:eventId/capacity',
  ],
};

const ORGANIZER_ROUTE_PATTERNS = [
  /^\/organizer(?:\/|$)/,
  /^\/events\/[^/]+\/analytics(?:\/|$)/,
  /^\/venues\/[^/]+\/capacity(?:\/|$)/,
];

function isOrganizerRoute(pathname: string): boolean {
  return ORGANIZER_ROUTE_PATTERNS.some((pattern) => pattern.test(pathname));
}

interface RefreshedTokens {
  access_token: string;
  refresh_token?: string;
}

/**
 * Exchanges a refresh token for a new access/refresh pair against the backend.
 * Edge-safe (uses only `fetch`). Returns null on any failure so the caller can
 * fall through to the login redirect. The response shape is snake_case, matching
 * the backend and the /api/auth/refresh route.
 */
async function tryRefresh(refreshToken: string): Promise<RefreshedTokens | null> {
  const apiUrl = process.env.NEXT_PUBLIC_API_URL ?? 'http://localhost:3001';
  try {
    const response = await fetch(`${apiUrl}/auth/refresh`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ refreshToken }),
    });
    if (!response.ok) return null;
    const data = (await response.json()) as Partial<RefreshedTokens>;
    if (!data || typeof data.access_token !== 'string') return null;
    return {
      access_token: data.access_token,
      refresh_token:
        typeof data.refresh_token === 'string' ? data.refresh_token : undefined,
    };
  } catch {
    return null;
  }
}

export default async function middleware(req: NextRequest) {
  const url = req.nextUrl.clone();
  const pathname = req.nextUrl.pathname;
  const token = req.cookies.get('lumentix_access_token')?.value;

  let activeToken = token;
  let refreshed: RefreshedTokens | null = null;

  // When the access token is missing/expired but a refresh cookie is present,
  // transparently refresh instead of bouncing the user to /login every hour.
  if (!token || isTokenExpired(token)) {
    const refreshToken = req.cookies.get(REFRESH_TOKEN_COOKIE)?.value;
    refreshed = refreshToken ? await tryRefresh(refreshToken) : null;

    if (!refreshed) {
      url.pathname = '/login';
      url.search = '';
      // Preserve the full destination (path + query) so the user lands back
      // exactly where they were after signing in.
      url.searchParams.set('redirect', `${pathname}${req.nextUrl.search}`);
      return NextResponse.redirect(url);
    }

    activeToken = refreshed.access_token;
  }

  // Attach freshly refreshed cookies to whatever response we ultimately return.
  const withAuthCookies = (response: NextResponse): NextResponse => {
    if (refreshed) {
      setAuthCookies(response, refreshed.access_token, refreshed.refresh_token);
    }
    return response;
  };

  // activeToken is guaranteed defined here: either the original valid token or
  // the one we just refreshed.
  const currentToken = activeToken as string;

  if (isOrganizerRoute(pathname)) {
    const role = decodeJwtRole(currentToken);
    if (!hasRole(role, ROLES.ORGANIZER, ROLES.ADMIN)) {
      url.pathname = '/';
      url.searchParams.delete('redirect');
      return withAuthCookies(NextResponse.redirect(url));
    }
  }

  if (pathname.startsWith('/admin')) {
    const role = decodeJwtRole(currentToken);
    if (!hasRole(role, ROLES.ADMIN)) {
      url.pathname = '/';
      url.searchParams.delete('redirect');
      return withAuthCookies(NextResponse.redirect(url));
    }
  }

  return withAuthCookies(NextResponse.next());
}
