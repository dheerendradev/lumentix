import type { NextResponse } from 'next/server';
import { decodeJwtPayload } from '@/lib/auth/token';

export const ACCESS_TOKEN_COOKIE = 'lumentix_access_token';
export const REFRESH_TOKEN_COOKIE = 'lumentix_refresh_token';

/** Refresh cookie lifetime (30 days), matching the backend refresh token. */
export const REFRESH_TOKEN_MAX_AGE = 60 * 60 * 24 * 30;

/** Fallback access-cookie lifetime when a token carries no usable `exp`. */
export const ACCESS_TOKEN_FALLBACK_MAX_AGE = 60 * 60 * 24 * 7;

const BASE_COOKIE_OPTIONS = {
  httpOnly: true,
  secure: process.env.NODE_ENV === 'production',
  sameSite: 'lax' as const,
  path: '/',
};

/**
 * Seconds remaining until the JWT's `exp`, for use as a cookie `maxAge`. Falls
 * back to {@link ACCESS_TOKEN_FALLBACK_MAX_AGE} when the token is malformed, has
 * no numeric `exp`, or is already expired — so the access cookie never outlives
 * the token it holds, which is the root cause of #1782 (a 7-day cookie wrapping
 * a 1-hour token). Edge-safe: relies only on `atob` via `decodeJwtPayload`.
 */
export function jwtExpMaxAge(
  token: string,
  fallbackSeconds: number = ACCESS_TOKEN_FALLBACK_MAX_AGE,
): number {
  const payload = decodeJwtPayload(token);
  if (!payload || typeof payload.exp !== 'number') return fallbackSeconds;
  const secondsLeft = Math.floor(payload.exp - Date.now() / 1000);
  return secondsLeft > 0 ? secondsLeft : fallbackSeconds;
}

/**
 * Sets the access cookie (lifetime derived from its own `exp`) and, when
 * provided, the refresh cookie. Shared by the login route, the refresh route,
 * and the Edge middleware so cookie options never drift between them.
 */
export function setAuthCookies(
  response: NextResponse,
  accessToken: string,
  refreshToken?: string,
): void {
  response.cookies.set(ACCESS_TOKEN_COOKIE, accessToken, {
    ...BASE_COOKIE_OPTIONS,
    maxAge: jwtExpMaxAge(accessToken),
  });
  if (refreshToken) {
    response.cookies.set(REFRESH_TOKEN_COOKIE, refreshToken, {
      ...BASE_COOKIE_OPTIONS,
      maxAge: REFRESH_TOKEN_MAX_AGE,
    });
  }
}

/** Expires both auth cookies on the response (used when a refresh fails). */
export function clearAuthCookies(response: NextResponse): void {
  response.cookies.set(ACCESS_TOKEN_COOKIE, '', { maxAge: 0, path: '/' });
  response.cookies.set(REFRESH_TOKEN_COOKIE, '', { maxAge: 0, path: '/' });
}
