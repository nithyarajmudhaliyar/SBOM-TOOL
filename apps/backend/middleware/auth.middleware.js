import { clearSessionCookie, parseCookies } from '../utils/cookies.js';

function extractBearerToken(req) {
  const header = req.headers?.authorization;
  if (typeof header !== 'string') return null;
  const match = header.match(/^Bearer\s+(\S+)$/i);
  return match ? match[1].trim() : null;
}

/**
 * Builds authentication middlewares verifying HS256 JWT access tokens (`Authorization: Bearer`)
 * and validating active refresh-session/token_version revocation against PostgreSQL.
 */
export function createAuthMiddleware({ sessionService, config }) {
  async function resolveJwtAuth(bearerToken) {
    if (!bearerToken) return null;
    const claims = sessionService.verifyAccessToken(bearerToken);
    if (!claims) return null;
    return await sessionService.validateAccessSession(claims);
  }

  /**
   * Optionally resolves `req.user` / `req.session` from Bearer JWT (or refresh cookie for browser OAuth redirects).
   */
  async function attachAuth(req, _res, next) {
    const bearerToken = extractBearerToken(req);
    let verified = await resolveJwtAuth(bearerToken);

    if (!verified && !bearerToken) {
      const cookies = parseCookies(req.headers.cookie);
      const refreshToken = cookies[config.cookieName];
      if (refreshToken) {
        verified = await sessionService.verifySessionToken(refreshToken);
      }
    }

    req.user = verified?.user || null;
    req.session = verified?.session || null;
    req.accessToken = verified ? bearerToken : null;
    return next();
  }

  /**
   * Protects endpoints by requiring a valid, unrevoked JWT Access Token (`Authorization: Bearer <jwt>`).
   */
  async function requireAuth(req, res, next) {
    const bearerToken = extractBearerToken(req);
    if (!bearerToken) {
      return res.status(401).json({
        success: false,
        authenticated: false,
        error: 'Authentication required.',
        code: 'UNAUTHORIZED',
      });
    }

    const verified = await resolveJwtAuth(bearerToken);
    if (!verified) {
      return res.status(401).json({
        success: false,
        authenticated: false,
        error: 'Access token is invalid or has expired.',
        code: 'SESSION_EXPIRED',
      });
    }

    req.user = verified.user;
    req.session = verified.session;
    req.accessToken = bearerToken;
    return next();
  }

  return { attachAuth, requireAuth };
}
