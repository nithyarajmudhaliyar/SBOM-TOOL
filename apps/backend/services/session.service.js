import crypto from 'node:crypto';
import { createSessionRepository } from '../repositories/session.repository.js';

const JWT_HEADER_B64 = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' }), 'utf8').toString('base64url');

function normalizeTimestamp(value) {
  if (!value) return null;
  return value instanceof Date ? value.toISOString() : String(value);
}

function signJwt(payload, secret) {
  const payloadB64 = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const signingInput = `${JWT_HEADER_B64}.${payloadB64}`;
  const sigB64 = crypto.createHmac('sha256', secret).update(signingInput).digest('base64url');
  return `${signingInput}.${sigB64}`;
}

function verifyJwt(token, secret) {
  if (typeof token !== 'string' || token.length < 20 || token.length > 8192) return null;
  const parts = token.split('.');
  if (parts.length !== 3 || parts.some((p) => !p)) return null;

  const [headerB64, payloadB64, sigB64] = parts;
  const expectedSig = crypto.createHmac('sha256', secret).update(`${headerB64}.${payloadB64}`).digest('base64url');
  const bufA = Buffer.from(sigB64, 'utf8');
  const bufB = Buffer.from(expectedSig, 'utf8');
  if (bufA.length !== bufB.length || !crypto.timingSafeEqual(bufA, bufB)) {
    return null;
  }

  try {
    const header = JSON.parse(Buffer.from(headerB64, 'base64url').toString('utf8'));
    const payload = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8'));
    const nowSec = Math.floor(Date.now() / 1000);
    if (
      header?.alg !== 'HS256' ||
      header?.typ !== 'JWT' ||
      payload?.typ !== 'access' ||
      typeof payload?.sub !== 'string' ||
      typeof payload?.sid !== 'string' ||
      typeof payload?.ver !== 'number' ||
      typeof payload?.exp !== 'number' ||
      payload.exp <= nowSec
    ) {
      return null;
    }
    return payload;
  } catch {
    return null;
  }
}

/**
 * Manages HS256 JWT Access Tokens (15m default) and PostgreSQL-hashed opaque Refresh Tokens.
 * Only HMAC-SHA256 digests (`token_hash`) of refresh tokens are persisted in `sessions`.
 */
export function createSessionService({
  pool,
  sessionSecret,
  jwtSecret = sessionSecret,
  sessionTtlMs,
  accessTokenTtlMs = 15 * 60 * 1000,
}) {
  if (!pool) throw new Error('PostgreSQL pool is required for session service.');
  if (typeof sessionSecret !== 'string' || sessionSecret.length < 16) {
    throw new Error('A valid sessionSecret is required for session service.');
  }
  if (typeof jwtSecret !== 'string' || jwtSecret.length < 16) {
    throw new Error('A valid jwtSecret is required for session service.');
  }

  const sessionRepo = createSessionRepository(pool);

  function hashToken(rawToken) {
    return crypto.createHmac('sha256', sessionSecret).update(rawToken).digest('hex');
  }

  function rowToAuthContext(row) {
    const expiresAtMs = row.expires_at instanceof Date
      ? row.expires_at.getTime()
      : Date.parse(row.expires_at);
    if (!Number.isFinite(expiresAtMs) || expiresAtMs <= Date.now()) {
      return { expired: true };
    }

    const reauthIso = normalizeTimestamp(row.reauth_expires_at);
    const reauthVerified = Boolean(reauthIso && Date.parse(reauthIso) > Date.now());

    return {
      expired: false,
      tokenVersion: Number(row.token_version ?? 1),
      user: {
        id: row.id,
        name: row.name,
        email: row.email,
        authProvider: row.auth_provider || 'local',
        hasPassword: Boolean(row.has_password),
        hasGoogleLinked: Boolean(row.google_id),
        profileImage: row.profile_image || null,
        emailVerified: Boolean(row.email_verified),
        reauthVerified,
      },
      session: {
        id: row.session_id,
        userId: row.user_id,
        authMethod: row.auth_method || 'password',
        reauthExpiresAt: reauthIso,
        reauthVerified,
        expiresAt: normalizeTimestamp(row.expires_at),
        createdAt: normalizeTimestamp(row.session_created_at),
      },
    };
  }

  function issueAccessToken({
    userId,
    sessionId,
    tokenVersion = 1,
    authMethod = 'password',
    customAccessTtlMs = accessTokenTtlMs,
  }) {
    const nowSec = Math.floor(Date.now() / 1000);
    const deltaSec = customAccessTtlMs <= 0
      ? Math.floor(customAccessTtlMs / 1000)
      : Math.max(1, Math.floor(customAccessTtlMs / 1000));
    const expiresIn = Math.max(0, deltaSec);
    const accessToken = signJwt({
      sub: userId,
      sid: sessionId,
      ver: Number(tokenVersion ?? 1),
      auth: authMethod,
      jti: crypto.randomUUID(),
      typ: 'access',
      iat: nowSec,
      exp: nowSec + deltaSec,
    }, jwtSecret);
    return { accessToken, expiresIn };
  }

  function verifyAccessToken(token) {
    return verifyJwt(token, jwtSecret);
  }

  async function validateAccessSession(jwtClaims) {
    if (!jwtClaims || typeof jwtClaims.sid !== 'string' || typeof jwtClaims.sub !== 'string') {
      return null;
    }
    const row = await sessionRepo.findSessionWithUserById(jwtClaims.sid);
    if (!row) return null;

    const ctx = rowToAuthContext(row);
    if (ctx.expired) {
      await sessionRepo.deleteById(row.session_id);
      return null;
    }
    if (row.user_id !== jwtClaims.sub || ctx.tokenVersion !== Number(jwtClaims.ver)) {
      return null;
    }

    return { user: ctx.user, session: ctx.session };
  }

  async function createSession(userId, optionsOrTtl = sessionTtlMs) {
    const opts = typeof optionsOrTtl === 'number'
      ? { customTtlMs: optionsOrTtl }
      : (optionsOrTtl || {});
    const customTtlMs = opts.customTtlMs ?? sessionTtlMs;
    const authMethod = opts.authMethod || 'password';
    const reauthExpiresAt = opts.reauthExpiresAt ?? null;
    const tokenVersion = Number(opts.tokenVersion ?? 1);

    const id = crypto.randomUUID();
    const rawToken = crypto.randomBytes(32).toString('hex');
    const tokenHash = hashToken(rawToken);
    const now = Date.now();
    const createdAt = new Date(now).toISOString();
    const expiresAt = new Date(now + customTtlMs).toISOString();

    await sessionRepo.createSession({
      id,
      userId,
      tokenHash,
      authMethod,
      reauthExpiresAt,
      expiresAt,
      createdAt,
    });

    const { accessToken, expiresIn } = issueAccessToken({
      userId,
      sessionId: id,
      tokenVersion,
      authMethod,
      customAccessTtlMs: opts.customAccessTtlMs ?? accessTokenTtlMs,
    });

    return {
      rawToken,
      accessToken,
      expiresIn,
      session: {
        id,
        userId,
        authMethod,
        reauthExpiresAt,
        expiresAt,
        createdAt,
      },
    };
  }

  async function verifySessionToken(rawToken) {
    if (typeof rawToken !== 'string' || rawToken.length < 32 || rawToken.length > 256) {
      return null;
    }
    const row = await sessionRepo.findSessionWithUserByTokenHash(hashToken(rawToken));
    if (!row) return null;

    const ctx = rowToAuthContext(row);
    if (ctx.expired) {
      await sessionRepo.deleteById(row.session_id);
      return null;
    }

    return { user: ctx.user, session: ctx.session };
  }

  async function refreshAccessToken(rawRefreshToken) {
    if (typeof rawRefreshToken !== 'string' || rawRefreshToken.length < 32 || rawRefreshToken.length > 256) {
      return null;
    }
    const row = await sessionRepo.findSessionWithUserByTokenHash(hashToken(rawRefreshToken));
    if (!row) return null;

    const ctx = rowToAuthContext(row);
    if (ctx.expired) {
      await sessionRepo.deleteById(row.session_id);
      return null;
    }

    const nextRawToken = crypto.randomBytes(32).toString('hex');
    const nextHash = hashToken(nextRawToken);
    const nextExpiresAt = new Date(Date.now() + sessionTtlMs).toISOString();

    const rotated = await sessionRepo.rotateRefreshToken(row.session_id, {
      tokenHash: nextHash,
      expiresAt: nextExpiresAt,
    });
    if (!rotated) return null;

    const { accessToken, expiresIn } = issueAccessToken({
      userId: ctx.user.id,
      sessionId: ctx.session.id,
      tokenVersion: ctx.tokenVersion,
      authMethod: ctx.session.authMethod,
    });

    return {
      rawToken: nextRawToken,
      accessToken,
      expiresIn,
      user: ctx.user,
      session: { ...ctx.session, expiresAt: nextExpiresAt },
    };
  }

  async function deleteSessionById(sessionId) {
    if (typeof sessionId !== 'string' || !sessionId) return 0;
    return await sessionRepo.deleteById(sessionId);
  }

  async function deleteSessionByToken(rawToken) {
    if (typeof rawToken !== 'string' || !rawToken) return 0;
    return await sessionRepo.deleteByTokenHash(hashToken(rawToken));
  }

  async function deleteUserSessions(userId) {
    return await sessionRepo.deleteByUserId(userId);
  }

  async function deleteOtherUserSessions(userId, keepSessionId) {
    return await sessionRepo.deleteOtherSessionsByUserId(userId, keepSessionId);
  }

  async function markSessionReauthenticated(sessionId, ttlMs = 10 * 60 * 1000) {
    const expiresIso = new Date(Date.now() + ttlMs).toISOString();
    return await sessionRepo.markSessionReauthenticated(sessionId, expiresIso);
  }

  async function purgeExpiredSessions(referenceDate = new Date()) {
    const cutoff = referenceDate instanceof Date ? referenceDate.toISOString() : String(referenceDate);
    return await sessionRepo.purgeExpired(cutoff);
  }

  return {
    hashToken,
    issueAccessToken,
    verifyAccessToken,
    validateAccessSession,
    createSession,
    verifySessionToken,
    refreshAccessToken,
    deleteSessionById,
    deleteSessionByToken,
    deleteUserSessions,
    deleteOtherUserSessions,
    markSessionReauthenticated,
    purgeExpiredSessions,
  };
}
