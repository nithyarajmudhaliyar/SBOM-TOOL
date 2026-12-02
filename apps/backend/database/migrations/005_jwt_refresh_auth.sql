-- 005_jwt_refresh_auth.sql
-- Adds JWT token versioning per user so password changes/resets revoke prior access tokens immediately
-- alongside PostgreSQL-stored hashed refresh tokens in `sessions`.

ALTER TABLE users
  ADD COLUMN IF NOT EXISTS token_version INTEGER NOT NULL DEFAULT 1;
