/**
 * Runtime frontend configuration, in-memory JWT Access Token management, automatic
 * refresh-token exchange (`/api/auth/refresh`), and Google OAuth URL helpers.
 */
(function () {
  'use strict';

  const NO_AUTH_PATHS = new Set([
    '/api/auth/login',
    '/api/auth/register',
    '/api/auth/refresh',
    '/api/auth/google/link',
  ]);
  let accessToken = null;
  let refreshPromise = null;

  function normalizeApiBaseUrl(rawValue) {
    if (typeof rawValue !== 'string') return '';
    const trimmed = rawValue.trim();
    if (!trimmed) return '';
    try {
      const parsed = new URL(trimmed);
      if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
        return '';
      }
      return parsed.origin;
    } catch {
      return '';
    }
  }

  function resolveApiBaseUrl() {
    if (window.__SBOM_ENV__ && typeof window.__SBOM_ENV__.API_BASE_URL === 'string') {
      const fromGlobal = normalizeApiBaseUrl(window.__SBOM_ENV__.API_BASE_URL);
      if (fromGlobal) return fromGlobal;
    }
    const metaEl = document.querySelector('meta[name="sbom-api-url"]');
    if (metaEl && typeof metaEl.getAttribute('content') === 'string') {
      return normalizeApiBaseUrl(metaEl.getAttribute('content'));
    }
    return '';
  }

  function getApiBaseUrl() {
    return resolveApiBaseUrl();
  }

  function apiUrl(apiPath) {
    const cleanPath = String(apiPath || '').startsWith('/') ? String(apiPath) : `/${String(apiPath || '')}`;
    const base = resolveApiBaseUrl();
    return base ? `${base}${cleanPath}` : cleanPath;
  }

  function setAccessToken(token) {
    accessToken = typeof token === 'string' && token.trim() ? token.trim() : null;
  }

  function clearAccessToken() {
    accessToken = null;
  }

  function getAccessToken() {
    return accessToken;
  }

  async function refreshAccessToken() {
    if (refreshPromise) return refreshPromise;
    refreshPromise = (async () => {
      try {
        const res = await fetch(apiUrl('/api/auth/refresh'), {
          method: 'POST',
          credentials: 'include',
          cache: 'no-store',
          headers: { 'Content-Type': 'application/json' },
          body: '{}',
        });
        if (!res.ok) {
          accessToken = null;
          return null;
        }
        const data = await res.json().catch(() => null);
        accessToken = typeof data?.accessToken === 'string' ? data.accessToken : null;
        return accessToken;
      } catch {
        accessToken = null;
        return null;
      } finally {
        refreshPromise = null;
      }
    })();
    return refreshPromise;
  }

  async function ensureAccessToken() {
    return accessToken || (await refreshAccessToken());
  }

  async function apiFetch(apiPath, options = {}) {
    const cleanPath = String(apiPath || '').startsWith('/') ? String(apiPath) : `/${String(apiPath || '')}`;
    const basePath = cleanPath.split('?')[0];
    const skipAuth = options.skipAuth === true || NO_AUTH_PATHS.has(basePath);
    const { skipAuth: _omitA, skipAuthRetry, ...fetchOptions } = options;

    const buildHeaders = (tokenOverride) => {
      const headers = new Headers(fetchOptions.headers || {});
      const tokenToUse = tokenOverride !== undefined ? tokenOverride : accessToken;
      if (!skipAuth && tokenToUse && !headers.has('Authorization')) {
        headers.set('Authorization', `Bearer ${tokenToUse}`);
      }
      return headers;
    };

    const res = await fetch(apiUrl(cleanPath), {
      credentials: 'include',
      cache: 'no-store',
      ...fetchOptions,
      headers: buildHeaders(),
    });

    if (res.status === 401 && !skipAuth && !skipAuthRetry && basePath !== '/api/auth/logout') {
      const nextToken = await refreshAccessToken();
      if (nextToken) {
        return fetch(apiUrl(cleanPath), {
          credentials: 'include',
          cache: 'no-store',
          ...fetchOptions,
          headers: buildHeaders(nextToken),
        });
      }
    }

    return res;
  }

  window.AgenticConfig = {
    getApiBaseUrl,
    apiUrl,
    apiFetch,
    setAccessToken,
    clearAccessToken,
    getAccessToken,
    refreshAccessToken,
    ensureAccessToken,
  };
})();
