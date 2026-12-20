/*!
 * FWPT Auth SDK (OneID 2.0 OAuth2 + PKCE)
 * Zero-dependency browser SDK shared across FWPT subsystems.
 */
(function (window) {
  'use strict';

  var PKCE_KEYS = [
    'fwpt_pkce_verifier',
    'fwpt_pkce_state',
    'fwpt_pkce_client',
    'fwpt_pkce_redirect',
    'fwpt_pkce_auth_base'
  ];

  function normalizeAuthBase(raw) {
    if (typeof raw !== 'string') return '/auth';
    var trimmed = raw.trim().replace(/\/+$/, '');
    return trimmed || '/auth';
  }

  function detectInitialAuthBase() {
    try {
      if (typeof window.FWPT_AUTH_BASE === 'string' && window.FWPT_AUTH_BASE.trim()) {
        return normalizeAuthBase(window.FWPT_AUTH_BASE);
      }
      var cs = window.document && window.document.currentScript;
      if (cs && typeof cs.getAttribute === 'function') {
        var attr = cs.getAttribute('data-auth-base');
        if (attr && attr.trim()) return normalizeAuthBase(attr);
      }
    } catch (e) {}
    return '/auth';
  }

  var configuredAuthBase = detectInitialAuthBase();
  var persistRefreshToken = false;

  // All bearer tokens and session state stay in memory by default.
  var memToken = null;
  var memIdToken = null;
  var memExpiresAt = 0;
  var memUser = null;
  var memRefreshToken = null;
  var memClientId = null;
  var refreshPromise = null;

  function safeStorageGet(key) {
    try {
      return window.sessionStorage ? window.sessionStorage.getItem(key) : null;
    } catch (e) {
      return null;
    }
  }

  function safeStorageSet(key, val) {
    try {
      if (window.sessionStorage) window.sessionStorage.setItem(key, val);
    } catch (e) {}
  }

  function safeStorageRemove(key) {
    try {
      if (window.sessionStorage) window.sessionStorage.removeItem(key);
    } catch (e) {}
  }

  function clearPkceStorage() {
    for (var i = 0; i < PKCE_KEYS.length; i++) {
      safeStorageRemove(PKCE_KEYS[i]);
    }
  }

  function clearRefreshStorage() {
    safeStorageRemove('fwpt_rt_token');
    safeStorageRemove('fwpt_rt_client');
  }

  function resolveAuthBase(opts, fallbackBase) {
    if (opts && typeof opts.authBase === 'string' && opts.authBase.trim()) {
      return normalizeAuthBase(opts.authBase);
    }
    if (typeof fallbackBase === 'string' && fallbackBase.trim()) {
      return normalizeAuthBase(fallbackBase);
    }
    return configuredAuthBase;
  }

  function configure(opts) {
    opts = opts || {};
    if (typeof opts.authBase === 'string' && opts.authBase.trim()) {
      configuredAuthBase = normalizeAuthBase(opts.authBase);
    }
    if (typeof opts.persistRefreshToken === 'boolean') {
      persistRefreshToken = opts.persistRefreshToken;
      if (!persistRefreshToken) {
        clearRefreshStorage();
      }
    }
  }

  function b64url(bytes) {
    var bin = '';
    for (var i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  function randomString(len) {
    var arr = new Uint8Array(len || 32);
    crypto.getRandomValues(arr);
    return b64url(arr);
  }

  async function sha256B64url(text) {
    var data = new TextEncoder().encode(text);
    var hash = await crypto.subtle.digest('SHA-256', data);
    return b64url(new Uint8Array(hash));
  }

  function stripCallbackParamsFromURL() {
    if (!window.history || typeof window.history.replaceState !== 'function') {
      return;
    }
    try {
      var u = new URLSearchParams(window.location.search);
      if (!u.has('code') && !u.has('state') && !u.has('session_state')) {
        return;
      }
      u.delete('code');
      u.delete('state');
      u.delete('session_state');
      var remaining = u.toString();
      var cleanPath = window.location.pathname + (remaining ? '?' + remaining : '') + (window.location.hash || '');
      window.history.replaceState(window.history.state, (window.document && window.document.title) || '', cleanPath);
    } catch (e) {}
  }

  async function startLogin(opts) {
    opts = opts || {};
    var clientId = opts.clientId;
    var redirectUri = opts.redirectUri || (window.location.origin + '/auth/callback');
    var scope = opts.scope || 'openid profile offline_access';
    var authBase = resolveAuthBase(opts);
    if (!clientId) throw new Error('clientId is required');

    var verifier = randomString(32);
    var challenge = await sha256B64url(verifier);
    var state = randomString(16);

    safeStorageSet('fwpt_pkce_verifier', verifier);
    safeStorageSet('fwpt_pkce_state', state);
    safeStorageSet('fwpt_pkce_client', clientId);
    safeStorageSet('fwpt_pkce_redirect', redirectUri);
    safeStorageSet('fwpt_pkce_auth_base', authBase);

    var q = new URLSearchParams({
      response_type: 'code',
      client_id: clientId,
      redirect_uri: redirectUri,
      scope: scope,
      state: state,
      code_challenge: challenge,
      code_challenge_method: 'S256'
    });
    if (opts.prompt) q.set('prompt', opts.prompt);
    window.location.href = authBase + '/authorize?' + q.toString();
  }

  async function handleCallback(opts) {
    opts = opts || {};
    var q = new URLSearchParams(window.location.search);
    var code = q.get('code');
    var state = q.get('state');
    // Immediately strip authorization code and state from browser URL & history.
    stripCallbackParamsFromURL();

    if (!code) throw new Error('missing authorization code');
    var expectedState = safeStorageGet('fwpt_pkce_state');
    var verifier = safeStorageGet('fwpt_pkce_verifier');
    var clientId = safeStorageGet('fwpt_pkce_client');
    var redirectUri = safeStorageGet('fwpt_pkce_redirect');
    var storedAuthBase = safeStorageGet('fwpt_pkce_auth_base');
    // Consume all transient PKCE parameters immediately to prevent sessionStorage leakage.
    clearPkceStorage();

    if (!expectedState || state !== expectedState || !verifier || !clientId) {
      throw new Error('invalid PKCE state');
    }

    var authBase = resolveAuthBase(opts, storedAuthBase);
    var shouldPersistRT = typeof opts.persistRefreshToken === 'boolean'
      ? opts.persistRefreshToken
      : persistRefreshToken;

    var res = await fetch(authBase + '/token', {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        grant_type: 'authorization_code',
        code: code,
        client_id: clientId,
        redirect_uri: redirectUri,
        code_verifier: verifier
      })
    });
    var data = await res.json().catch(function () { return {}; });
    if (!res.ok || !data || !data.access_token) {
      throw new Error((data && (data.message || data.error_description || data.error)) || 'token exchange failed');
    }

    memToken = data.access_token;
    memIdToken = data.id_token || null;
    memExpiresAt = Date.now() + ((data.expires_in || 900) * 1000);
    memClientId = clientId;
    memUser = data.user || null;

    if (data.refresh_token) {
      memRefreshToken = data.refresh_token;
      if (shouldPersistRT) {
        safeStorageSet('fwpt_rt_client', clientId);
        safeStorageSet('fwpt_rt_token', data.refresh_token);
      } else {
        clearRefreshStorage();
      }
    }
    return data;
  }

  function isDefinitiveAuthRejection(status, data) {
    var err = (data && typeof data.error === 'string') ? data.error.toLowerCase() : '';
    if (err === 'invalid_grant' || err === 'invalid_token' || err === 'invalid_client' || err === 'unauthorized_client') {
      return true;
    }
    return status === 400 || status === 401 || status === 403;
  }

  async function getValidToken(opts) {
    opts = opts || {};
    if (memToken && Date.now() + 60000 < memExpiresAt) {
      return memToken;
    }
    if (refreshPromise) return refreshPromise;

    var fromStorage = false;
    var rt = memRefreshToken;
    var cid = memClientId;
    if (!rt || !cid) {
      rt = safeStorageGet('fwpt_rt_token');
      cid = safeStorageGet('fwpt_rt_client');
      fromStorage = Boolean(rt && cid);
    }
    if (!rt || !cid) return null;

    var authBase = resolveAuthBase(opts);
    var shouldPersistRT = typeof opts.persistRefreshToken === 'boolean'
      ? opts.persistRefreshToken
      : (persistRefreshToken || fromStorage);

    refreshPromise = (async function () {
      try {
        var res = await fetch(authBase + '/token', {
          method: 'POST',
          credentials: 'same-origin',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ grant_type: 'refresh_token', client_id: cid, refresh_token: rt })
        });
        var data = await res.json().catch(function () { return {}; });
        if (!res.ok || !data || !data.access_token) {
          if (isDefinitiveAuthRejection(res.status, data)) {
            memToken = null;
            memIdToken = null;
            memExpiresAt = 0;
            memRefreshToken = null;
            clearRefreshStorage();
          }
          return null;
        }
        memToken = data.access_token;
        if (data.id_token) memIdToken = data.id_token;
        memExpiresAt = Date.now() + ((data.expires_in || 900) * 1000);
        memClientId = cid;
        if (data.user) memUser = data.user;
        if (data.refresh_token) {
          memRefreshToken = data.refresh_token;
          if (shouldPersistRT) {
            safeStorageSet('fwpt_rt_client', cid);
            safeStorageSet('fwpt_rt_token', data.refresh_token);
          } else {
            clearRefreshStorage();
          }
        }
        return memToken;
      } catch (e) {
        // Keep refresh token intact across transient network failures.
        return null;
      } finally {
        refreshPromise = null;
      }
    })();
    return refreshPromise;
  }

  async function logout(postLogoutRedirect, opts) {
    opts = opts || {};
    var authBase = resolveAuthBase(opts);
    memToken = null;
    memIdToken = null;
    memUser = null;
    memExpiresAt = 0;
    memRefreshToken = null;
    memClientId = null;
    clearPkceStorage();
    clearRefreshStorage();
    var url = authBase + '/logout';
    if (postLogoutRedirect) {
      url += '?post_logout_redirect_uri=' + encodeURIComponent(postLogoutRedirect);
    }
    window.location.href = url;
  }

  window.FWPTAuthSDK = {
    configure: configure,
    getAuthBase: function () { return configuredAuthBase; },
    startLogin: startLogin,
    handleCallback: handleCallback,
    getValidToken: getValidToken,
    getIdToken: function () { return memIdToken; },
    getUser: function () { return memUser; },
    logout: logout
  };
})(window);
