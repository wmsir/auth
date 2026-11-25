/*!
 * FWPT Auth SDK (OneID 2.0 OAuth2 + PKCE)
 * Zero-dependency browser SDK shared across FWPT subsystems.
 */
(function (window) {
  'use strict';

  var AUTH_BASE = '/auth';
  var memToken = null;
  var memExpiresAt = 0;
  var memUser = null;
  var refreshPromise = null;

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

  async function startLogin(opts) {
    opts = opts || {};
    var clientId = opts.clientId;
    var redirectUri = opts.redirectUri || (window.location.origin + '/auth/callback');
    var scope = opts.scope || 'openid profile offline_access';
    if (!clientId) throw new Error('clientId is required');

    var verifier = randomString(32);
    var challenge = await sha256B64url(verifier);
    var state = randomString(16);

    sessionStorage.setItem('fwpt_pkce_verifier', verifier);
    sessionStorage.setItem('fwpt_pkce_state', state);
    sessionStorage.setItem('fwpt_pkce_client', clientId);
    sessionStorage.setItem('fwpt_pkce_redirect', redirectUri);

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
    window.location.href = AUTH_BASE + '/authorize?' + q.toString();
  }

  async function handleCallback() {
    var q = new URLSearchParams(window.location.search);
    var code = q.get('code');
    var state = q.get('state');
    if (!code) throw new Error('missing authorization code');
    var expectedState = sessionStorage.getItem('fwpt_pkce_state');
    var verifier = sessionStorage.getItem('fwpt_pkce_verifier');
    var clientId = sessionStorage.getItem('fwpt_pkce_client');
    var redirectUri = sessionStorage.getItem('fwpt_pkce_redirect');
    if (!expectedState || state !== expectedState || !verifier || !clientId) {
      throw new Error('invalid PKCE state');
    }

    var res = await fetch(AUTH_BASE + '/token', {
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
    var data = await res.json();
    if (!res.ok || !data.access_token) {
      throw new Error(data.message || data.error_description || 'token exchange failed');
    }
    sessionStorage.removeItem('fwpt_pkce_verifier');
    sessionStorage.removeItem('fwpt_pkce_state');
    memToken = data.access_token;
    memExpiresAt = Date.now() + ((data.expires_in || 900) * 1000);
    if (data.refresh_token) {
      sessionStorage.setItem('fwpt_rt_client', clientId);
      sessionStorage.setItem('fwpt_rt_token', data.refresh_token);
    }
    memUser = data.user || null;
    return data;
  }

  async function getValidToken() {
    if (memToken && Date.now() + 60000 < memExpiresAt) {
      return memToken;
    }
    if (refreshPromise) return refreshPromise;
    var rt = sessionStorage.getItem('fwpt_rt_token');
    var cid = sessionStorage.getItem('fwpt_rt_client');
    if (!rt || !cid) return null;

    refreshPromise = (async function () {
      try {
        var res = await fetch(AUTH_BASE + '/token', {
          method: 'POST',
          credentials: 'same-origin',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ grant_type: 'refresh_token', client_id: cid, refresh_token: rt })
        });
        var data = await res.json();
        if (!res.ok || !data.access_token) {
          sessionStorage.removeItem('fwpt_rt_token');
          memToken = null;
          return null;
        }
        memToken = data.access_token;
        memExpiresAt = Date.now() + ((data.expires_in || 900) * 1000);
        if (data.refresh_token) sessionStorage.setItem('fwpt_rt_token', data.refresh_token);
        return memToken;
      } finally {
        refreshPromise = null;
      }
    })();
    return refreshPromise;
  }

  async function logout(postLogoutRedirect) {
    memToken = null;
    memUser = null;
    memExpiresAt = 0;
    sessionStorage.removeItem('fwpt_rt_token');
    sessionStorage.removeItem('fwpt_rt_client');
    var url = AUTH_BASE + '/logout';
    if (postLogoutRedirect) {
      url += '?post_logout_redirect_uri=' + encodeURIComponent(postLogoutRedirect);
    }
    window.location.href = url;
  }

  window.FWPTAuthSDK = {
    startLogin: startLogin,
    handleCallback: handleCallback,
    getValidToken: getValidToken,
    getUser: function () { return memUser; },
    logout: logout
  };
})(window);
