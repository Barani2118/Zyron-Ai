(function (global) {
  global.ZyronSession = {
    user: null,
    readyPromise: null
  };

  async function requireAuth() {
    if (global.ZyronSession.readyPromise) {
      return global.ZyronSession.readyPromise;
    }
    global.ZyronSession.readyPromise = (async () => {
      try {
        const resp = await global.ZyronAPI.get('/api/auth/me', { skipAuthRedirect: true });
        if (!resp || !resp.data || !resp.data.user) {
          throw new Error('Unauthenticated');
        }
        global.ZyronSession.user = resp.data.user;
        if (resp.data.csrf_token) {
          global.ZyronAPI.setCsrfToken(resp.data.csrf_token);
        }
        return resp.data.user;
      } catch (_err) {
        const next = encodeURIComponent(window.location.pathname + window.location.search);
        window.location.replace(`/login.html?next=${next}`);
        throw _err;
      }
    })();
    return global.ZyronSession.readyPromise;
  }

  async function checkOptionalAuth() {
    try {
      const resp = await global.ZyronAPI.get('/api/auth/me', { skipAuthRedirect: true });
      if (resp && resp.data && resp.data.user) {
        global.ZyronSession.user = resp.data.user;
        return resp.data.user;
      }
    } catch (_err) {
      return null;
    }
    return null;
  }

  global.ZyronGuard = {
    requireAuth,
    checkOptionalAuth
  };
})(window);
