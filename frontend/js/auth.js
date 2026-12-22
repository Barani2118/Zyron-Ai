(function (global) {
  function setBanner(id, message, isError = true) {
    const el = document.getElementById(id);
    if (!el) return;
    if (!message) {
      el.classList.add('hidden');
      el.textContent = '';
      return;
    }
    el.className = isError ? 'form-error-banner' : 'form-success-banner';
    el.textContent = message;
    el.classList.remove('hidden');
  }

  function evaluatePasswordStrength(pw) {
    let score = 0;
    if (!pw) return { score: 0, label: '', color: '#CBD5E1', pct: 0 };
    if (pw.length >= 8) score++;
    if (/[A-Z]/.test(pw)) score++;
    if (/[a-z]/.test(pw)) score++;
    if (/[0-9]/.test(pw)) score++;
    if (/[^A-Za-z0-9]/.test(pw)) score++;
    const map = [
      { label: 'Too weak', color: '#DC2626', pct: 20 },
      { label: 'Weak', color: '#DC2626', pct: 35 },
      { label: 'Fair', color: '#EA580C', pct: 55 },
      { label: 'Good', color: '#B45309', pct: 75 },
      { label: 'Strong', color: '#15803D', pct: 100 },
      { label: 'Strong', color: '#15803D', pct: 100 }
    ];
    return Object.assign({ score }, map[score]);
  }

  function bindOAuthButtons() {
    const googleBtn = document.getElementById('oauth-google-btn');
    const githubBtn = document.getElementById('oauth-github-btn');
    if (googleBtn) {
      googleBtn.addEventListener('click', () => {
        window.location.href = '/api/auth/google';
      });
    }
    if (githubBtn) {
      githubBtn.addEventListener('click', () => {
        window.location.href = '/api/auth/github';
      });
    }
  }

  async function initLogin() {
    await global.ZyronConfig.hydrateDom(['auth']);
    const existing = await global.ZyronGuard.checkOptionalAuth();
    if (existing) {
      window.location.replace('/pages/dashboard.html');
      return;
    }
    bindOAuthButtons();
    const params = new URLSearchParams(window.location.search);
    if (params.get('registered') === '1') {
      setBanner('auth-message', 'Account created successfully. Please sign in.', false);
    }
    if (params.get('reset') === '1') {
      setBanner('auth-message', 'Password updated. Sign in with your new password.', false);
    }

    const form = document.getElementById('login-form');
    if (!form) return;
    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      setBanner('auth-message', '');
      const email = document.getElementById('email').value.trim();
      const password = document.getElementById('password').value;
      if (!email || !password) {
        setBanner('auth-message', 'Email and password are required.');
        return;
      }
      const btn = document.getElementById('submit-btn');
      btn.disabled = true;
      try {
        await global.ZyronAPI.post('/api/auth/login', { email, password }, { skipAuthRedirect: true });
        const nextUrl = params.get('next');
        window.location.href = (nextUrl && nextUrl.startsWith('/')) ? nextUrl : '/pages/dashboard.html';
      } catch (err) {
        setBanner('auth-message', err.message || 'Invalid credentials.');
      } finally {
        btn.disabled = false;
      }
    });
  }

  async function initRegister() {
    await global.ZyronConfig.hydrateDom(['auth']);
    bindOAuthButtons();
    const pwInput = document.getElementById('password');
    const bar = document.getElementById('pw-strength-bar');
    const label = document.getElementById('pw-strength-label');
    if (pwInput && bar && label) {
      pwInput.addEventListener('input', () => {
        const res = evaluatePasswordStrength(pwInput.value);
        bar.style.width = `${res.pct}%`;
        bar.style.backgroundColor = res.color;
        label.textContent = res.label;
      });
    }

    const form = document.getElementById('register-form');
    if (!form) return;
    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      setBanner('auth-message', '');
      const full_name = document.getElementById('full-name').value.trim();
      const email = document.getElementById('email').value.trim();
      const password = document.getElementById('password').value;
      const confirm_password = document.getElementById('confirm-password').value;

      if (!full_name || !email || !password || !confirm_password) {
        setBanner('auth-message', 'All registration fields are required.');
        return;
      }
      if (password !== confirm_password) {
        setBanner('auth-message', 'Passwords do not match.');
        return;
      }
      const strength = evaluatePasswordStrength(password);
      if (strength.score < 5) {
        setBanner('auth-message', 'Password must be at least 8 characters and include uppercase, lowercase, number, and symbol.');
        return;
      }

      const btn = document.getElementById('submit-btn');
      btn.disabled = true;
      try {
        await global.ZyronAPI.post('/api/auth/register', { full_name, email, password, confirm_password }, { skipAuthRedirect: true });
        window.location.href = '/pages/dashboard.html';
      } catch (err) {
        setBanner('auth-message', err.message || 'Registration failed.');
      } finally {
        btn.disabled = false;
      }
    });
  }

  async function initForgotPassword() {
    await global.ZyronConfig.hydrateDom(['auth']);
    const form = document.getElementById('forgot-form');
    if (!form) return;
    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      setBanner('auth-message', '');
      const email = document.getElementById('email').value.trim();
      if (!email) {
        setBanner('auth-message', 'Please enter your email address.');
        return;
      }
      const btn = document.getElementById('submit-btn');
      btn.disabled = true;
      try {
        const res = await global.ZyronAPI.post('/api/auth/forgot-password', { email }, { skipAuthRedirect: true });
        const msg = (res && res.message) || 'If an account matches that email, password reset instructions have been issued.';
        setBanner('auth-message', msg, false);
      } catch (err) {
        setBanner('auth-message', err.message || 'Unable to process password reset request.');
      } finally {
        btn.disabled = false;
      }
    });
  }

  async function initResetPassword() {
    await global.ZyronConfig.hydrateDom(['auth']);
    const params = new URLSearchParams(window.location.search);
    const tokenInput = document.getElementById('reset-token');
    if (tokenInput && params.get('token')) {
      tokenInput.value = params.get('token');
    }
    const form = document.getElementById('reset-form');
    if (!form) return;
    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      setBanner('auth-message', '');
      const token = (tokenInput ? tokenInput.value.trim() : '') || params.get('token') || '';
      const new_password = document.getElementById('new-password').value;
      const confirm_password = document.getElementById('confirm-password').value;
      if (!token) {
        setBanner('auth-message', 'Reset token is missing.');
        return;
      }
      if (new_password !== confirm_password) {
        setBanner('auth-message', 'Passwords do not match.');
        return;
      }
      const btn = document.getElementById('submit-btn');
      btn.disabled = true;
      try {
        await global.ZyronAPI.post('/api/auth/reset-password', { token, new_password, confirm_password }, { skipAuthRedirect: true });
        window.location.href = '/login.html?reset=1';
      } catch (err) {
        setBanner('auth-message', err.message || 'Unable to reset password.');
      } finally {
        btn.disabled = false;
      }
    });
  }

  async function initOAuthCallback() {
    await global.ZyronConfig.hydrateDom(['auth']);
    const params = new URLSearchParams(window.location.search);
    const nextUrl = params.get('next') || '/pages/dashboard.html';
    try {
      const user = await global.ZyronGuard.checkOptionalAuth();
      if (user) {
        setTimeout(() => {
          window.location.replace(nextUrl.startsWith('/') ? nextUrl : '/pages/dashboard.html');
        }, 450);
      } else {
        window.location.replace('/auth-error.html?reason=session_not_established');
      }
    } catch (_err) {
      window.location.replace('/auth-error.html?reason=oauth_callback_failed');
    }
  }

  async function initAuthError() {
    await global.ZyronConfig.hydrateDom(['auth']);
    const params = new URLSearchParams(window.location.search);
    const reason = params.get('reason') || 'authentication_error';
    const detail = params.get('message');
    const messages = {
      google_not_configured: 'Google OAuth is not configured on this server. Set GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET in backend .env.',
      github_not_configured: 'GitHub OAuth is not configured on this server. Set GITHUB_CLIENT_ID and GITHUB_CLIENT_SECRET in backend .env.',
      invalid_state: 'OAuth state verification failed or expired. Please start sign-in again.',
      access_denied: 'Authorization was cancelled at the identity provider.',
      unverified_email: 'Your OAuth provider account does not have a verified primary email address.',
      oauth_exchange_failed: 'Failed to exchange authorization code with the OAuth provider.',
      session_not_established: 'Authenticated session could not be established. Please try again.'
    };
    const msgEl = document.getElementById('error-reason-text');
    if (msgEl) {
      msgEl.textContent = detail || messages[reason] || 'Authentication could not be completed. Please retry.';
    }
  }

  document.addEventListener('DOMContentLoaded', () => {
    const page = document.body.getAttribute('data-auth-page');
    if (page === 'login') initLogin();
    else if (page === 'register') initRegister();
    else if (page === 'forgot-password') initForgotPassword();
    else if (page === 'reset-password') initResetPassword();
    else if (page === 'oauth-callback') initOAuthCallback();
    else if (page === 'auth-error') initAuthError();
  });
})(window);
