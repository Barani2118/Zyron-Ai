(function (global) {
  async function initSettings() {
    await global.ZyronUI.initShell(['settings']);

    const [profRes, connRes] = await Promise.all([
      global.ZyronAPI.get('/api/settings/profile'),
      global.ZyronAPI.get('/api/settings/connections')
    ]);

    const u = profRes.data.user;
    document.getElementById('settings-full-name').value = u.full_name || '';
    document.getElementById('settings-email').value = u.email || '';

    const np = u.notification_preferences || {};
    const ap = u.app_preferences || {};
    document.getElementById('pref-critical-alerts').checked = np.critical_alerts !== false;
    document.getElementById('pref-scan-complete').checked = np.scan_completion !== false;
    document.getElementById('pref-auto-rescan').checked = ap.auto_rescan_on_approve !== false;

    const conns = connRes.data || {};
    const gh = conns.github_repository_connection || {};
    const ghBadge = document.getElementById('settings-gh-badge');
    const ghDesc = document.getElementById('settings-gh-desc');
    if (gh.connected && gh.connection) {
      ghBadge.className = 'px-2 py-0.5 rounded-sm bg-fixed-bg text-on-fixed-bg font-label text-label-sm';
      ghBadge.textContent = `Connected: @${gh.connection.github_username}`;
      ghDesc.textContent = 'GitHub repository integration is authorized.';
    } else {
      ghBadge.className = 'px-2 py-0.5 rounded-sm bg-info-bg text-on-info-bg font-label text-label-sm';
      ghBadge.textContent = conns.github_oauth_configured ? 'Not Connected' : 'Not Configured';
      ghDesc.textContent = conns.github_oauth_configured
        ? 'Connect your GitHub account to scan public and private repositories.'
        : 'Set GITHUB_CLIENT_ID and GITHUB_CLIENT_SECRET in backend .env.';
    }

    document.getElementById('save-settings-btn').addEventListener('click', async () => {
      try {
        await global.ZyronAPI.put('/api/settings/profile', {
          full_name: document.getElementById('settings-full-name').value.trim(),
          email: document.getElementById('settings-email').value.trim(),
          notification_preferences: {
            critical_alerts: document.getElementById('pref-critical-alerts').checked,
            scan_completion: document.getElementById('pref-scan-complete').checked
          },
          app_preferences: {
            auto_rescan_on_approve: document.getElementById('pref-auto-rescan').checked
          }
        });
        global.ZyronUI.showToast('Profile and preferences saved.');
      } catch (err) {
        global.ZyronUI.showToast(err.message, 'error');
      }
    });

    document.getElementById('password-update-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        await global.ZyronAPI.put('/api/settings/password', {
          current_password: document.getElementById('cur-password').value,
          new_password: document.getElementById('new-password').value,
          confirm_password: document.getElementById('conf-password').value
        });
        document.getElementById('cur-password').value = '';
        document.getElementById('new-password').value = '';
        document.getElementById('conf-password').value = '';
        global.ZyronUI.showToast('Password updated successfully.');
      } catch (err) {
        global.ZyronUI.showToast(err.message, 'error');
      }
    });

    document.getElementById('settings-logout-btn').addEventListener('click', async () => {
      await global.ZyronAPI.post('/api/auth/logout', {}, { skipAuthRedirect: true });
      window.location.href = '/login.html';
    });
  }

  document.addEventListener('DOMContentLoaded', initSettings);
})(window);
