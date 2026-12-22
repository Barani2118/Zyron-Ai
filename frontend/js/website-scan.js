(function (global) {
  async function initWebsiteScan() {
    await global.ZyronUI.initShell(['scanning']);
    const params = new URLSearchParams(window.location.search);
    const projectId = params.get('project_id');

    const form = document.getElementById('website-form');
    const errEl = document.getElementById('website-error-banner');
    const submitBtn = document.getElementById('add-target-btn');

    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      errEl.classList.add('hidden');
      const target_url = document.getElementById('target-url').value.trim();
      const environment = document.getElementById('target-env').value;
      const included_paths = document.getElementById('included-paths').value.trim();
      const excluded_paths = document.getElementById('excluded-paths').value.trim();
      const authorization_confirmed = document.getElementById('auth-confirm-cb').checked;

      if (!target_url) {
        errEl.textContent = 'Target Base URL is required.';
        errEl.classList.remove('hidden');
        return;
      }
      if (!authorization_confirmed) {
        errEl.textContent = 'You must confirm explicit authorization to scan this target URL.';
        errEl.classList.remove('hidden');
        return;
      }

      submitBtn.disabled = true;
      try {
        const res = await global.ZyronAPI.post('/api/scan-targets/website', {
          project_id: projectId ? Number(projectId) : null,
          target_url,
          environment,
          included_paths,
          excluded_paths,
          authorization_confirmed
        });
        const pid = res.data && res.data.project && res.data.project.id;
        global.ZyronUI.showToast('Authorised website target registered.');
        window.location.href = pid
          ? `/pages/scan-configuration.html?project_id=${pid}&workflow=website`
          : '/pages/scan-configuration.html?workflow=website';
      } catch (err) {
        errEl.textContent = err.message || 'Target URL validation failed.';
        errEl.classList.remove('hidden');
      } finally {
        submitBtn.disabled = false;
      }
    });
  }

  document.addEventListener('DOMContentLoaded', initWebsiteScan);
})(window);
