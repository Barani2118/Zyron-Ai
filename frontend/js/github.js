(function (global) {
  let loadedRepos = [];

  async function initConnectPage() {
    await global.ZyronUI.initShell(['github']);
    const heading = document.getElementById('gh-conn-heading');
    const badge = document.getElementById('gh-conn-badge');
    const subtext = document.getElementById('gh-conn-subtext');
    const connectBtn = document.getElementById('gh-connect-btn');
    const disconnectBtn = document.getElementById('gh-disconnect-btn');
    const browseBtn = document.getElementById('gh-browse-btn');
    const warning = document.getElementById('github-config-warning');
    const importedList = document.getElementById('gh-imported-list');

    async function refreshStatus() {
      const statusRes = await global.ZyronAPI.get('/api/github/status');
      const d = statusRes.data || {};
      if (!d.oauth_app_configured) {
        warning.classList.remove('hidden');
      }

      if (d.connected && d.connection) {
        heading.textContent = 'GitHub OAuth App Connected';
        badge.className = 'font-label text-label-sm px-2 py-0.5 rounded-sm bg-fixed-bg text-on-fixed-bg';
        badge.textContent = 'Authorized';
        subtext.textContent = `Authenticated as @${d.connection.github_username} · Token encrypted in backend storage`;
        connectBtn.textContent = 'Re-authorize';
        disconnectBtn.classList.remove('hidden');
        browseBtn.classList.remove('hidden');
      } else {
        heading.textContent = 'GitHub Not Connected';
        badge.className = 'font-label text-label-sm px-2 py-0.5 rounded-sm bg-info-bg text-on-info-bg';
        badge.textContent = d.oauth_app_configured ? 'Disconnected' : 'Not Configured';
        subtext.textContent = d.oauth_app_configured
          ? 'Connect your GitHub account to browse public and private repositories.'
          : 'Configure GITHUB_CLIENT_ID and GITHUB_CLIENT_SECRET in backend .env to authorize GitHub access.';
        connectBtn.textContent = 'Connect GitHub Account';
        disconnectBtn.classList.add('hidden');
        browseBtn.classList.add('hidden');
      }

      // Show already-imported GitHub projects
      const projRes = await global.ZyronAPI.get('/api/projects?source_type=github');
      const projects = (projRes.data && projRes.data.projects) || [];
      if (!projects.length) {
        importedList.innerHTML = '<div class="p-4 text-body-sm text-light-on-surface-variant">No GitHub repositories imported yet.</div>';
      } else {
        importedList.innerHTML = projects.map((p) => {
          const repo = (p.repositories && p.repositories[0]) || {};
          return `
            <div class="p-4 flex items-center justify-between gap-4">
              <div class="flex items-center gap-3">
                <span class="w-9 h-9 rounded bg-light-surface-container text-light-on-surface flex items-center justify-center font-label text-label-md">GH</span>
                <div>
                  <p class="font-label text-label-lg text-light-on-surface">${global.ZyronUI.escapeHtml(repo.full_name || p.name)}</p>
                  <p class="font-body text-body-sm text-light-on-surface-variant">Branch: <span class="font-mono">${global.ZyronUI.escapeHtml(repo.selected_branch || 'main')}</span> · ${global.ZyronUI.escapeHtml(repo.language_summary || p.project_type)}</p>
                </div>
              </div>
              <a href="/pages/scan-configuration.html?project_id=${p.id}" class="px-3 py-1.5 rounded border border-light-outline-variant text-label-md font-label text-light-primary hover:bg-light-surface-container-low">Configure Scan</a>
            </div>
          `;
        }).join('');
      }
    }

    connectBtn.addEventListener('click', () => {
      window.location.href = '/api/auth/github?purpose=repo_connect';
    });

    disconnectBtn.addEventListener('click', async () => {
      try {
        await global.ZyronAPI.del('/api/github/connection');
        global.ZyronUI.showToast('GitHub integration disconnected.');
        await refreshStatus();
      } catch (err) {
        global.ZyronUI.showToast(err.message, 'error');
      }
    });

    await refreshStatus();
  }

  async function initRepoSelectionPage() {
    await global.ZyronUI.initShell(['github']);
    const tbody = document.getElementById('repo-tbody');
    const searchInput = document.getElementById('repo-search');
    const countLabel = document.getElementById('repo-count-label');
    const importBtn = document.getElementById('import-confirm-btn');
    const errBanner = document.getElementById('repo-error-banner');
    const selectAllCb = document.getElementById('select-all-repos');

    function updateSelectedCount() {
      const checked = tbody.querySelectorAll('.repo-cb:checked').length;
      importBtn.querySelector('span').textContent = `Import Selected (${checked})`;
    }

    function renderRows() {
      const q = (searchInput.value || '').trim().toLowerCase();
      const filtered = loadedRepos.filter((r) => !q || r.full_name.toLowerCase().includes(q));
      countLabel.textContent = `${filtered.length} repositories available`;
      const { escapeHtml } = global.ZyronUI;

      if (!filtered.length) {
        tbody.innerHTML = '<tr><td colspan="5" class="px-4 py-8 text-center font-body text-body-sm text-light-on-surface-variant">No repositories available. Connect your GitHub account on the GitHub Connection page.</td></tr>';
        updateSelectedCount();
        return;
      }

      tbody.innerHTML = filtered.map((r, idx) => `
        <tr class="repo-row hover:bg-light-surface-container-low/60">
          <td class="px-4 py-3"><input type="checkbox" data-repo-idx="${idx}" data-full-name="${escapeHtml(r.full_name)}" class="repo-cb" aria-label="Select ${escapeHtml(r.full_name)}"></td>
          <td class="px-3 py-3"><span class="font-label text-label-lg text-light-on-surface">${escapeHtml(r.full_name)}</span></td>
          <td class="px-3 py-3"><span class="px-2 py-0.5 rounded-sm ${r.is_private ? 'bg-info-bg text-on-info-bg' : 'bg-fixed-bg text-on-fixed-bg'} font-label text-label-sm">${r.is_private ? 'Private' : 'Public'}</span></td>
          <td class="px-3 py-3">
            <select data-branch-for="${escapeHtml(r.full_name)}" class="repo-branch-select px-2.5 py-1 rounded border border-light-outline-variant bg-light-surface-container-lowest font-mono text-mono-sm text-light-on-surface">
              <option value="${escapeHtml(r.default_branch)}" selected>${escapeHtml(r.default_branch)}</option>
            </select>
          </td>
          <td class="px-4 py-3 text-body-sm text-light-on-surface-variant">${escapeHtml(r.language || 'Multi-language')}</td>
        </tr>
      `).join('');

      tbody.querySelectorAll('.repo-cb').forEach((cb) => {
        cb.addEventListener('change', async (e) => {
          e.target.closest('tr').classList.toggle('bg-light-primary-soft/40', e.target.checked);
          updateSelectedCount();
          if (e.target.checked) {
            const fullName = e.target.getAttribute('data-full-name');
            const selectEl = tbody.querySelector(`.repo-branch-select[data-branch-for="${CSS.escape(fullName)}"]`);
            if (selectEl && selectEl.options.length <= 1) {
              try {
                const brRes = await global.ZyronAPI.get(`/api/github/repositories/${encodeURIComponent(fullName)}/branches`);
                const branches = (brRes.data && brRes.data.branches) || [];
                if (branches.length) {
                  const current = selectEl.value;
                  selectEl.innerHTML = branches.map((b) => `<option value="${escapeHtml(b.name)}" ${b.name === current ? 'selected' : ''}>${escapeHtml(b.name)}</option>`).join('');
                }
              } catch (_e) {
                // Keep default branch if branch API fails
              }
            }
          }
        });
      });
      updateSelectedCount();
    }

    try {
      const res = await global.ZyronAPI.get('/api/github/repositories');
      loadedRepos = (res.data && res.data.repositories) || [];
      renderRows();
    } catch (err) {
      errBanner.textContent = err.message || 'Unable to load GitHub repositories.';
      errBanner.classList.remove('hidden');
      renderRows();
    }

    searchInput.addEventListener('input', renderRows);
    if (selectAllCb) {
      selectAllCb.addEventListener('change', () => {
        tbody.querySelectorAll('.repo-cb').forEach((cb) => {
          cb.checked = selectAllCb.checked;
          cb.closest('tr').classList.toggle('bg-light-primary-soft/40', cb.checked);
        });
        updateSelectedCount();
      });
    }

    const importModal = document.getElementById('import-modal');
    document.getElementById('close-import-modal').addEventListener('click', () => importModal.classList.add('hidden'));

    importBtn.addEventListener('click', async () => {
      const checked = Array.from(tbody.querySelectorAll('.repo-cb:checked'));
      if (!checked.length) {
        global.ZyronUI.showToast('Select at least one repository to import.', 'warning');
        return;
      }
      const payloadItems = checked.map((cb) => {
        const fullName = cb.getAttribute('data-full-name');
        const repoObj = loadedRepos.find((r) => r.full_name === fullName) || {};
        const selectEl = tbody.querySelector(`.repo-branch-select[data-branch-for="${CSS.escape(fullName)}"]`);
        return Object.assign({}, repoObj, { selected_branch: selectEl ? selectEl.value : repoObj.default_branch });
      });

      try {
        const res = await global.ZyronAPI.post('/api/github/import', { repositories: payloadItems });
        const projects = (res.data && res.data.projects) || [];
        if (projects.length && projects[0].id) {
          document.getElementById('import-next-scan-link').href = `/pages/scan-configuration.html?project_id=${projects[0].id}`;
        }
        document.getElementById('import-modal-msg').textContent = `${projects.length} repository project(s) imported into Zyron-AI.`;
        importModal.classList.remove('hidden');
      } catch (err) {
        global.ZyronUI.showToast(err.message, 'error');
      }
    });
  }

  document.addEventListener('DOMContentLoaded', () => {
    const page = document.body.getAttribute('data-page');
    if (page === 'github-connect') initConnectPage();
    else if (page === 'repository-selection') initRepoSelectionPage();
  });
})(window);
