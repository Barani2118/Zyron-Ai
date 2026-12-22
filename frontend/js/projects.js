(function (global) {
  let allProjects = [];
  let pendingDeleteId = null;

  function healthBadge(health) {
    if (health === 'at_risk') return '<span class="font-label text-label-sm px-2 py-0.5 rounded-sm bg-critical-bg text-on-critical-bg">At Risk</span>';
    if (health === 'needs_review') return '<span class="font-label text-label-sm px-2 py-0.5 rounded-sm bg-high-bg text-on-high-bg">Needs Review</span>';
    if (health === 'healthy') return '<span class="font-label text-label-sm px-2 py-0.5 rounded-sm bg-fixed-bg text-on-fixed-bg">Healthy</span>';
    return '<span class="font-label text-label-sm px-2 py-0.5 rounded-sm bg-info-bg text-on-info-bg">Not Scanned</span>';
  }

  function sourceBadge(sourceType) {
    if (sourceType === 'github') return '<span class="font-label text-label-sm px-2 py-0.5 rounded-sm bg-info-bg text-on-info-bg">GitHub</span>';
    if (sourceType === 'website') return '<span class="font-label text-label-sm px-2 py-0.5 rounded-sm bg-low-bg text-on-low-bg">Website URL</span>';
    return '<span class="font-label text-label-sm px-2 py-0.5 rounded-sm bg-info-bg text-on-info-bg">ZIP Upload</span>';
  }

  function renderProjects() {
    const tbody = document.getElementById('projects-tbody');
    const search = (document.getElementById('project-search').value || '').trim().toLowerCase();
    const typeF = document.getElementById('type-filter').value;
    const statusF = document.getElementById('status-filter').value;

    const filtered = allProjects.filter((p) => {
      const text = `${p.name} ${p.description || ''}`.toLowerCase();
      if (search && !text.includes(search)) return false;
      if (typeF !== 'all' && p.source_type !== typeF) return false;
      if (statusF !== 'all' && p.health_status !== statusF) return false;
      return true;
    });

    document.getElementById('visible-count').textContent = String(filtered.length);
    const { escapeHtml, formatRelativeTime } = global.ZyronUI;

    if (!filtered.length) {
      tbody.innerHTML = '<tr><td colspan="7" class="px-4 py-8 text-center font-body text-body-sm text-light-on-surface-variant">No projects match your current criteria. <a href="/pages/project-create.html" class="text-light-primary hover:underline">Create a project</a> to start scanning.</td></tr>';
      return;
    }

    tbody.innerHTML = filtered.map((p) => {
      const s = p.issue_summary || {};
      const repo = (p.repositories && p.repositories[0]) || null;
      const target = (p.scan_targets && p.scan_targets[p.scan_targets.length - 1]) || null;
      const targetLabel = repo ? repo.selected_branch : target && target.target_url ? target.target_url : target && target.archive_filename ? target.archive_filename : 'Unconfigured';
      const subtitle = repo ? `${repo.full_name} · ${repo.language_summary || 'Repository'}` : target && target.detected_languages ? `${target.file_count} files · ${target.detected_languages}` : (p.description || p.project_type);
      const scanUrl = p.source_type === 'website' ? `/pages/scan-configuration.html?project_id=${p.id}&workflow=website` : `/pages/scan-configuration.html?project_id=${p.id}`;

      return `
        <tr class="project-row hover:bg-light-surface-container-low/60">
          <td class="px-4 py-3">
            <span class="font-label text-label-lg text-light-on-surface block">${escapeHtml(p.name)}</span>
            <span class="font-body text-body-sm text-light-on-surface-variant">${escapeHtml(subtitle)}</span>
          </td>
          <td class="px-3 py-3">${sourceBadge(p.source_type)}</td>
          <td class="px-3 py-3"><span class="font-mono text-mono-sm text-light-on-surface">${escapeHtml(targetLabel)}</span></td>
          <td class="px-3 py-3 tabular-nums">
            <div class="flex items-center gap-1">
              <span class="px-1.5 py-0.5 rounded-sm bg-critical-bg text-on-critical-bg font-label text-label-sm">${s.critical || 0}C</span>
              <span class="px-1.5 py-0.5 rounded-sm bg-high-bg text-on-high-bg font-label text-label-sm">${s.high || 0}H</span>
              <span class="px-1.5 py-0.5 rounded-sm bg-medium-bg text-on-medium-bg font-label text-label-sm">${s.medium || 0}M</span>
              <span class="px-1.5 py-0.5 rounded-sm bg-low-bg text-on-low-bg font-label text-label-sm">${s.low || 0}L</span>
            </div>
          </td>
          <td class="px-3 py-3">${healthBadge(p.health_status)}</td>
          <td class="px-3 py-3 tabular-nums"><span class="font-mono text-mono-sm text-light-on-surface-variant">${escapeHtml(formatRelativeTime(p.last_scan_at))}</span></td>
          <td class="px-4 py-3 text-right">
            <div class="inline-flex items-center gap-1.5">
              <a href="/pages/issues.html?project_id=${p.id}" class="px-2.5 py-1 rounded border border-light-outline-variant text-label-sm font-label text-light-on-surface hover:bg-light-surface-container-low">Issues</a>
              <a href="${scanUrl}" class="px-2.5 py-1 rounded bg-light-primary text-light-on-primary text-label-sm font-label hover:bg-light-primary-container">Scan</a>
              <button type="button" data-edit-id="${p.id}" class="edit-proj-btn px-2 py-1 rounded border border-light-outline-variant text-label-sm font-label text-light-on-surface-variant hover:bg-light-surface-container-low">Edit</button>
              <button type="button" data-del-id="${p.id}" class="del-proj-btn px-2 py-1 rounded border border-critical/40 text-label-sm font-label text-critical hover:bg-critical-bg">Delete</button>
            </div>
          </td>
        </tr>
      `;
    }).join('');

    tbody.querySelectorAll('.edit-proj-btn').forEach((btn) => {
      btn.addEventListener('click', () => openEditModal(Number(btn.getAttribute('data-edit-id'))));
    });
    tbody.querySelectorAll('.del-proj-btn').forEach((btn) => {
      btn.addEventListener('click', () => openDeleteModal(Number(btn.getAttribute('data-del-id'))));
    });
  }

  function openEditModal(id) {
    const p = allProjects.find((x) => x.id === id);
    if (!p) return;
    document.getElementById('edit-project-id').value = String(p.id);
    document.getElementById('edit-project-name').value = p.name;
    document.getElementById('edit-project-desc').value = p.description || '';
    document.getElementById('edit-project-type').value = p.project_type || 'web_app';
    document.getElementById('edit-project-modal').classList.remove('hidden');
  }

  function openDeleteModal(id) {
    pendingDeleteId = id;
    document.getElementById('delete-project-modal').classList.remove('hidden');
  }

  async function initListing() {
    await global.ZyronUI.initShell(['projects']);
    const searchEl = document.getElementById('project-search');
    const typeEl = document.getElementById('type-filter');
    const statusEl = document.getElementById('status-filter');
    [searchEl, typeEl, statusEl].forEach((el) => {
      el.addEventListener('input', renderProjects);
      el.addEventListener('change', renderProjects);
    });

    async function fetchProjects() {
      const res = await global.ZyronAPI.get('/api/projects');
      allProjects = (res.data && res.data.projects) || [];
      renderProjects();
    }

    const editModal = document.getElementById('edit-project-modal');
    document.getElementById('close-edit-project-btn').addEventListener('click', () => editModal.classList.add('hidden'));
    document.getElementById('cancel-edit-project-btn').addEventListener('click', () => editModal.classList.add('hidden'));
    document.getElementById('edit-project-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const id = Number(document.getElementById('edit-project-id').value);
      try {
        await global.ZyronAPI.put(`/api/projects/${id}`, {
          name: document.getElementById('edit-project-name').value.trim(),
          description: document.getElementById('edit-project-desc').value.trim(),
          project_type: document.getElementById('edit-project-type').value
        });
        editModal.classList.add('hidden');
        global.ZyronUI.showToast('Project updated.');
        await fetchProjects();
      } catch (err) {
        global.ZyronUI.showToast(err.message, 'error');
      }
    });

    const delModal = document.getElementById('delete-project-modal');
    document.getElementById('cancel-delete-project-btn').addEventListener('click', () => delModal.classList.add('hidden'));
    document.getElementById('confirm-delete-project-btn').addEventListener('click', async () => {
      if (!pendingDeleteId) return;
      try {
        await global.ZyronAPI.del(`/api/projects/${pendingDeleteId}`);
        delModal.classList.add('hidden');
        pendingDeleteId = null;
        global.ZyronUI.showToast('Project deleted.');
        await fetchProjects();
      } catch (err) {
        global.ZyronUI.showToast(err.message, 'error');
      }
    });

    await fetchProjects();
  }

  async function initCreatePage() {
    await global.ZyronUI.initShell(['projects']);

    const badge = document.getElementById('create-gh-badge');
    try {
      const statusRes = await global.ZyronAPI.get('/api/github/status');
      const st = statusRes.data || {};
      if (st.connected) {
        badge.className = 'font-label text-label-sm px-2 py-0.5 rounded-sm bg-fixed-bg text-on-fixed-bg';
        badge.textContent = 'Connected';
      } else if (!st.oauth_app_configured) {
        badge.className = 'font-label text-label-sm px-2 py-0.5 rounded-sm bg-medium-bg text-on-medium-bg';
        badge.textContent = 'Not Configured';
      } else {
        badge.className = 'font-label text-label-sm px-2 py-0.5 rounded-sm bg-info-bg text-on-info-bg';
        badge.textContent = 'Not Connected';
      }
    } catch (_err) {
      badge.textContent = 'Unavailable';
    }

    document.querySelectorAll('.create-source-btn').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const source = btn.getAttribute('data-source-action');
        const name = document.getElementById('create-project-name').value.trim();
        const desc = document.getElementById('create-project-desc').value.trim();
        const pType = document.getElementById('create-project-type').value;
        const errEl = document.getElementById('create-project-error');
        errEl.classList.add('hidden');

        if (source === 'github') {
          if (name) {
            try {
              const res = await global.ZyronAPI.post('/api/projects', { name, description: desc, project_type: pType, source_type: 'github' });
              const pid = res.data.project.id;
              window.location.href = `/pages/github-connect.html?project_id=${pid}`;
              return;
            } catch (err) {
              errEl.textContent = err.message;
              errEl.classList.remove('hidden');
              return;
            }
          }
          window.location.href = '/pages/github-connect.html';
          return;
        }

        if (!name) {
          const targetPage = source === 'zip' ? '/pages/zip-upload.html' : '/pages/website-scan.html';
          window.location.href = targetPage;
          return;
        }

        try {
          const res = await global.ZyronAPI.post('/api/projects', {
            name,
            description: desc,
            project_type: pType,
            source_type: source
          });
          const pid = res.data.project.id;
          const targetPage = source === 'zip' ? `/pages/zip-upload.html?project_id=${pid}` : `/pages/website-scan.html?project_id=${pid}`;
          window.location.href = targetPage;
        } catch (err) {
          errEl.textContent = err.message || 'Unable to create project';
          errEl.classList.remove('hidden');
        }
      });
    });
  }

  document.addEventListener('DOMContentLoaded', () => {
    const page = document.body.getAttribute('data-page');
    if (page === 'projects-listing') initListing();
    else if (page === 'project-create') initCreatePage();
  });
})(window);
