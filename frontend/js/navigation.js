(function (global) {
  function escapeHtml(str) {
    if (str === null || str === undefined) return '';
    return String(str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function getInitials(name) {
    if (!name) return 'ZU';
    const parts = String(name).trim().split(/\s+/);
    if (parts.length === 1) return parts[0].slice(0, 2).toUpperCase();
    return (parts[0][0] + parts[parts.length - 1][0]).toUpperCase();
  }

  function formatRelativeTime(iso) {
    if (!iso) return 'Never';
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return String(iso);
    const diffSec = Math.max(0, Math.floor((Date.now() - d.getTime()) / 1000));
    if (diffSec < 60) return `${diffSec}s ago`;
    if (diffSec < 3600) return `${Math.floor(diffSec / 60)}m ago`;
    if (diffSec < 86400) return `${Math.floor(diffSec / 3600)}h ago`;
    return d.toISOString().slice(0, 10);
  }

  function formatShortDate(iso) {
    if (!iso) return '—';
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return String(iso);
    return d.toISOString().replace('T', ' ').slice(0, 16) + ' UTC';
  }

  function severityBadge(sev) {
    const s = String(sev || 'info').toLowerCase();
    const map = {
      critical: { cls: 'bg-critical-bg text-on-critical-bg', label: 'Critical' },
      high: { cls: 'bg-high-bg text-on-high-bg', label: 'High' },
      medium: { cls: 'bg-medium-bg text-on-medium-bg', label: 'Medium' },
      low: { cls: 'bg-low-bg text-on-low-bg', label: 'Low' },
      fixed: { cls: 'bg-fixed-bg text-on-fixed-bg', label: 'Fixed' },
      info: { cls: 'bg-info-bg text-on-info-bg', label: 'Info' }
    };
    const meta = map[s] || map.info;
    return `<span class="px-2 py-0.5 rounded-sm font-label text-label-sm ${meta.cls}">${escapeHtml(meta.label)}</span>`;
  }

  function statusBadge(status) {
    const s = String(status || 'open').toLowerCase();
    const map = {
      open: { cls: 'bg-critical-bg text-on-critical-bg', label: 'Open' },
      in_review: { cls: 'bg-low-bg text-on-low-bg', label: 'In Review' },
      fix_proposed: { cls: 'bg-high-bg text-on-high-bg', label: 'Fix Proposed' },
      approved: { cls: 'bg-low-bg text-on-low-bg', label: 'Approved' },
      fixed: { cls: 'bg-fixed-bg text-on-fixed-bg', label: 'Fixed' },
      accepted_risk: { cls: 'bg-info-bg text-on-info-bg', label: 'Accepted Risk' },
      false_positive: { cls: 'bg-info-bg text-on-info-bg', label: 'False Positive' },
      completed: { cls: 'bg-fixed-bg text-on-fixed-bg', label: 'Completed' },
      running: { cls: 'bg-low-bg text-on-low-bg', label: 'Running' },
      queued: { cls: 'bg-info-bg text-on-info-bg', label: 'Queued' },
      preparing: { cls: 'bg-info-bg text-on-info-bg', label: 'Preparing' },
      analysing: { cls: 'bg-low-bg text-on-low-bg', label: 'Analysing' },
      failed: { cls: 'bg-critical-bg text-on-critical-bg', label: 'Failed' },
      cancelled: { cls: 'bg-info-bg text-on-info-bg', label: 'Cancelled' }
    };
    const meta = map[s] || { cls: 'bg-info-bg text-on-info-bg', label: status || 'Unknown' };
    return `<span class="px-2 py-0.5 rounded-sm font-label text-label-sm ${meta.cls}">${escapeHtml(meta.label)}</span>`;
  }

  function showToast(message, variant = 'success') {
    let container = document.getElementById('zyron-toast-container');
    if (!container) {
      container = document.createElement('div');
      container.id = 'zyron-toast-container';
      container.style.cssText = 'position:fixed;right:20px;bottom:20px;z-index:60;display:flex;flex-direction:column;gap:8px;max-width:380px;';
      document.body.appendChild(container);
    }
    const toast = document.createElement('div');
    const cls = variant === 'error'
      ? 'border border-critical bg-critical-bg text-on-critical-bg'
      : variant === 'warning'
        ? 'border border-medium/30 bg-medium-bg text-on-medium-bg'
        : 'border border-fixed bg-fixed-bg text-on-fixed-bg';
    toast.className = `px-4 py-2.5 rounded shadow-lg font-label text-label-md ${cls}`;
    toast.textContent = message;
    container.appendChild(toast);
    setTimeout(() => {
      toast.remove();
    }, 3500);
  }

  function setupMobileDrawer() {
    const sidebar = document.getElementById('app-sidebar');
    const backdrop = document.getElementById('sidebar-backdrop');
    const openBtn = document.getElementById('open-sidebar-btn');
    const closeBtn = document.getElementById('close-sidebar-btn');
    if (!sidebar) return;

    function toggleSidebar(open) {
      sidebar.classList.toggle('-translate-x-full', !open);
      if (backdrop) backdrop.classList.toggle('hidden', !open);
    }

    if (openBtn) openBtn.addEventListener('click', () => toggleSidebar(true));
    if (closeBtn) closeBtn.addEventListener('click', () => toggleSidebar(false));
    if (backdrop) backdrop.addEventListener('click', () => toggleSidebar(false));
  }

  function setupHeaderControls(user) {
    // Hydrate profile menu
    const initialsEl = document.getElementById('header-user-initials');
    const nameEl = document.getElementById('header-user-name');
    const menuNameEl = document.getElementById('profile-menu-name');
    const menuEmailEl = document.getElementById('profile-menu-email');
    if (user) {
      if (initialsEl) initialsEl.textContent = getInitials(user.full_name);
      if (nameEl) nameEl.textContent = user.full_name;
      if (menuNameEl) menuNameEl.textContent = user.full_name;
      if (menuEmailEl) menuEmailEl.textContent = user.email;
    }

    // Popovers
    const notifBtn = document.getElementById('notifications-btn');
    const notifPopover = document.getElementById('notifications-popover');
    const profileBtn = document.getElementById('profile-btn');
    const profileMenu = document.getElementById('profile-menu');

    if (notifBtn && notifPopover) {
      notifBtn.addEventListener('click', (e) => {
        e.stopPropagation();
        if (profileMenu) profileMenu.classList.add('hidden');
        const isHidden = notifPopover.classList.toggle('hidden');
        notifBtn.setAttribute('aria-expanded', String(!isHidden));
      });
    }

    if (profileBtn && profileMenu) {
      profileBtn.addEventListener('click', (e) => {
        e.stopPropagation();
        if (notifPopover) notifPopover.classList.add('hidden');
        const isHidden = profileMenu.classList.toggle('hidden');
        profileBtn.setAttribute('aria-expanded', String(!isHidden));
      });
    }

    document.addEventListener('click', () => {
      if (notifPopover) notifPopover.classList.add('hidden');
      if (profileMenu) profileMenu.classList.add('hidden');
    });

    // Logout button
    const logoutBtn = document.getElementById('header-logout-btn');
    if (logoutBtn) {
      logoutBtn.addEventListener('click', async () => {
        try {
          await global.ZyronAPI.post('/api/auth/logout', {}, { skipAuthRedirect: true });
        } catch (_e) {
          // ignore
        }
        window.location.href = '/login.html';
      });
    }

    // Global Search input (⌘K + Enter -> issues page)
    const searchInput = document.getElementById('global-search-input');
    if (searchInput) {
      document.addEventListener('keydown', (e) => {
        if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
          e.preventDefault();
          searchInput.focus();
        }
      });
      searchInput.addEventListener('keydown', (e) => {
        if (e.key === 'Enter') {
          e.preventDefault();
          const q = searchInput.value.trim();
          window.location.href = q ? `/pages/issues.html?q=${encodeURIComponent(q)}` : '/pages/issues.html';
        }
      });
    }

    // Quick Scan modal wiring
    const quickScanModal = document.getElementById('quick-scan-modal');
    const quickScanBtn = document.getElementById('quick-scan-btn');
    const closeQuickScanBtn = document.getElementById('close-quick-scan-btn');
    const cancelQuickScanBtn = document.getElementById('cancel-quick-scan-btn');
    const quickScanForm = document.getElementById('quick-scan-form');
    const quickScanProjectSelect = document.getElementById('quick-scan-project');

    async function populateQuickScanProjects() {
      if (!quickScanProjectSelect) return;
      try {
        const res = await global.ZyronAPI.get('/api/projects');
        const projects = (res.data && res.data.projects) || [];
        if (!projects.length) {
          quickScanProjectSelect.innerHTML = '<option value="">No projects created yet — create a project first</option>';
          return;
        }
        quickScanProjectSelect.innerHTML = projects.map((p) => {
          const sourceLabel = p.source_type === 'github' ? 'GitHub' : p.source_type === 'website' ? 'Authorised URL' : 'ZIP Archive';
          return `<option value="${p.id}" data-source="${escapeHtml(p.source_type)}">${escapeHtml(p.name)} (${escapeHtml(sourceLabel)})</option>`;
        }).join('');
      } catch (_err) {
        quickScanProjectSelect.innerHTML = '<option value="">Unable to load projects</option>';
      }
    }

    if (quickScanBtn && quickScanModal) {
      quickScanBtn.addEventListener('click', () => {
        quickScanModal.classList.remove('hidden');
        populateQuickScanProjects();
      });
      if (closeQuickScanBtn) closeQuickScanBtn.addEventListener('click', () => quickScanModal.classList.add('hidden'));
      if (cancelQuickScanBtn) cancelQuickScanBtn.addEventListener('click', () => quickScanModal.classList.add('hidden'));
    }

    if (quickScanForm) {
      quickScanForm.addEventListener('submit', async (e) => {
        e.preventDefault();
        const projectId = Number(quickScanProjectSelect && quickScanProjectSelect.value);
        if (!projectId) {
          showToast('Please create or select a target project first.', 'warning');
          window.location.href = '/pages/project-create.html';
          return;
        }
        const selectedOption = quickScanProjectSelect.options[quickScanProjectSelect.selectedIndex];
        const sourceType = selectedOption ? selectedOption.getAttribute('data-source') : 'zip';
        const workflowRadio = quickScanForm.querySelector('input[name="scan_workflow"]:checked');
        const workflow = workflowRadio ? workflowRadio.value : (sourceType === 'website' ? 'dast' : 'sast');

        try {
          const endpoint = workflow === 'dast' ? '/api/scans/website' : '/api/scans/source';
          const payload = workflow === 'dast'
            ? { project_id: projectId, scanners: ['zap'], scan_mode: 'passive' }
            : { project_id: projectId, scanners: ['semgrep', 'bandit', 'trivy', 'gitleaks'] };
          const res = await global.ZyronAPI.post(endpoint, payload);
          const scanId = res.data && res.data.scan && res.data.scan.id;
          quickScanModal.classList.add('hidden');
          window.location.href = scanId ? `/pages/scan-progress.html?scan_id=${scanId}` : '/pages/scan-progress.html';
        } catch (err) {
          showToast(err.message || 'Unable to start scan', 'error');
        }
      });
    }
  }

  async function hydrateSidebarTelemetry() {
    try {
      const res = await global.ZyronAPI.get('/api/dashboard/summary', { skipAuthRedirect: true });
      if (!res || !res.data) return;
      const d = res.data;
      const projBadge = document.getElementById('sidebar-projects-count');
      const issuesBadge = document.getElementById('sidebar-issues-count');
      const enginesText = document.getElementById('sidebar-engines-status');
      const enginesDot = document.getElementById('sidebar-engines-dot');
      if (projBadge) projBadge.textContent = String(d.total_projects || 0);
      if (issuesBadge) {
        const critHigh = (d.critical_findings || 0) + (d.high_findings || 0);
        issuesBadge.textContent = String(critHigh);
      }
      if (enginesText && d.scanner_availability) {
        const availCount = Object.values(d.scanner_availability).filter((s) => s && s.available).length;
        const totalTools = Object.keys(d.scanner_availability).length || 5;
        enginesText.textContent = `${availCount}/${totalTools} Engines Ready`;
        if (enginesDot) {
          enginesDot.classList.remove('bg-fixed', 'bg-medium', 'bg-critical');
          enginesDot.classList.add(availCount === totalTools ? 'bg-fixed' : availCount > 0 ? 'bg-medium' : 'bg-critical');
        }
      }

      // Populate header notifications if element exists
      const notifList = document.getElementById('notifications-list');
      const notifCount = document.getElementById('notifications-unread-count');
      if (notifList) {
        const recent = d.recent_findings || [];
        if (notifCount) notifCount.textContent = `${recent.length} recent`;
        if (!recent.length) {
          notifList.innerHTML = '<div class="px-3.5 py-3 text-body-sm text-light-on-surface-variant">No recent security alerts.</div>';
        } else {
          notifList.innerHTML = recent.slice(0, 4).map((f) => `
            <a href="/pages/vulnerability-detail.html?id=${f.id}" class="block px-3.5 py-2.5 hover:bg-light-surface-container-low">
              <div class="flex items-center justify-between gap-2 mb-0.5">
                <span class="font-label text-label-sm ${f.severity === 'critical' ? 'text-on-critical-bg' : 'text-on-high-bg'}">${escapeHtml(f.severity.toUpperCase())} Finding</span>
                <span class="font-mono text-mono-sm text-light-outline">${escapeHtml(formatRelativeTime(f.detected_at))}</span>
              </div>
              <p class="font-body text-body-sm text-light-on-surface truncate">${escapeHtml(f.title)}</p>
            </a>
          `).join('');
        }
      }
    } catch (_err) {
      // Ignore telemetry failure if offline
    }
  }

  async function initShell(extraConfigs = []) {
    setupMobileDrawer();
    const configsPromise = global.ZyronConfig.hydrateDom(extraConfigs);
    const user = await global.ZyronGuard.requireAuth();
    setupHeaderControls(user);
    hydrateSidebarTelemetry();
    const configs = await configsPromise;
    return { user, configs };
  }

  global.ZyronUI = {
    initShell,
    escapeHtml,
    getInitials,
    formatRelativeTime,
    formatShortDate,
    severityBadge,
    statusBadge,
    showToast
  };
})(window);
