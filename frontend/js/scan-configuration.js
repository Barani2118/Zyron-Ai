(function (global) {
  let activeWorkflow = 'source';

  async function initScanConfig() {
    await global.ZyronUI.initShell(['scanning']);
    const params = new URLSearchParams(window.location.search);
    const requestedPid = params.get('project_id');
    const requestedWorkflow = params.get('workflow');

    const srcBtn = document.getElementById('wf-source-btn');
    const webBtn = document.getElementById('wf-web-btn');
    const srcPanel = document.getElementById('wf-source-panel');
    const webPanel = document.getElementById('wf-web-panel');
    const errBanner = document.getElementById('scan-config-error');

    function switchWorkflow(type) {
      activeWorkflow = type;
      const isSrc = type === 'source';
      srcBtn.setAttribute('aria-selected', String(isSrc));
      webBtn.setAttribute('aria-selected', String(!isSrc));
      srcBtn.classList.toggle('border-2', isSrc);
      srcBtn.classList.toggle('border-light-primary', isSrc);
      srcBtn.classList.toggle('border-light-outline-variant', !isSrc);
      webBtn.classList.toggle('border-2', !isSrc);
      webBtn.classList.toggle('border-light-primary', !isSrc);
      webBtn.classList.toggle('border-light-outline-variant', isSrc);
      srcPanel.classList.toggle('hidden', !isSrc);
      webPanel.classList.toggle('hidden', isSrc);
    }

    srcBtn.addEventListener('click', () => switchWorkflow('source'));
    webBtn.addEventListener('click', () => switchWorkflow('web'));
    if (requestedWorkflow === 'website') switchWorkflow('web');

    // Load projects and scanner tool availability in parallel
    const [projRes, toolsRes] = await Promise.all([
      global.ZyronAPI.get('/api/projects'),
      global.ZyronAPI.get('/api/scans/tools')
    ]);
    const projects = (projRes.data && projRes.data.projects) || [];
    const tools = (toolsRes.data && toolsRes.data.tools) || {};
    const { escapeHtml } = global.ZyronUI;

    const sourceProjects = projects.filter((p) => p.source_type !== 'website');
    const webProjects = projects.filter((p) => p.source_type === 'website');

    const srcSelect = document.getElementById('source-project-select');
    if (!sourceProjects.length) {
      srcSelect.innerHTML = '<option value="">No GitHub or ZIP projects found — create one first</option>';
    } else {
      srcSelect.innerHTML = sourceProjects.map((p) => {
        const selected = requestedPid && String(p.id) === String(requestedPid) ? 'selected' : '';
        return `<option value="${p.id}" ${selected}>${escapeHtml(p.name)} (${escapeHtml(p.source_type.toUpperCase())})</option>`;
      }).join('');
    }

    const webSelect = document.getElementById('website-project-select');
    if (!webProjects.length) {
      webSelect.innerHTML = '<option value="">No authorised website targets found — add one first</option>';
    } else {
      webSelect.innerHTML = webProjects.map((p) => {
        const target = (p.scan_targets && p.scan_targets[p.scan_targets.length - 1]) || {};
        const selected = requestedPid && String(p.id) === String(requestedPid) ? 'selected' : '';
        return `<option value="${p.id}" ${selected}>${escapeHtml(target.target_url || p.name)}</option>`;
      }).join('');
    }

    // Render source scanner checkboxes with live availability badges
    const enginesGrid = document.getElementById('source-engines-grid');
    const sourceMeta = [
      { key: 'semgrep', label: 'Semgrep', desc: 'Multi-language static application security testing (SAST)' },
      { key: 'bandit', label: 'Bandit', desc: 'Python source-code security analysis (AST checks)' },
      { key: 'trivy', label: 'Trivy', desc: 'Dependency, container image, and IaC configuration scanning' },
      { key: 'gitleaks', label: 'Gitleaks', desc: 'Hardcoded secret, API key, and credential detection' }
    ];
    enginesGrid.innerHTML = sourceMeta.map((m) => {
      const t = tools[m.key] || {};
      const badge = t.available
        ? '<span class="px-1.5 py-0.5 rounded-sm bg-fixed-bg text-on-fixed-bg font-label text-label-sm">Available</span>'
        : '<span class="px-1.5 py-0.5 rounded-sm bg-medium-bg text-on-medium-bg font-label text-label-sm">Tool Unavailable</span>';
      return `
        <label class="p-3.5 rounded border border-light-primary bg-light-primary-soft/40 flex items-start gap-3 cursor-pointer">
          <input type="checkbox" value="${m.key}" checked class="source-scanner-cb mt-0.5">
          <div class="flex-1 min-w-0">
            <div class="flex items-center justify-between gap-2">
              <span class="font-label text-label-lg text-light-on-surface">${escapeHtml(m.label)}</span>
              ${badge}
            </div>
            <span class="font-body text-body-sm text-light-on-surface-variant block mt-0.5">${escapeHtml(m.desc)}</span>
            ${!t.available && t.install_hint ? `<span class="font-mono text-mono-sm text-on-medium-bg block mt-1">${escapeHtml(t.install_hint)}</span>` : ''}
          </div>
        </label>
      `;
    }).join('');

    // Profile shortcut
    const profileSelect = document.getElementById('source-profile-select');
    profileSelect.addEventListener('change', () => {
      const val = profileSelect.value;
      const map = {
        comprehensive: ['semgrep', 'bandit', 'trivy', 'gitleaks'],
        fast: ['semgrep', 'gitleaks'],
        supply_chain: ['trivy']
      };
      const wanted = map[val] || map.comprehensive;
      enginesGrid.querySelectorAll('.source-scanner-cb').forEach((cb) => {
        cb.checked = wanted.includes(cb.value);
      });
    });

    // ZAP availability
    const zapTool = tools.zap || {};
    document.getElementById('zap-availability-text').textContent = zapTool.available
      ? `Ready: ${zapTool.details}`
      : `Unavailable: ${zapTool.details || 'Install OWASP ZAP and configure ZAP_API_URL in .env.'}`;

    async function launchSourceScan() {
      errBanner.classList.add('hidden');
      const projectId = Number(srcSelect.value);
      if (!projectId) {
        errBanner.textContent = 'Select or create a GitHub/ZIP project before starting a source scan.';
        errBanner.classList.remove('hidden');
        return;
      }
      const scanners = Array.from(enginesGrid.querySelectorAll('.source-scanner-cb:checked')).map((c) => c.value);
      if (!scanners.length) {
        errBanner.textContent = 'Select at least one source-code scanner.';
        errBanner.classList.remove('hidden');
        return;
      }
      try {
        const res = await global.ZyronAPI.post('/api/scans/source', { project_id: projectId, scanners });
        const scanId = res.data.scan.id;
        window.location.href = `/pages/scan-progress.html?scan_id=${scanId}`;
      } catch (err) {
        errBanner.textContent = err.message || 'Unable to launch source scan.';
        errBanner.classList.remove('hidden');
      }
    }

    async function launchWebsiteScan() {
      errBanner.classList.add('hidden');
      const projectId = Number(webSelect.value);
      if (!projectId) {
        errBanner.textContent = 'Select or register an authorised website target first.';
        errBanner.classList.remove('hidden');
        return;
      }
      const scanMode = document.getElementById('website-scan-mode').value;
      try {
        const res = await global.ZyronAPI.post('/api/scans/website', { project_id: projectId, scanners: ['zap'], scan_mode: scanMode });
        const scanId = res.data.scan.id;
        window.location.href = `/pages/scan-progress.html?scan_id=${scanId}`;
      } catch (err) {
        errBanner.textContent = err.message || 'Unable to launch website scan.';
        errBanner.classList.remove('hidden');
      }
    }

    document.getElementById('start-source-scan-btn').addEventListener('click', launchSourceScan);
    document.getElementById('start-website-scan-btn').addEventListener('click', launchWebsiteScan);
    document.getElementById('header-start-scan-btn').addEventListener('click', () => {
      if (activeWorkflow === 'web') launchWebsiteScan();
      else launchSourceScan();
    });
  }

  document.addEventListener('DOMContentLoaded', initScanConfig);
})(window);
