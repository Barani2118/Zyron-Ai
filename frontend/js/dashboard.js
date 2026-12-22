(function (global) {
  function renderTrendChart(points) {
    const fixedLine = document.getElementById('trend-fixed-line');
    const highLine = document.getElementById('trend-high-line');
    const critLine = document.getElementById('trend-crit-line');
    const labelsGroup = document.getElementById('trend-x-labels');
    const yMaxEl = document.getElementById('trend-y-max');
    const yMidEl = document.getElementById('trend-y-mid');
    if (!fixedLine || !points || !points.length) return;

    const maxVal = Math.max(
      12,
      ...points.flatMap((p) => [p.fixed || 0, p.high || 0, p.critical || 0])
    );
    if (yMaxEl) yMaxEl.textContent = String(maxVal);
    if (yMidEl) yMidEl.textContent = String(Math.round(maxVal / 2));

    const startX = 48;
    const endX = 615;
    const stepX = points.length > 1 ? (endX - startX) / (points.length - 1) : 0;

    function toY(val) {
      return Math.round(140 - ((val || 0) / maxVal) * 116);
    }

    fixedLine.setAttribute('points', points.map((p, i) => `${Math.round(startX + i * stepX)},${toY(p.fixed)}`).join(' '));
    highLine.setAttribute('points', points.map((p, i) => `${Math.round(startX + i * stepX)},${toY(p.high)}`).join(' '));
    critLine.setAttribute('points', points.map((p, i) => `${Math.round(startX + i * stepX)},${toY(p.critical)}`).join(' '));

    if (labelsGroup) {
      labelsGroup.innerHTML = points.map((p, i) => {
        if (i !== 0 && i !== points.length - 1 && i % 2 !== 0) return '';
        const x = Math.round(startX + i * stepX);
        return `<text x="${x}" y="164" fill="#64748B" font-size="11" font-family="Reddit Sans, sans-serif">${global.ZyronUI.escapeHtml(p.label)}</text>`;
      }).join('');
    }
  }

  function setupActivityTabs() {
    const tabIssues = document.getElementById('tab-recent-issues');
    const tabScans = document.getElementById('tab-recent-scans');
    const panelIssues = document.getElementById('panel-recent-issues');
    const panelScans = document.getElementById('panel-recent-scans');
    const viewAllLink = document.getElementById('activity-view-all');

    function switchTab(mode) {
      const isIssues = mode === 'issues';
      tabIssues.setAttribute('aria-selected', String(isIssues));
      tabScans.setAttribute('aria-selected', String(!isIssues));
      tabIssues.classList.toggle('border-light-primary', isIssues);
      tabIssues.classList.toggle('text-light-primary', isIssues);
      tabIssues.classList.toggle('border-transparent', !isIssues);
      tabIssues.classList.toggle('text-light-on-surface-variant', !isIssues);

      tabScans.classList.toggle('border-light-primary', !isIssues);
      tabScans.classList.toggle('text-light-primary', !isIssues);
      tabScans.classList.toggle('border-transparent', isIssues);
      tabScans.classList.toggle('text-light-on-surface-variant', isIssues);

      panelIssues.classList.toggle('hidden', !isIssues);
      panelScans.classList.toggle('hidden', isIssues);
      if (viewAllLink) {
        viewAllLink.href = isIssues ? '/pages/issues.html' : '/pages/scan-history.html';
      }
    }

    if (tabIssues) tabIssues.addEventListener('click', () => switchTab('issues'));
    if (tabScans) tabScans.addEventListener('click', () => switchTab('scans'));
  }

  async function loadDashboard() {
    const { configs } = await global.ZyronUI.initShell(['dashboard']);
    setupActivityTabs();

    const { escapeHtml, formatRelativeTime, severityBadge, statusBadge } = global.ZyronUI;
    try {
      const res = await global.ZyronAPI.get('/api/dashboard/summary');
      const d = res.data;

      document.getElementById('dashboard-subtitle').textContent =
        `Posture across ${d.total_projects} monitored projects and ${d.total_scans} security scans`;

      document.getElementById('kpi-crit-high').textContent = String(d.critical_findings + d.high_findings);
      document.getElementById('kpi-crit-badge').textContent = `${d.critical_findings} Critical`;
      document.getElementById('kpi-high-badge').textContent = `${d.high_findings} High`;

      document.getElementById('kpi-projects-risk').textContent = String(d.projects_at_risk);
      document.getElementById('kpi-projects-total').textContent = `of ${d.total_projects} active projects`;
      const ghCount = (d.projects || []).filter((p) => p.source_type === 'github').length;
      const zipCount = (d.projects || []).filter((p) => p.source_type === 'zip').length;
      const webCount = (d.projects || []).filter((p) => p.source_type === 'website').length;
      document.getElementById('kpi-projects-breakdown').textContent = `${ghCount} GitHub · ${zipCount} ZIP · ${webCount} Live URL`;

      document.getElementById('kpi-remediation-rate').textContent = `${d.remediation_rate}%`;
      document.getElementById('kpi-remediation-counts').textContent = `${d.fixed_vulnerabilities} fixed / ${d.total_vulnerabilities} total`;
      document.getElementById('kpi-remediation-bar').style.width = `${Math.min(100, d.remediation_rate)}%`;

      document.getElementById('kpi-scans-total').textContent = String(d.total_scans);
      document.getElementById('kpi-scans-badge').textContent = `${d.completed_scans} completed`;
      document.getElementById('kpi-scans-meta').textContent = `Avg duration ${d.avg_scan_duration_seconds}s · ${d.failed_scans} failed`;

      document.getElementById('legend-fixed').textContent = `Verified Fixed (${d.fixed_vulnerabilities})`;
      document.getElementById('legend-high').textContent = `Open High (${d.high_findings})`;
      document.getElementById('legend-crit').textContent = `Open Critical (${d.critical_findings})`;
      renderTrendChart(d.trend || []);

      // Scanner Execution Summary
      const scannerList = document.getElementById('scanner-summary-list');
      scannerList.innerHTML = (d.scanner_summary || []).map((sc) => {
        const dotCls = sc.available ? 'bg-fixed' : 'bg-medium';
        const statusTxt = sc.available ? (sc.last_run_at ? formatRelativeTime(sc.last_run_at) : 'Ready') : 'Tool Unavailable';
        const countBadgeCls = sc.key === 'gitleaks' && sc.findings > 0 ? 'bg-critical-bg text-on-critical-bg' : 'bg-info-bg text-on-info-bg';
        return `
          <a href="/pages/scan-configuration.html" class="px-3 py-2 flex items-center justify-between gap-2 hover:bg-light-surface-container-low">
            <div class="flex items-center gap-2.5 min-w-0">
              <span class="w-2 h-2 rounded-full ${dotCls} shrink-0" aria-hidden="true"></span>
              <div class="min-w-0">
                <p class="font-label text-label-md text-light-on-surface truncate">${escapeHtml(sc.display_name)} <span class="font-body text-light-on-surface-variant font-normal">· ${escapeHtml(sc.category)}</span></p>
              </div>
            </div>
            <div class="flex items-center gap-2.5 shrink-0 tabular-nums">
              <span class="font-mono text-mono-sm text-light-on-surface-variant">${escapeHtml(statusTxt)}</span>
              <span class="font-label text-label-sm px-1.5 py-0.5 rounded-sm ${countBadgeCls}">${sc.findings} findings</span>
            </div>
          </a>
        `;
      }).join('');

      const openTotal = d.open_vulnerabilities || 0;
      document.getElementById('dist-label').textContent = `Open Severity Distribution (${openTotal} total)`;
      document.getElementById('dist-counts').textContent = `${d.critical_findings}C · ${d.high_findings}H · ${d.medium_findings}M · ${d.low_findings}L`;
      if (openTotal > 0) {
        document.getElementById('dist-bar-crit').style.width = `${(d.critical_findings / openTotal) * 100}%`;
        document.getElementById('dist-bar-high').style.width = `${(d.high_findings / openTotal) * 100}%`;
        document.getElementById('dist-bar-med').style.width = `${(d.medium_findings / openTotal) * 100}%`;
        document.getElementById('dist-bar-low').style.width = `${(d.low_findings / openTotal) * 100}%`;
      }

      // Project Table
      document.getElementById('all-projects-link').textContent = `All Projects (${d.total_projects})`;
      const projTbody = document.getElementById('dashboard-projects-tbody');
      if (!d.projects || !d.projects.length) {
        projTbody.innerHTML = `<tr><td colspan="5" class="px-4 py-6 text-center font-body text-body-sm text-light-on-surface-variant">${escapeHtml(global.ZyronConfig.get(configs.dashboard, 'projectTable.emptyDescription', 'No projects yet.'))}</td></tr>`;
      } else {
        projTbody.innerHTML = d.projects.map((p) => {
          const s = p.issue_summary || {};
          const healthBadge = p.health_status === 'at_risk'
            ? '<span class="font-label text-label-sm px-2 py-0.5 rounded-sm bg-critical-bg text-on-critical-bg">At Risk</span>'
            : p.health_status === 'needs_review'
              ? '<span class="font-label text-label-sm px-2 py-0.5 rounded-sm bg-high-bg text-on-high-bg">Needs Review</span>'
              : p.health_status === 'healthy'
                ? '<span class="font-label text-label-sm px-2 py-0.5 rounded-sm bg-fixed-bg text-on-fixed-bg">Healthy</span>'
                : '<span class="font-label text-label-sm px-2 py-0.5 rounded-sm bg-info-bg text-on-info-bg">Not Scanned</span>';
          const sourceLabel = p.source_type === 'github' ? 'GitHub' : p.source_type === 'website' ? 'Live URL' : 'ZIP Upload';
          return `
            <tr class="hover:bg-light-surface-container-low/60 transition-colors duration-state-change">
              <td class="px-4 py-2.5">
                <a href="/pages/projects.html?project_id=${p.id}" class="font-label text-label-lg text-light-on-surface hover:text-light-primary block">${escapeHtml(p.name)}</a>
                <span class="font-mono text-mono-sm text-light-on-surface-variant">${escapeHtml(p.project_type)}</span>
              </td>
              <td class="px-3 py-2.5"><span class="font-body text-body-sm text-light-on-surface-variant">${escapeHtml(sourceLabel)}</span></td>
              <td class="px-3 py-2.5 tabular-nums">
                <div class="flex items-center gap-1">
                  <span class="px-1.5 py-0.5 rounded-sm bg-critical-bg text-on-critical-bg font-label text-label-sm">${s.critical || 0}C</span>
                  <span class="px-1.5 py-0.5 rounded-sm bg-high-bg text-on-high-bg font-label text-label-sm">${s.high || 0}H</span>
                  <span class="px-1.5 py-0.5 rounded-sm bg-medium-bg text-on-medium-bg font-label text-label-sm">${s.medium || 0}M</span>
                </div>
              </td>
              <td class="px-3 py-2.5">${healthBadge}</td>
              <td class="px-4 py-2.5 text-right tabular-nums"><span class="font-mono text-mono-sm text-light-on-surface-variant">${escapeHtml(formatRelativeTime(p.last_scan_at))}</span></td>
            </tr>
          `;
        }).join('');
      }

      // Recent Issues Panel
      const issuesPanel = document.getElementById('panel-recent-issues');
      if (!d.recent_findings || !d.recent_findings.length) {
        issuesPanel.innerHTML = `<div class="px-4 py-6 text-center font-body text-body-sm text-light-on-surface-variant">${escapeHtml(global.ZyronConfig.get(configs.dashboard, 'activity.emptyIssues', 'No open issues yet.'))}</div>`;
      } else {
        issuesPanel.innerHTML = d.recent_findings.map((v) => `
          <a href="/pages/vulnerability-detail.html?id=${v.id}" class="block px-4 py-3 hover:bg-light-surface-container-low transition-colors duration-state-change">
            <div class="flex items-center justify-between gap-2 mb-1">
              ${severityBadge(v.severity)}
              <span class="font-mono text-mono-sm text-light-on-surface-variant">${escapeHtml(v.scanner_name)} · ${escapeHtml(v.cwe_id || v.cve_id || v.finding_code)}</span>
            </div>
            <p class="font-label text-label-lg text-light-on-surface">${escapeHtml(v.title)}</p>
            <p class="font-mono text-mono-sm text-light-on-surface-variant mt-0.5">${escapeHtml(v.project_name || '')} · ${escapeHtml(v.file_path || '')}${v.line_number ? ':' + v.line_number : ''}</p>
          </a>
        `).join('');
      }

      // Recent Scans Panel
      const scansPanel = document.getElementById('panel-recent-scans');
      if (!d.recent_scans || !d.recent_scans.length) {
        scansPanel.innerHTML = `<div class="px-4 py-6 text-center font-body text-body-sm text-light-on-surface-variant">${escapeHtml(global.ZyronConfig.get(configs.dashboard, 'activity.emptyScans', 'No scans yet.'))}</div>`;
      } else {
        scansPanel.innerHTML = d.recent_scans.map((s) => `
          <a href="/pages/scan-results.html?scan_id=${s.id}" class="block px-4 py-3 hover:bg-light-surface-container-low transition-colors duration-state-change">
            <div class="flex items-center justify-between gap-2 mb-1">
              ${statusBadge(s.status)}
              <span class="font-mono text-mono-sm text-light-on-surface-variant">${s.duration_seconds || 0}s · ${escapeHtml(formatRelativeTime(s.created_at))}</span>
            </div>
            <p class="font-label text-label-lg text-light-on-surface">${escapeHtml(s.project_name || s.scan_code)} (${escapeHtml(s.scan_type)})</p>
            <p class="font-body text-body-sm text-light-on-surface-variant mt-0.5">${escapeHtml((s.selected_scanners || []).join(', '))} · ${s.total_findings} findings</p>
          </a>
        `).join('');
      }
    } catch (err) {
      global.ZyronUI.showToast(err.message || 'Failed to load dashboard data', 'error');
    }
  }

  document.addEventListener('DOMContentLoaded', loadDashboard);
})(window);
