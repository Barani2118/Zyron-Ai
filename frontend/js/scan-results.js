(function (global) {
  let allFindings = [];

  function renderFindings() {
    const tbody = document.getElementById('results-tbody');
    const q = (document.getElementById('res-search').value || '').trim().toLowerCase();
    const sev = document.getElementById('res-sev-filter').value;
    const scanner = document.getElementById('res-scanner-filter').value;

    const filtered = allFindings.filter((f) => {
      const txt = `${f.title} ${f.file_path || ''} ${f.cwe_id || ''} ${f.cve_id || ''}`.toLowerCase();
      if (q && !txt.includes(q)) return false;
      if (sev !== 'all' && f.severity !== sev) return false;
      if (scanner !== 'all' && f.scanner_name !== scanner) return false;
      return true;
    });

    const { escapeHtml, severityBadge, statusBadge } = global.ZyronUI;
    if (!filtered.length) {
      tbody.innerHTML = '<tr><td colspan="6" class="px-4 py-8 text-center font-body text-body-sm text-light-on-surface-variant">No findings match the current filter criteria.</td></tr>';
      return;
    }

    tbody.innerHTML = filtered.map((f) => `
      <tr class="hover:bg-light-surface-container-low/60">
        <td class="px-4 py-3">${severityBadge(f.severity)}</td>
        <td class="px-3 py-3">
          <span class="font-label text-label-lg text-light-on-surface block">${escapeHtml(f.title)}</span>
          <span class="font-mono text-mono-sm text-light-on-surface-variant">${escapeHtml(f.cwe_id || f.cve_id || f.finding_code)}</span>
        </td>
        <td class="px-3 py-3 font-mono text-mono-sm text-light-on-surface-variant">${escapeHtml(f.file_path || '—')}${f.line_number ? ':' + f.line_number : ''}</td>
        <td class="px-3 py-3 text-body-sm text-light-on-surface">${escapeHtml(f.scanner_name)}</td>
        <td class="px-3 py-3">${statusBadge(f.status)}</td>
        <td class="px-4 py-3 text-right"><a href="/pages/vulnerability-detail.html?id=${f.id}" class="text-label-md font-label text-light-primary hover:underline">Investigate →</a></td>
      </tr>
    `).join('');
  }

  async function initScanResults() {
    await global.ZyronUI.initShell(['vulnerabilities']);
    const params = new URLSearchParams(window.location.search);
    let scanId = params.get('scan_id');
    if (!scanId) {
      const listRes = await global.ZyronAPI.get('/api/scans');
      const scans = (listRes.data && listRes.data.scans) || [];
      if (!scans.length) {
        document.getElementById('results-heading').textContent = 'No scans available';
        return;
      }
      scanId = String(scans[0].id);
    }

    const res = await global.ZyronAPI.get(`/api/scans/${scanId}/results`);
    const scan = res.data.scan;
    allFindings = res.data.findings || [];

    document.getElementById('results-breadcrumb').textContent = `Scan ${scan.scan_code} Results`;
    document.getElementById('results-heading').textContent = `Scan ${scan.scan_code} — ${scan.project_name || 'Project'}`;
    const badge = document.getElementById('results-status-badge');
    badge.textContent = scan.status;
    badge.className = scan.status === 'completed'
      ? 'font-label text-label-sm px-2 py-0.5 rounded-sm bg-fixed-bg text-on-fixed-bg'
      : 'font-label text-label-sm px-2 py-0.5 rounded-sm bg-critical-bg text-on-critical-bg';

    document.getElementById('results-meta').textContent =
      `Workflow: ${scan.scan_type} · Duration: ${scan.duration_seconds || 0}s · Total Findings: ${scan.total_findings}`;

    document.getElementById('res-total').textContent = String(scan.total_findings);
    document.getElementById('res-sev-line').textContent =
      `${scan.critical_count} Critical · ${scan.high_count} High · ${scan.medium_count} Med · ${scan.low_count} Low`;

    const semgrepCnt = allFindings.filter((f) => f.scanner_name === 'semgrep').length;
    const bgCnt = allFindings.filter((f) => f.scanner_name === 'bandit' || f.scanner_name === 'gitleaks').length;
    const tzCnt = allFindings.filter((f) => f.scanner_name === 'trivy' || f.scanner_name === 'zap').length;
    document.getElementById('res-semgrep').textContent = String(semgrepCnt);
    document.getElementById('res-bandit-gitleaks').textContent = String(bgCnt);
    document.getElementById('res-trivy-zap').textContent = String(tzCnt);

    document.getElementById('triage-issues-link').href = `/pages/issues.html?scan_id=${scan.id}`;
    document.getElementById('open-issues-mgr-link').href = `/pages/issues.html?scan_id=${scan.id}`;

    ['res-search', 'res-sev-filter', 'res-scanner-filter'].forEach((id) => {
      document.getElementById(id).addEventListener('input', renderFindings);
      document.getElementById(id).addEventListener('change', renderFindings);
    });

    renderFindings();
  }

  document.addEventListener('DOMContentLoaded', initScanResults);
})(window);
