(function (global) {
  let currentPage = 1;
  let totalPages = 1;

  async function initIssuesListing() {
    await global.ZyronUI.initShell(['vulnerabilities']);
    const params = new URLSearchParams(window.location.search);

    const searchInput = document.getElementById('issue-search');
    const sevSelect = document.getElementById('filter-severity');
    const projSelect = document.getElementById('filter-project');
    const scanSelect = document.getElementById('filter-scanner');
    const statusSelect = document.getElementById('filter-status');
    const sortSelect = document.getElementById('sort-issues');
    const groupToggle = document.getElementById('toggle-group-project');
    const tbody = document.getElementById('issues-tbody');

    if (params.get('q')) searchInput.value = params.get('q');

    // Load user projects into project filter
    try {
      const pRes = await global.ZyronAPI.get('/api/projects');
      const projects = (pRes.data && pRes.data.projects) || [];
      projSelect.innerHTML = '<option value="all">All Projects</option>' +
        projects.map((p) => `<option value="${p.id}">${global.ZyronUI.escapeHtml(p.name)}</option>`).join('');
      if (params.get('project_id')) projSelect.value = params.get('project_id');
    } catch (_e) {
      // ignore
    }

    // Load summary chip counts
    try {
      const dashRes = await global.ZyronAPI.get('/api/dashboard/summary');
      const d = dashRes.data || {};
      document.getElementById('chip-critical').textContent = String(d.critical_findings || 0);
      document.getElementById('chip-high').textContent = String(d.high_findings || 0);
      document.getElementById('chip-medium').textContent = String(d.medium_findings || 0);
      document.getElementById('chip-low').textContent = String(d.low_findings || 0);
      document.getElementById('chip-fixed').textContent = String(d.fixed_vulnerabilities || 0);
    } catch (_e) {
      // ignore
    }

    async function fetchIssues() {
      const qs = new URLSearchParams({
        page: String(currentPage),
        per_page: '25',
        sort: sortSelect.value
      });
      if (searchInput.value.trim()) qs.set('search', searchInput.value.trim());
      if (sevSelect.value !== 'all') qs.set('severity', sevSelect.value);
      if (projSelect.value !== 'all') qs.set('project_id', projSelect.value);
      if (scanSelect.value !== 'all') qs.set('scanner', scanSelect.value);
      if (statusSelect.value !== 'all') qs.set('status', statusSelect.value);
      if (params.get('scan_id')) qs.set('scan_id', params.get('scan_id'));

      const res = await global.ZyronAPI.get(`/api/vulnerabilities?${qs.toString()}`);
      const items = (res.data && res.data.items) || [];
      const pag = (res.data && res.data.pagination) || { page: 1, pages: 1, total: items.length };
      totalPages = pag.pages;

      document.getElementById('visible-count').textContent = `Showing ${items.length} of ${pag.total} issues`;
      document.getElementById('page-indicator').textContent = `Page ${pag.page} / ${pag.pages}`;

      const { escapeHtml, severityBadge, statusBadge } = global.ZyronUI;
      if (!items.length) {
        tbody.innerHTML = '<tr><td colspan="9" class="px-4 py-8 text-center font-body text-body-sm text-light-on-surface-variant">No matching security issues found.</td></tr>';
        return;
      }

      const rows = groupToggle.checked
        ? [...items].sort((a, b) => (a.project_name || '').localeCompare(b.project_name || ''))
        : items;

      let lastProj = '';
      let html = '';
      rows.forEach((v) => {
        if (groupToggle.checked && v.project_name !== lastProj) {
          lastProj = v.project_name || 'Project';
          html += `<tr class="bg-light-surface-container-low"><td colspan="9" class="px-4 py-2 font-label text-label-md text-light-on-surface">Project: <span class="font-mono">${escapeHtml(lastProj)}</span></td></tr>`;
        }
        html += `
          <tr class="issue-row hover:bg-light-surface-container-low/60 cursor-pointer" data-vuln-id="${v.id}">
            <td class="px-4 py-3">
              <a href="/pages/vulnerability-detail.html?id=${v.id}" class="font-label text-label-lg text-light-primary hover:underline block">${escapeHtml(v.title)}</a>
              <span class="font-mono text-mono-sm text-light-on-surface-variant">${escapeHtml(v.finding_code)}</span>
            </td>
            <td class="px-3 py-3">${severityBadge(v.severity)}</td>
            <td class="px-3 py-3"><span class="font-mono text-mono-sm text-light-on-surface-variant">${escapeHtml(v.cwe_id || v.cve_id || v.rule_id || '—')}</span></td>
            <td class="px-3 py-3"><span class="font-body text-body-sm text-light-on-surface">${escapeHtml(v.project_name || '—')}</span></td>
            <td class="px-3 py-3"><span class="font-mono text-mono-sm text-light-on-surface-variant">${escapeHtml(v.file_path || '—')}</span></td>
            <td class="px-3 py-3"><span class="font-mono text-mono-sm text-light-on-surface tabular-nums">${v.line_number || '—'}</span></td>
            <td class="px-3 py-3"><span class="font-body text-body-sm text-light-on-surface">${escapeHtml(v.scanner_name)}</span></td>
            <td class="px-3 py-3"><span class="font-mono text-mono-sm text-light-on-surface-variant tabular-nums">${escapeHtml((v.detected_at || '').slice(0, 10))}</span></td>
            <td class="px-4 py-3">${statusBadge(v.status)}</td>
          </tr>
        `;
      });
      tbody.innerHTML = html;

      // Analyze Top Critical button
      const analyzeTopBtn = document.getElementById('analyze-top-btn');
      if (analyzeTopBtn) {
        analyzeTopBtn.onclick = () => {
          const top = items[0];
          if (top) window.location.href = `/pages/gemini-analysis.html?id=${top.id}`;
        };
      }
    }

    [searchInput, sevSelect, projSelect, scanSelect, statusSelect, sortSelect, groupToggle].forEach((el) => {
      el.addEventListener('change', () => { currentPage = 1; fetchIssues(); });
    });
    searchInput.addEventListener('input', () => { currentPage = 1; fetchIssues(); });

    document.querySelectorAll('.sev-chip').forEach((chip) => {
      chip.addEventListener('click', () => {
        const target = chip.getAttribute('data-sev-quick');
        sevSelect.value = sevSelect.value === target ? 'all' : target;
        currentPage = 1;
        fetchIssues();
      });
    });

    document.getElementById('reset-filters-btn').addEventListener('click', () => {
      searchInput.value = '';
      sevSelect.value = 'all';
      projSelect.value = 'all';
      scanSelect.value = 'all';
      statusSelect.value = 'all';
      sortSelect.value = 'severity';
      groupToggle.checked = false;
      currentPage = 1;
      fetchIssues();
    });

    document.getElementById('prev-page-btn').addEventListener('click', () => {
      if (currentPage > 1) { currentPage--; fetchIssues(); }
    });
    document.getElementById('next-page-btn').addEventListener('click', () => {
      if (currentPage < totalPages) { currentPage++; fetchIssues(); }
    });

    await fetchIssues();
  }

  async function initVulnerabilityDetail() {
    await global.ZyronUI.initShell(['vulnerabilities']);
    const params = new URLSearchParams(window.location.search);
    let vulnId = params.get('id');

    if (!vulnId) {
      const listRes = await global.ZyronAPI.get('/api/vulnerabilities?per_page=1');
      const items = (listRes.data && listRes.data.items) || [];
      if (!items.length) {
        document.getElementById('detail-title').textContent = 'No vulnerabilities recorded yet';
        return;
      }
      vulnId = String(items[0].id);
    }

    const res = await global.ZyronAPI.get(`/api/vulnerabilities/${vulnId}`);
    const v = res.data.vulnerability;
    const { escapeHtml, formatShortDate, severityBadge, statusBadge } = global.ZyronUI;

    document.getElementById('detail-breadcrumb').textContent = v.finding_code;
    document.getElementById('detail-code').textContent = `ID: ${v.finding_code}`;
    document.getElementById('detail-title').textContent = v.title;
    document.getElementById('detail-project').textContent = v.project_name || '—';
    document.getElementById('detail-location').textContent = `${v.file_path || '—'}${v.line_number ? ':' + v.line_number : ''}`;
    document.getElementById('detail-scanner').textContent = `${v.scanner_name}${v.rule_id ? ' (' + v.rule_id + ')' : ''}`;
    document.getElementById('detail-detected').textContent = formatShortDate(v.detected_at);
    document.getElementById('detail-description').textContent = v.description;

    const badges = [severityBadge(v.severity)];
    if (v.cwe_id) badges.push(`<span class="px-2 py-0.5 rounded-sm bg-light-surface-container-low text-light-on-surface font-mono text-mono-sm">${escapeHtml(v.cwe_id)}</span>`);
    if (v.cve_id) badges.push(`<span class="px-2 py-0.5 rounded-sm bg-light-surface-container-low text-light-on-surface font-mono text-mono-sm">${escapeHtml(v.cve_id)}</span>`);
    badges.push(statusBadge(v.status));
    document.getElementById('detail-badges').innerHTML = badges.join('');

    // Code snippet
    const ev = (v.evidence && v.evidence[v.evidence.length - 1]) || null;
    document.getElementById('snippet-header').textContent = `${v.file_path || 'Evidence'}`;
    document.getElementById('snippet-line-tag').textContent = v.line_number ? `Line ${v.line_number}` : '';
    const snippetBody = document.getElementById('snippet-body');
    const codeLines = ((ev && ev.code_snippet) || 'No code snippet captured by scanner.').split('\n');
    const startLine = (ev && ev.start_line) || v.line_number || 1;
    snippetBody.innerHTML = codeLines.map((lineText, idx) => {
      const lineNo = startLine + idx;
      const isHighlight = v.line_number && lineNo === v.line_number;
      return `<div class="code-line ${isHighlight ? 'code-line-vulnerable' : ''}"><span class="code-line-num">${lineNo}</span><span>${escapeHtml(lineText)}</span></div>`;
    }).join('');

    document.getElementById('header-gemini-link').href = `/pages/gemini-analysis.html?id=${v.id}`;
    document.getElementById('side-gemini-link').href = `/pages/gemini-analysis.html?id=${v.id}`;
    document.getElementById('header-compare-link').href = `/pages/code-comparison.html?id=${v.id}`;
    document.getElementById('side-compare-link').href = `/pages/code-comparison.html?id=${v.id}`;

    const statusSel = document.getElementById('detail-status-select');
    if (['open', 'in_review', 'accepted_risk', 'false_positive'].includes(v.status)) {
      statusSel.value = v.status;
    }
    statusSel.addEventListener('change', async () => {
      try {
        await global.ZyronAPI.patch(`/api/vulnerabilities/${v.id}/status`, { status: statusSel.value });
        global.ZyronUI.showToast('Vulnerability status updated.');
      } catch (err) {
        global.ZyronUI.showToast(err.message, 'error');
      }
    });
  }

  document.addEventListener('DOMContentLoaded', () => {
    const page = document.body.getAttribute('data-page');
    if (page === 'issues-listing') initIssuesListing();
    else if (page === 'vulnerability-detail') initVulnerabilityDetail();
  });
})(window);
