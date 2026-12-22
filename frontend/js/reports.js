(function (global) {
  async function initReports() {
    await global.ZyronUI.initShell(['reports']);
    const { escapeHtml, formatShortDate } = global.ZyronUI;

    async function loadSummaryAndProjects() {
      const [dashRes, projRes] = await Promise.all([
        global.ZyronAPI.get('/api/dashboard/summary'),
        global.ZyronAPI.get('/api/projects')
      ]);
      const d = dashRes.data || {};
      const projects = (projRes.data && projRes.data.projects) || [];

      document.getElementById('rep-open').textContent = String(d.open_vulnerabilities || 0);
      document.getElementById('rep-sev-line').textContent = `${d.critical_findings || 0} Critical · ${d.high_findings || 0} High · ${d.medium_findings || 0} Med · ${d.low_findings || 0} Low`;
      document.getElementById('rep-fixed').textContent = String(d.fixed_vulnerabilities || 0);
      document.getElementById('rep-rate').textContent = `${d.remediation_rate || 0}% remediation rate`;
      document.getElementById('rep-projects').textContent = String(d.total_projects || 0);
      document.getElementById('rep-scans').textContent = String(d.total_scans || 0);
      document.getElementById('rep-scans-completed').textContent = `${d.completed_scans || 0} completed`;

      const projSelect = document.getElementById('report-project-select');
      projSelect.innerHTML = '<option value="">All Projects</option>' +
        projects.map((p) => `<option value="${p.id}">${escapeHtml(p.name)}</option>`).join('');

      const barsEl = document.getElementById('rep-scanner-bars');
      const scanners = d.scanner_summary || [];
      const maxFindings = Math.max(1, ...scanners.map((s) => s.findings || 0));
      barsEl.innerHTML = scanners.map((s) => {
        const pct = Math.round(((s.findings || 0) / maxFindings) * 100);
        return `
          <div>
            <div class="flex justify-between text-body-sm mb-1"><span>${escapeHtml(s.display_name)} (${escapeHtml(s.category)})</span><span class="font-mono tabular-nums">${s.findings || 0}</span></div>
            <div class="h-2 rounded-full bg-light-surface-container-low overflow-hidden"><div class="h-full bg-light-primary" style="width:${pct}%"></div></div>
          </div>
        `;
      }).join('');
    }

    async function loadReportsList() {
      const res = await global.ZyronAPI.get('/api/reports');
      const reports = (res.data && res.data.reports) || [];
      const tbody = document.getElementById('reports-tbody');
      if (!reports.length) {
        tbody.innerHTML = '<tr><td colspan="5" class="px-4 py-6 text-center text-body-sm text-light-on-surface-variant">No generated reports yet. Generate a PDF or CSV report above.</td></tr>';
        return;
      }
      tbody.innerHTML = reports.map((r) => `
        <tr>
          <td class="px-4 py-2.5 font-label text-label-lg text-light-on-surface">${escapeHtml(r.title)}</td>
          <td class="px-3 py-2.5 text-body-sm text-light-on-surface-variant">${escapeHtml(r.report_type)}</td>
          <td class="px-3 py-2.5"><span class="px-2 py-0.5 rounded-sm bg-info-bg text-on-info-bg font-mono text-mono-sm">${escapeHtml(r.file_format.toUpperCase())}</span></td>
          <td class="px-3 py-2.5 font-mono text-mono-sm text-light-on-surface-variant tabular-nums">${escapeHtml(formatShortDate(r.created_at))}</td>
          <td class="px-4 py-2.5 text-right"><a href="/api/reports/${r.id}/download" class="text-label-md font-label text-light-primary hover:underline">Download ${escapeHtml(r.file_format.toUpperCase())}</a></td>
        </tr>
      `).join('');
    }

    async function generate(format) {
      const report_type = document.getElementById('report-type-select').value;
      const projVal = document.getElementById('report-project-select').value;
      try {
        const res = await global.ZyronAPI.post('/api/reports/generate', {
          report_type,
          file_format: format,
          project_id: projVal ? Number(projVal) : null
        });
        const report = res.data.report;
        global.ZyronUI.showToast(`${format.toUpperCase()} report generated.`);
        await loadReportsList();
        if (report && report.id) {
          window.location.href = `/api/reports/${report.id}/download`;
        }
      } catch (err) {
        global.ZyronUI.showToast(err.message, 'error');
      }
    }

    document.getElementById('export-pdf-btn').addEventListener('click', () => generate('pdf'));
    document.getElementById('export-csv-btn').addEventListener('click', () => generate('csv'));

    await Promise.all([loadSummaryAndProjects(), loadReportsList()]);
  }

  document.addEventListener('DOMContentLoaded', initReports);
})(window);
