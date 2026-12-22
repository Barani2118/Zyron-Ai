(function (global) {
  async function initScanHistory() {
    await global.ZyronUI.initShell(['scanning']);
    const { escapeHtml, statusBadge, formatShortDate } = global.ZyronUI;

    const res = await global.ZyronAPI.get('/api/scans');
    const scans = (res.data && res.data.scans) || [];
    const tbody = document.getElementById('scan-history-tbody');

    if (!scans.length) {
      tbody.innerHTML = '<tr><td colspan="8" class="px-4 py-8 text-center text-body-sm text-light-on-surface-variant">No scans have been recorded yet.</td></tr>';
      return;
    }

    tbody.innerHTML = scans.map((s) => {
      const actionHref = ['queued', 'preparing', 'running', 'analysing'].includes(s.status)
        ? `/pages/scan-progress.html?scan_id=${s.id}`
        : `/pages/scan-results.html?scan_id=${s.id}`;
      const actionTxt = ['queued', 'preparing', 'running', 'analysing'].includes(s.status) ? 'Live Progress →' : 'View Results →';
      return `
        <tr class="hover:bg-light-surface-container-low/60">
          <td class="px-4 py-3 font-mono text-mono-sm text-light-on-surface">${escapeHtml(s.scan_code)}</td>
          <td class="px-3 py-3">
            <span class="font-label text-label-lg text-light-on-surface block">${escapeHtml(s.project_name || 'Project')}</span>
            <span class="font-mono text-mono-sm text-light-on-surface-variant">${escapeHtml(formatShortDate(s.created_at))}</span>
          </td>
          <td class="px-3 py-3 text-body-sm text-light-on-surface">${escapeHtml(s.scan_type)}</td>
          <td class="px-3 py-3 text-body-sm text-light-on-surface-variant">${escapeHtml((s.selected_scanners || []).join(', '))}</td>
          <td class="px-3 py-3 font-mono text-mono-sm tabular-nums">${s.duration_seconds || 0}s</td>
          <td class="px-3 py-3 font-mono text-mono-sm tabular-nums">${s.total_findings} (${s.critical_count}C · ${s.high_count}H)</td>
          <td class="px-3 py-3">${statusBadge(s.status)}</td>
          <td class="px-4 py-3 text-right"><a href="${actionHref}" class="text-label-md font-label text-light-primary hover:underline">${actionTxt}</a></td>
        </tr>
      `;
    }).join('');
  }

  document.addEventListener('DOMContentLoaded', initScanHistory);
})(window);
