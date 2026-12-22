(function (global) {
  let pollTimer = null;

  async function initScanProgress() {
    await global.ZyronUI.initShell(['scanning']);
    const params = new URLSearchParams(window.location.search);
    let scanId = params.get('scan_id');

    if (!scanId) {
      const listRes = await global.ZyronAPI.get('/api/scans');
      const scans = (listRes.data && listRes.data.scans) || [];
      if (!scans.length) {
        document.getElementById('scan-heading').textContent = 'No scans found';
        document.getElementById('scan-meta-line').textContent = 'Start a scan from Security Scanning to monitor live progress.';
        return;
      }
      scanId = String(scans[0].id);
    }

    document.getElementById('view-results-link').href = `/pages/scan-results.html?scan_id=${scanId}`;
    const abortBtn = document.getElementById('abort-scan-btn');

    abortBtn.addEventListener('click', async () => {
      try {
        await global.ZyronAPI.post(`/api/scans/${scanId}/cancel`, {});
        global.ZyronUI.showToast('Scan cancellation requested.', 'warning');
        await refresh();
      } catch (err) {
        global.ZyronUI.showToast(err.message, 'error');
      }
    });

    async function refresh() {
      const { escapeHtml } = global.ZyronUI;
      try {
        const res = await global.ZyronAPI.get(`/api/scans/${scanId}/status`);
        const s = res.data.scan;
        document.getElementById('progress-breadcrumb').textContent = `Live Scan Progress (${s.scan_code})`;
        document.getElementById('scan-heading').textContent = `Scanning ${s.project_name || s.scan_code}`;
        document.getElementById('scan-meta-line').textContent =
          `Job ${s.scan_code} · Workflow: ${s.scan_type} · Findings: ${s.total_findings} · Elapsed: ${s.duration_seconds || 0}s`;

        const pill = document.getElementById('scan-status-pill');
        pill.textContent = `${s.status.toUpperCase()} · ${s.progress_percent}%`;
        pill.className = s.status === 'completed'
          ? 'font-label text-label-sm px-2 py-0.5 rounded-sm bg-fixed-bg text-on-fixed-bg'
          : (s.status === 'failed' || s.status === 'cancelled')
            ? 'font-label text-label-sm px-2 py-0.5 rounded-sm bg-critical-bg text-on-critical-bg'
            : 'font-label text-label-sm px-2 py-0.5 rounded-sm bg-low-bg text-on-low-bg';

        const bar = document.getElementById('scan-progress-bar');
        bar.style.width = `${s.progress_percent}%`;
        bar.className = s.status === 'completed'
          ? 'h-full bg-fixed rounded-full'
          : s.status === 'failed'
            ? 'h-full bg-critical rounded-full'
            : 'h-full bg-light-primary rounded-full';

        if (['completed', 'failed', 'cancelled'].includes(s.status)) {
          abortBtn.classList.add('hidden');
          if (pollTimer) {
            clearInterval(pollTimer);
            pollTimer = null;
          }
        }

        // Per-scanner rows
        const statuses = s.scanner_statuses || {};
        const keys = s.selected_scanners || Object.keys(statuses);
        let completedCnt = 0; let runningCnt = 0; let failedCnt = 0;
        const rowsHtml = keys.map((key) => {
          const st = statuses[key] || { status: 'queued', findings: 0 };
          if (st.status === 'completed') completedCnt++;
          else if (st.status === 'running') runningCnt++;
          else if (st.status === 'failed' || st.status === 'timeout' || st.status === 'unavailable') failedCnt++;

          const icon = st.status === 'completed' ? 'check_circle' : st.status === 'running' ? 'sync' : st.status === 'queued' ? 'schedule' : 'error';
          const iconCls = st.status === 'completed' ? 'text-fixed' : st.status === 'running' ? 'text-light-primary' : st.status === 'queued' ? 'text-light-outline' : 'text-critical';
          const badgeCls = st.status === 'completed'
            ? 'bg-fixed-bg text-on-fixed-bg'
            : st.status === 'running'
              ? 'bg-low-bg text-on-low-bg'
              : st.status === 'unavailable'
                ? 'bg-medium-bg text-on-medium-bg'
                : st.status === 'queued'
                  ? 'bg-info-bg text-on-info-bg'
                  : 'bg-critical-bg text-on-critical-bg';

          return `
            <div class="px-4 py-3 flex items-center justify-between gap-4">
              <div class="flex items-center gap-3">
                <span class="material-symbols-outlined text-[20px] ${iconCls}">${icon}</span>
                <div>
                  <p class="font-label text-label-lg text-light-on-surface">${escapeHtml(key.toUpperCase())}</p>
                  <p class="font-mono text-mono-sm text-light-on-surface-variant">${escapeHtml(st.error || (st.duration_seconds ? `Completed in ${st.duration_seconds}s` : 'Waiting for runner...'))}</p>
                </div>
              </div>
              <div class="flex items-center gap-2.5 tabular-nums">
                <span class="font-label text-label-sm px-2 py-0.5 rounded-sm bg-info-bg text-on-info-bg">${st.findings || 0} findings</span>
                <span class="font-label text-label-sm px-2 py-0.5 rounded-sm ${badgeCls}">${escapeHtml(st.status)}</span>
              </div>
            </div>
          `;
        }).join('');
        document.getElementById('scanner-status-rows').innerHTML = rowsHtml;
        document.getElementById('scanner-counts-summary').textContent = `${completedCnt} Completed · ${runningCnt} Running · ${failedCnt} Failed/Unavailable`;

        // Console events
        const consoleEl = document.getElementById('scan-console');
        const events = s.events || [];
        consoleEl.innerHTML = '<div class="text-on-navy/60 mb-1">[zyron-scanner] Streaming real backend execution telemetry...</div>' +
          events.map((ev) => {
            const ts = (ev.created_at || '').slice(11, 19);
            const tagCls = ev.event_type === 'error'
              ? 'text-dark-error'
              : ev.event_type === 'warning'
                ? 'text-light-inverse-primary'
                : 'text-on-navy';
            return `<div class="${tagCls}"><span class="text-light-inverse-primary">[${escapeHtml(ts)}]</span> ${escapeHtml(ev.message)}</div>`;
          }).join('');
        consoleEl.scrollTop = consoleEl.scrollHeight;
      } catch (err) {
        if (pollTimer) clearInterval(pollTimer);
        global.ZyronUI.showToast(err.message, 'error');
      }
    }

    await refresh();
    pollTimer = setInterval(refresh, 2000);
  }

  document.addEventListener('DOMContentLoaded', initScanProgress);
})(window);
