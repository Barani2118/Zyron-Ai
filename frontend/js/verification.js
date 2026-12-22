(function (global) {
  let activeRemediation = null;

  function renderPipeline(status) {
    const stages = [
      { key: 'pending_approval', label: 'Pending Approval' },
      { key: 'approved', label: 'Approved' },
      { key: 'applied', label: 'Fix Applied' },
      { key: 'verification', label: 'Verification Re-scan' },
      { key: 'verified_fixed', label: 'Fixed' }
    ];
    const order = ['pending_approval', 'approved', 'applied', 'verification', 'verified_fixed'];
    const currentIdx = status === 'verified_fixed' ? 4 : status === 'applied' ? 2 : status === 'approved' ? 1 : 0;

    document.getElementById('verify-pipeline-steps').innerHTML = stages.map((st, idx) => {
      const done = idx <= currentIdx;
      const cls = idx === 4 && status === 'verified_fixed'
        ? 'border-fixed bg-fixed-bg text-on-fixed-bg'
        : done
          ? 'border-light-outline-variant bg-light-surface text-light-on-surface'
          : 'border-light-outline-variant bg-light-surface-container-lowest text-light-on-surface-variant';
      return `
        <div class="p-2.5 rounded border ${cls} flex items-center gap-2">
          <span class="material-symbols-outlined text-[18px] ${done ? 'text-on-fixed-bg' : 'text-light-outline'}">${idx === 4 && done ? 'verified' : 'check_circle'}</span>
          <span class="font-label text-label-md">${st.label}</span>
        </div>
      `;
    }).join('');
  }

  function renderData(r) {
    const { escapeHtml, formatShortDate } = global.ZyronUI;
    activeRemediation = r;
    const v = r.vulnerability || {};
    document.getElementById('verify-heading').textContent = `${v.finding_code || r.patch_code} Verification Result`;
    const badge = document.getElementById('verify-outcome-badge');
    const outcome = r.verification_outcome || r.status;
    badge.textContent = outcome;
    badge.className = outcome === 'Successfully Fixed' || r.status === 'verified_fixed'
      ? 'px-2 py-0.5 rounded-sm bg-fixed-bg text-on-fixed-bg font-label text-label-sm'
      : outcome === 'Still Vulnerable' || outcome === 'Verification Failed'
        ? 'px-2 py-0.5 rounded-sm bg-critical-bg text-on-critical-bg font-label text-label-sm'
        : 'px-2 py-0.5 rounded-sm bg-high-bg text-on-high-bg font-label text-label-sm';

    renderPipeline(r.status);

    const tbody = document.getElementById('verify-history-tbody');
    const hist = r.history || [];
    if (!hist.length) {
      tbody.innerHTML = '<tr><td colspan="4" class="px-4 py-6 text-center text-body-sm text-light-on-surface-variant">No remediation events recorded yet.</td></tr>';
      return;
    }
    tbody.innerHTML = hist.map((h) => `
      <tr>
        <td class="px-4 py-2.5 font-mono text-mono-sm text-light-on-surface-variant tabular-nums">${escapeHtml(formatShortDate(h.created_at))}</td>
        <td class="px-3 py-2.5 font-label text-label-md text-light-on-surface">${escapeHtml(h.stage)}</td>
        <td class="px-3 py-2.5 font-body text-body-sm text-light-on-surface">${escapeHtml(h.actor_label)}</td>
        <td class="px-4 py-2.5"><span class="px-2 py-0.5 rounded-sm bg-info-bg text-on-info-bg font-label text-label-sm">${escapeHtml(h.outcome)}</span></td>
      </tr>
    `).join('');
  }

  async function initVerification() {
    await global.ZyronUI.initShell(['remediation']);
    const params = new URLSearchParams(window.location.search);
    const remId = params.get('remediation_id');

    const res = remId
      ? await global.ZyronAPI.get(`/api/remediation/${remId}`)
      : await global.ZyronAPI.get('/api/remediation');

    const rem = remId
      ? res.data.remediation
      : ((res.data.remediations && res.data.remediations[0]) || null);

    if (!rem) {
      document.getElementById('verify-heading').textContent = 'No remediation records available';
      renderPipeline('pending_approval');
      return;
    }
    renderData(rem);

    document.getElementById('rerun-verify-btn').addEventListener('click', async () => {
      try {
        const verifyRes = await global.ZyronAPI.post(`/api/remediation/${activeRemediation.id}/verify`, {});
        renderData(verifyRes.data.suggestion);
        global.ZyronUI.showToast(`Verification outcome: ${verifyRes.data.outcome}`);
      } catch (err) {
        global.ZyronUI.showToast(err.message, 'error');
      }
    });
  }

  document.addEventListener('DOMContentLoaded', initVerification);
})(window);
