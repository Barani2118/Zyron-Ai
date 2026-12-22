(function (global) {
  let activeRemediation = null;
  let pendingDecision = 'approve';

  async function initDeveloperApproval() {
    const { user } = await global.ZyronUI.initShell(['remediation']);
    const params = new URLSearchParams(window.location.search);
    const remId = params.get('remediation_id');

    const res = remId
      ? await global.ZyronAPI.get(`/api/remediation/${remId}`)
      : await global.ZyronAPI.get('/api/remediation');

    activeRemediation = remId
      ? res.data.remediation
      : ((res.data.remediations && res.data.remediations[0]) || null);

    if (!activeRemediation) {
      document.getElementById('approval-title').textContent = 'No pending remediation patches';
      return;
    }

    const v = activeRemediation.vulnerability || {};
    document.getElementById('approval-back-diff').href = `/pages/code-comparison.html?remediation_id=${activeRemediation.id}`;
    document.getElementById('approval-status-badge').textContent = activeRemediation.status;
    document.getElementById('approval-title').textContent = `${v.finding_code || ''} · ${v.title || activeRemediation.patch_code}`;
    document.getElementById('approval-patch-code').textContent = activeRemediation.patch_code;
    document.getElementById('approval-file').textContent = activeRemediation.file_path || v.file_path || '—';
    document.getElementById('approval-branch').textContent = activeRemediation.target_branch || 'separate remediated output';
    document.getElementById('approval-reviewer').textContent = user ? user.full_name : 'Developer';

    const modal = document.getElementById('confirm-modal');
    const modalTitle = document.getElementById('modal-title');
    const modalBody = document.getElementById('modal-body');
    const errEl = document.getElementById('approval-error-banner');

    document.getElementById('open-approve-btn').addEventListener('click', () => {
      pendingDecision = 'approve';
      modalTitle.textContent = 'Confirm Patch Approval';
      modalBody.textContent = `Approving ${activeRemediation.patch_code} will apply the fix ONLY to a separate remediated working copy (preserving original source) and run verification if selected.`;
      modal.classList.remove('hidden');
    });

    document.getElementById('open-reject-btn').addEventListener('click', () => {
      pendingDecision = 'reject';
      modalTitle.textContent = 'Confirm Patch Rejection';
      modalBody.textContent = `Rejecting ${activeRemediation.patch_code} will preserve the original source unchanged and record your rejection reason.`;
      modal.classList.remove('hidden');
    });

    document.getElementById('modal-cancel-btn').addEventListener('click', () => modal.classList.add('hidden'));

    document.getElementById('modal-confirm-btn').addEventListener('click', async () => {
      errEl.classList.add('hidden');
      const notes = document.getElementById('approval-notes').value.trim();
      const autoRescan = document.getElementById('auto-rescan-cb').checked;
      const confirmBtn = document.getElementById('modal-confirm-btn');
      confirmBtn.disabled = true;

      try {
        if (pendingDecision === 'reject') {
          if (!notes) {
            throw new Error('Please enter a rejection reason in the Review Note box.');
          }
          await global.ZyronAPI.post(`/api/remediation/${activeRemediation.id}/reject`, { reason: notes });
          modal.classList.add('hidden');
          global.ZyronUI.showToast('Remediation patch rejected.', 'warning');
          window.location.href = `/pages/issues.html`;
          return;
        }

        await global.ZyronAPI.post(`/api/remediation/${activeRemediation.id}/approve`, {
          reason: notes || 'Approved by developer',
          commit_message: notes,
          trigger_rescan: autoRescan
        });
        await global.ZyronAPI.post(`/api/remediation/${activeRemediation.id}/apply`, {});
        if (autoRescan) {
          await global.ZyronAPI.post(`/api/remediation/${activeRemediation.id}/verify`, {});
        }
        modal.classList.add('hidden');
        global.ZyronUI.showToast('Patch approved and applied to separate remediated output.');
        window.location.href = `/pages/verification.html?remediation_id=${activeRemediation.id}`;
      } catch (err) {
        modal.classList.add('hidden');
        errEl.textContent = err.message || 'Unable to process remediation decision.';
        errEl.classList.remove('hidden');
      } finally {
        confirmBtn.disabled = false;
      }
    });
  }

  document.addEventListener('DOMContentLoaded', initDeveloperApproval);
})(window);
