(function (global) {
  async function initSchedules() {
    await global.ZyronUI.initShell(['scanning']);
    const { escapeHtml, formatShortDate } = global.ZyronUI;

    async function loadData() {
      const [schedRes, projRes] = await Promise.all([
        global.ZyronAPI.get('/api/schedules'),
        global.ZyronAPI.get('/api/projects')
      ]);
      const schedules = (schedRes.data && schedRes.data.schedules) || [];
      const projects = (projRes.data && projRes.data.projects) || [];

      const projSel = document.getElementById('sched-project');
      projSel.innerHTML = projects.map((p) => `<option value="${p.id}">${escapeHtml(p.name)} (${escapeHtml(p.source_type)})</option>`).join('');

      const tbody = document.getElementById('schedules-tbody');
      if (!schedules.length) {
        tbody.innerHTML = '<tr><td colspan="6" class="px-4 py-8 text-center text-body-sm text-light-on-surface-variant">No monitoring schedules configured yet.</td></tr>';
        return;
      }

      tbody.innerHTML = schedules.map((s) => {
        const stateBadge = !s.is_enabled
          ? '<span class="px-2 py-0.5 rounded-sm bg-info-bg text-on-info-bg font-label text-label-sm">Disabled</span>'
          : s.last_status === 'failed'
            ? `<span class="px-2 py-0.5 rounded-sm bg-critical-bg text-on-critical-bg font-label text-label-sm">Failed (${s.consecutive_failures})</span>`
            : '<span class="px-2 py-0.5 rounded-sm bg-fixed-bg text-on-fixed-bg font-label text-label-sm">Enabled</span>';

        return `
          <tr>
            <td class="px-4 py-3">
              <span class="font-label text-label-lg text-light-on-surface block">${escapeHtml(s.name)}</span>
              <span class="font-body text-body-sm text-light-on-surface-variant">${escapeHtml(s.project_name || '')}</span>
            </td>
            <td class="px-3 py-3 text-body-sm text-light-on-surface">${escapeHtml(s.frequency)}</td>
            <td class="px-3 py-3 font-mono text-mono-sm text-light-on-surface-variant tabular-nums">${escapeHtml(formatShortDate(s.last_run_at))}</td>
            <td class="px-3 py-3 font-mono text-mono-sm text-light-on-surface tabular-nums">${escapeHtml(formatShortDate(s.next_run_at))}</td>
            <td class="px-3 py-3">${stateBadge}${s.last_error ? `<div class="font-mono text-mono-sm text-on-critical-bg mt-0.5">${escapeHtml(s.last_error)}</div>` : ''}</td>
            <td class="px-4 py-3 text-right">
              <div class="inline-flex items-center gap-2">
                <button type="button" data-toggle-id="${s.id}" data-enabled="${s.is_enabled}" class="toggle-sched-btn px-2.5 py-1 rounded border border-light-outline-variant text-label-sm font-label">${s.is_enabled ? 'Disable' : 'Enable'}</button>
                <button type="button" data-del-id="${s.id}" class="del-sched-btn px-2.5 py-1 rounded border border-critical/40 text-critical text-label-sm font-label">Delete</button>
              </div>
            </td>
          </tr>
        `;
      }).join('');

      tbody.querySelectorAll('.toggle-sched-btn').forEach((btn) => {
        btn.addEventListener('click', async () => {
          const id = btn.getAttribute('data-toggle-id');
          const currentlyEnabled = btn.getAttribute('data-enabled') === 'true';
          await global.ZyronAPI.post(`/api/schedules/${id}/${currentlyEnabled ? 'disable' : 'enable'}`, {});
          global.ZyronUI.showToast(`Schedule ${currentlyEnabled ? 'disabled' : 'enabled'}.`);
          await loadData();
        });
      });
      tbody.querySelectorAll('.del-sched-btn').forEach((btn) => {
        btn.addEventListener('click', async () => {
          const id = btn.getAttribute('data-del-id');
          await global.ZyronAPI.del(`/api/schedules/${id}`);
          global.ZyronUI.showToast('Schedule deleted.');
          await loadData();
        });
      });
    }

    const modal = document.getElementById('schedule-modal');
    document.getElementById('open-create-sched-btn').addEventListener('click', () => modal.classList.remove('hidden'));
    document.getElementById('close-sched-modal-btn').addEventListener('click', () => modal.classList.add('hidden'));
    document.getElementById('cancel-sched-btn').addEventListener('click', () => modal.classList.add('hidden'));

    document.getElementById('schedule-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        await global.ZyronAPI.post('/api/schedules', {
          name: document.getElementById('sched-name').value.trim(),
          project_id: Number(document.getElementById('sched-project').value),
          frequency: document.getElementById('sched-frequency').value
        });
        modal.classList.add('hidden');
        global.ZyronUI.showToast('Monitoring schedule created.');
        await loadData();
      } catch (err) {
        global.ZyronUI.showToast(err.message, 'error');
      }
    });

    await loadData();
  }

  document.addEventListener('DOMContentLoaded', initSchedules);
})(window);
