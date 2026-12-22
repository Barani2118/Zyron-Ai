(function (global) {
  function renderCodeLines(el, text, cls) {
    const { escapeHtml } = global.ZyronUI;
    const lines = (text || 'No code snippet available.').split('\n');
    el.innerHTML = lines.map((line, i) =>
      `<div class="code-line ${cls || ''}"><span class="code-line-num">${i + 1}</span><span>${escapeHtml(line)}</span></div>`
    ).join('');
  }

  async function initCodeComparison() {
    await global.ZyronUI.initShell(['remediation']);
    const params = new URLSearchParams(window.location.search);
    const remIdParam = params.get('remediation_id');
    const vulnIdParam = params.get('id');

    const res = await global.ZyronAPI.get('/api/remediation');
    const items = (res.data && res.data.remediations) || [];
    const queueBar = document.getElementById('patch-queue-bar');
    const { escapeHtml } = global.ZyronUI;

    if (!items.length) {
      queueBar.innerHTML += '<span class="font-body text-body-sm text-light-on-surface-variant">No remediation proposals yet. Analyze an issue with Gemini AI first.</span>';
      document.getElementById('compare-orig-code').innerHTML = '<div class="p-4 text-body-sm text-light-on-surface-variant">Select a vulnerability and generate a remediation proposal to compare code.</div>';
      return;
    }

    let active = items[0];
    if (remIdParam) {
      active = items.find((r) => String(r.id) === String(remIdParam)) || active;
    } else if (vulnIdParam) {
      active = items.find((r) => String(r.vulnerability_id) === String(vulnIdParam)) || active;
    }

    queueBar.innerHTML = '<span class="font-label text-label-md text-light-on-surface-variant">Active Patch Queue:</span>' +
      items.slice(0, 5).map((r) => {
        const isCurrent = r.id === active.id;
        const cls = isCurrent
          ? 'bg-light-primary-soft text-light-on-primary-soft border border-light-primary/30'
          : 'bg-light-surface text-light-on-surface-variant border border-light-outline-variant hover:bg-light-surface-container-low';
        const vTitle = r.vulnerability ? `${r.vulnerability.finding_code} · ${r.vulnerability.title}` : r.patch_code;
        return `<a href="/pages/code-comparison.html?remediation_id=${r.id}" class="px-2.5 py-1 rounded ${cls} font-label text-label-md">${escapeHtml(vTitle.slice(0, 40))}</a>`;
      }).join('');

    const v = active.vulnerability || {};
    document.getElementById('compare-project-meta').textContent = `${v.project_name || ''} · ${active.target_branch || ''}`;
    document.getElementById('compare-orig-file').textContent = `${active.file_path || v.file_path || 'source'}${v.line_number ? ':' + v.line_number : ''}`;
    document.getElementById('compare-scanner-name').textContent = v.scanner_name || '';
    document.getElementById('compare-orig-desc').textContent = v.description || '—';
    document.getElementById('compare-patch-code').textContent = active.patch_code;
    document.getElementById('compare-patch-status').textContent = active.status;
    document.getElementById('compare-fix-desc').textContent = active.explanation || 'AI-suggested remediation.';

    renderCodeLines(document.getElementById('compare-orig-code'), active.original_code, 'code-line-vulnerable');
    renderCodeLines(document.getElementById('compare-fixed-code'), active.proposed_code, 'code-line-fixed');

    const approvalUrl = `/pages/developer-approval.html?remediation_id=${active.id}`;
    document.getElementById('header-approval-link').href = approvalUrl;
    document.getElementById('bottom-reject-link').href = approvalUrl;
    document.getElementById('bottom-approve-link').href = approvalUrl;
  }

  document.addEventListener('DOMContentLoaded', initCodeComparison);
})(window);
