(function (global) {
  let activeAnalysis = null;
  let activeVuln = null;

  function renderAnalysis(a) {
    const { escapeHtml } = global.ZyronUI;
    if (!a) return;
    activeAnalysis = a;
    document.getElementById('ai-model-badge').textContent = `${a.provider} · ${a.model_name}`;
    document.getElementById('ai-confidence-badge').textContent = `Confidence: ${a.confidence_score || 85}%`;
    document.getElementById('ai-explanation').textContent = a.plain_explanation || '—';
    document.getElementById('ai-root-cause').textContent = a.root_cause || '—';
    document.getElementById('ai-impact').textContent = `${a.security_impact || ''} ${a.attack_scenario || ''}`.trim() || '—';
    document.getElementById('ai-remediation').textContent = `${a.remediation_recommendation || ''} ${a.secure_coding_guidance || ''}`.trim() || '—';
    document.getElementById('ai-severity-reasoning').textContent = a.severity_reasoning || '—';

    const codeBox = document.getElementById('ai-suggested-code');
    const lines = (a.suggested_code || '').split('\n');
    codeBox.innerHTML = lines.map((line, idx) =>
      `<div class="code-line code-line-fixed"><span class="code-line-num">${idx + 1}</span><span>${escapeHtml(line)}</span></div>`
    ).join('');
  }

  async function initAiAnalysis() {
    await global.ZyronUI.initShell(['remediation']);
    const params = new URLSearchParams(window.location.search);
    let vulnId = params.get('id');

    if (!vulnId) {
      const listRes = await global.ZyronAPI.get('/api/vulnerabilities?per_page=1');
      const items = (listRes.data && listRes.data.items) || [];
      if (!items.length) {
        document.getElementById('ai-heading').textContent = 'No vulnerabilities available to analyze';
        return;
      }
      vulnId = String(items[0].id);
    }

    document.getElementById('ai-back-finding-bc').href = `/pages/vulnerability-detail.html?id=${vulnId}`;
    document.getElementById('ai-back-finding-btn').href = `/pages/vulnerability-detail.html?id=${vulnId}`;
    document.getElementById('ai-open-diff-btn').href = `/pages/code-comparison.html?id=${vulnId}`;

    const res = await global.ZyronAPI.get(`/api/vulnerabilities/${vulnId}/analysis`);
    const d = res.data || {};
    activeVuln = d.vulnerability;
    if (activeVuln) {
      document.getElementById('ai-heading').textContent = `AI Security Analysis — ${activeVuln.finding_code} (${activeVuln.title})`;
      document.getElementById('ai-patch-filename').textContent = `Proposed Secure Patch · ${activeVuln.file_path || 'target'}`;
    }
    if (!d.configured) {
      document.getElementById('gemini-unavailable-banner').classList.remove('hidden');
    }
    if (d.analysis) {
      renderAnalysis(d.analysis);
    }

    document.getElementById('run-ai-btn').addEventListener('click', async () => {
      const errEl = document.getElementById('ai-error-banner');
      errEl.classList.add('hidden');
      const btn = document.getElementById('run-ai-btn');
      btn.disabled = true;
      try {
        const analyzeRes = await global.ZyronAPI.post(`/api/vulnerabilities/${vulnId}/analyze`, {});
        renderAnalysis(analyzeRes.data.analysis);
        global.ZyronUI.showToast('Gemini AI analysis completed.');
      } catch (err) {
        errEl.textContent = err.message || 'Gemini AI analysis failed.';
        errEl.classList.remove('hidden');
      } finally {
        btn.disabled = false;
      }
    });

    document.getElementById('copy-patch-btn').addEventListener('click', async () => {
      if (!activeAnalysis || !activeAnalysis.suggested_code) return;
      try {
        await navigator.clipboard.writeText(activeAnalysis.suggested_code);
        document.getElementById('copy-patch-btn').textContent = 'Copied';
        setTimeout(() => { document.getElementById('copy-patch-btn').textContent = 'Copy Patch'; }, 1500);
      } catch (_e) {
        // ignore clipboard failure
      }
    });

    document.getElementById('create-proposal-btn').addEventListener('click', async () => {
      if (!activeAnalysis || !activeAnalysis.suggested_code) {
        global.ZyronUI.showToast('Run Gemini AI analysis first to synthesize a suggested fix.', 'warning');
        return;
      }
      try {
        const propRes = await global.ZyronAPI.post(`/api/vulnerabilities/${vulnId}/remediation`, {
          ai_analysis_id: activeAnalysis.id,
          proposed_code: activeAnalysis.suggested_code,
          explanation: activeAnalysis.remediation_recommendation
        });
        const remId = propRes.data.remediation.id;
        window.location.href = `/pages/code-comparison.html?id=${vulnId}&remediation_id=${remId}`;
      } catch (err) {
        global.ZyronUI.showToast(err.message, 'error');
      }
    });
  }

  document.addEventListener('DOMContentLoaded', initAiAnalysis);
})(window);
