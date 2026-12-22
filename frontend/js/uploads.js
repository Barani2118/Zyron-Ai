(function (global) {
  async function initZipUpload() {
    await global.ZyronUI.initShell(['scanning']);
    const params = new URLSearchParams(window.location.search);
    const projectId = params.get('project_id');

    const dropzone = document.getElementById('zip-dropzone');
    const fileInput = document.getElementById('zip-file-input');
    const projectNameInput = document.getElementById('zip-project-name');
    const errorBanner = document.getElementById('zip-error-banner');
    const statusCard = document.getElementById('zip-status-card');
    const fileNameEl = document.getElementById('uploaded-file-name');
    const fileMetaEl = document.getElementById('uploaded-file-meta');
    const badgeEl = document.getElementById('uploaded-badge');
    const progressBar = document.getElementById('zip-progress-bar');
    const checksGrid = document.getElementById('zip-checks-grid');
    const actionsRow = document.getElementById('zip-actions-row');

    if (projectId) {
      try {
        const res = await global.ZyronAPI.get(`/api/projects/${projectId}`);
        if (res.data && res.data.project) {
          projectNameInput.value = res.data.project.name;
        }
      } catch (_e) {
        // ignore
      }
    }

    async function handleFile(file) {
      errorBanner.classList.add('hidden');
      if (!file) return;
      if (!file.name.toLowerCase().endsWith('.zip')) {
        errorBanner.textContent = 'Only .zip archives are supported.';
        errorBanner.classList.remove('hidden');
        return;
      }

      statusCard.classList.remove('hidden');
      checksGrid.classList.add('hidden');
      actionsRow.classList.add('hidden');
      fileNameEl.textContent = file.name;
      const mb = (file.size / (1024 * 1024)).toFixed(2);
      fileMetaEl.textContent = `${mb} MB · Uploading...`;
      badgeEl.className = 'font-label text-label-sm px-2 py-0.5 rounded-sm bg-low-bg text-on-low-bg';
      badgeEl.textContent = 'Uploading';
      progressBar.className = 'h-full bg-light-primary rounded-full';
      progressBar.style.width = '5%';

      const formData = new FormData();
      formData.append('file', file);
      if (projectId) formData.append('project_id', projectId);
      const customName = projectNameInput.value.trim();
      if (customName) formData.append('project_name', customName);

      try {
        const res = await global.ZyronAPI.uploadWithProgress('/api/uploads/zip', formData, (pct) => {
          progressBar.style.width = `${pct}%`;
          fileMetaEl.textContent = `${mb} MB · Uploaded ${pct}%`;
        });
        const d = res.data || {};
        const t = d.target || {};
        const p = d.project || {};
        progressBar.className = 'h-full bg-fixed rounded-full';
        progressBar.style.width = '100%';
        badgeEl.className = 'font-label text-label-sm px-2 py-0.5 rounded-sm bg-fixed-bg text-on-fixed-bg';
        badgeEl.textContent = 'Ready to Scan';
        fileMetaEl.textContent = `${mb} MB · Validated & Extracted`;

        document.getElementById('zip-sha-text').textContent = `SHA-256: ${(t.archive_sha256 || '').slice(0, 16)}... · Safe extraction verified`;
        document.getElementById('zip-extract-text').textContent = `${t.file_count || 0} source files indexed · ${t.detected_languages || 'Source'}`;
        checksGrid.classList.remove('hidden');
        actionsRow.classList.remove('hidden');
        if (p.id) {
          document.getElementById('zip-configure-scan-link').href = `/pages/scan-configuration.html?project_id=${p.id}`;
        }
        global.ZyronUI.showToast('Archive uploaded and extracted safely.');
      } catch (err) {
        progressBar.className = 'h-full bg-critical rounded-full';
        badgeEl.className = 'font-label text-label-sm px-2 py-0.5 rounded-sm bg-critical-bg text-on-critical-bg';
        badgeEl.textContent = 'Validation Failed';
        errorBanner.textContent = err.message || 'Archive upload failed.';
        errorBanner.classList.remove('hidden');
      }
    }

    fileInput.addEventListener('change', (e) => {
      if (e.target.files && e.target.files[0]) {
        handleFile(e.target.files[0]);
      }
    });

    ['dragenter', 'dragover'].forEach((evt) => {
      dropzone.addEventListener(evt, (e) => {
        e.preventDefault();
        dropzone.classList.add('dropzone-active');
      });
    });
    ['dragleave', 'drop'].forEach((evt) => {
      dropzone.addEventListener(evt, (e) => {
        e.preventDefault();
        dropzone.classList.remove('dropzone-active');
      });
    });
    dropzone.addEventListener('drop', (e) => {
      if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0]) {
        handleFile(e.dataTransfer.files[0]);
      }
    });
  }

  document.addEventListener('DOMContentLoaded', initZipUpload);
})(window);
