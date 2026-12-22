(function (global) {
  let csrfToken = null;

  async function ensureCsrfToken(force = false) {
    if (csrfToken && !force) return csrfToken;
    const resp = await fetch('/api/auth/csrf', {
      method: 'GET',
      credentials: 'same-origin'
    });
    if (resp.ok) {
      const payload = await resp.json();
      csrfToken = (payload.data && payload.data.csrf_token) || payload.csrf_token || null;
    }
    return csrfToken;
  }

  function setCsrfToken(token) {
    if (token) csrfToken = token;
  }

  async function request(path, options = {}) {
    const method = (options.method || 'GET').toUpperCase();
    const headers = Object.assign({}, options.headers || {});
    const isFormData = options.body instanceof FormData;

    if (!isFormData && options.body !== undefined && !headers['Content-Type']) {
      headers['Content-Type'] = 'application/json';
    }

    if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(method)) {
      const token = await ensureCsrfToken();
      if (token) {
        headers['X-CSRF-Token'] = token;
      }
    }

    const fetchOptions = {
      method,
      headers,
      credentials: 'same-origin'
    };

    if (options.body !== undefined) {
      fetchOptions.body = isFormData || typeof options.body === 'string'
        ? options.body
        : JSON.stringify(options.body);
    }

    const resp = await fetch(path, fetchOptions);
    let data = null;
    const contentType = resp.headers.get('Content-Type') || '';
    if (contentType.includes('application/json')) {
      data = await resp.json();
    } else {
      const text = await resp.text();
      data = { message: text };
    }

    if (resp.status === 401 && !options.skipAuthRedirect) {
      const next = encodeURIComponent(window.location.pathname + window.location.search);
      window.location.href = `/login.html?next=${next}`;
      throw new Error((data && (data.error || data.message)) || 'Authentication required');
    }

    if (!resp.ok) {
      const err = new Error((data && (data.error || data.message)) || `Request failed (${resp.status})`);
      err.status = resp.status;
      err.payload = data;
      throw err;
    }

    if (data && data.data && data.data.csrf_token) {
      csrfToken = data.data.csrf_token;
    }
    return data;
  }

  async function uploadWithProgress(path, formData, onProgress) {
    const token = await ensureCsrfToken();
    return new Promise((resolve, reject) => {
      const xhr = new XMLHttpRequest();
      xhr.open('POST', path, true);
      xhr.withCredentials = true;
      if (token) {
        xhr.setRequestHeader('X-CSRF-Token', token);
      }
      xhr.upload.onprogress = function (evt) {
        if (evt.lengthComputable && typeof onProgress === 'function') {
          const pct = Math.round((evt.loaded / evt.total) * 100);
          onProgress(pct, evt.loaded, evt.total);
        }
      };
      xhr.onload = function () {
        let parsed = null;
        try {
          parsed = JSON.parse(xhr.responseText || '{}');
        } catch (_e) {
          parsed = { error: xhr.responseText || 'Upload failed' };
        }
        if (xhr.status >= 200 && xhr.status < 300) {
          resolve(parsed);
        } else {
          const err = new Error(parsed.error || parsed.message || `Upload failed (${xhr.status})`);
          err.status = xhr.status;
          err.payload = parsed;
          reject(err);
        }
      };
      xhr.onerror = function () {
        reject(new Error('Network error during file upload'));
      };
      xhr.send(formData);
    });
  }

  global.ZyronAPI = {
    get: (path, opts) => request(path, Object.assign({}, opts, { method: 'GET' })),
    post: (path, body, opts) => request(path, Object.assign({}, opts, { method: 'POST', body })),
    put: (path, body, opts) => request(path, Object.assign({}, opts, { method: 'PUT', body })),
    patch: (path, body, opts) => request(path, Object.assign({}, opts, { method: 'PATCH', body })),
    del: (path, opts) => request(path, Object.assign({}, opts, { method: 'DELETE' })),
    uploadWithProgress,
    ensureCsrfToken,
    setCsrfToken
  };
})(window);
