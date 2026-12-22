(function (global) {
  const DEFAULTS = {
    app: {
      name: 'Zyron-AI',
      shortName: 'ZYRON-AI',
      description: 'AI-powered application security and vulnerability management platform',
      version: 'v2.4'
    },
    labels: {
      common: {
        save: 'Save',
        cancel: 'Cancel',
        delete: 'Delete',
        loading: 'Loading...'
      }
    }
  };

  const cache = {};

  function getByPath(obj, path, fallback) {
    if (!obj || !path) return fallback;
    const parts = path.split('.');
    let cur = obj;
    for (let i = 0; i < parts.length; i++) {
      if (cur && typeof cur === 'object' && Object.prototype.hasOwnProperty.call(cur, parts[i])) {
        cur = cur[parts[i]];
      } else {
        return fallback;
      }
    }
    return cur === undefined || cur === null ? fallback : cur;
  }

  async function loadConfig(name) {
    if (cache[name]) return cache[name];
    try {
      const resp = await fetch(`/config/${encodeURIComponent(name)}.json`, { cache: 'no-cache' });
      if (!resp.ok) throw new Error(`Failed to load ${name}.json`);
      const data = await resp.json();
      if (!data || typeof data !== 'object') throw new Error(`Invalid JSON in ${name}.json`);
      cache[name] = data;
      return data;
    } catch (_err) {
      cache[name] = DEFAULTS[name] || {};
      return cache[name];
    }
  }

  async function loadMany(names) {
    const entries = await Promise.all(names.map(async (n) => [n, await loadConfig(n)]));
    const out = {};
    entries.forEach(([k, v]) => { out[k] = v; });
    return out;
  }

  function applyTheme(theme) {
    if (!theme || !theme.colors) return;
    const root = document.documentElement;
    const map = {
      navy: '--color-navy',
      onNavy: '--color-on-navy',
      navySurface: '--color-navy-surface',
      navyBorder: '--color-navy-border',
      primary: '--color-primary',
      primaryContainer: '--color-primary-container',
      primarySoft: '--color-primary-soft',
      onPrimarySoft: '--color-on-primary-soft',
      background: '--color-background',
      surfaceLowest: '--color-surface-container-lowest',
      surfaceLow: '--color-surface-container-low',
      onSurface: '--color-on-surface',
      onSurfaceVariant: '--color-on-surface-variant',
      outline: '--color-outline',
      outlineVariant: '--color-outline-variant',
      critical: '--color-critical',
      criticalBg: '--color-critical-bg',
      onCriticalBg: '--color-on-critical-bg',
      high: '--color-high',
      highBg: '--color-high-bg',
      onHighBg: '--color-on-high-bg',
      medium: '--color-medium',
      mediumBg: '--color-medium-bg',
      onMediumBg: '--color-on-medium-bg',
      low: '--color-low',
      lowBg: '--color-low-bg',
      onLowBg: '--color-on-low-bg',
      fixed: '--color-fixed',
      fixedBg: '--color-fixed-bg',
      onFixedBg: '--color-on-fixed-bg'
    };
    Object.keys(map).forEach((key) => {
      if (theme.colors[key]) {
        root.style.setProperty(map[key], theme.colors[key]);
      }
    });
  }

  async function hydrateDom(extraConfigs = []) {
    const names = Array.from(new Set(['app', 'navigation', 'labels', 'theme', ...extraConfigs]));
    const loaded = await loadMany(names);
    applyTheme(loaded.theme);

    document.querySelectorAll('[data-config-text]').forEach((el) => {
      const spec = el.getAttribute('data-config-text') || '';
      const [file, path] = spec.split(':');
      if (!file || !path) return;
      const val = getByPath(loaded[file], path, null);
      if (typeof val === 'string') {
        el.textContent = val;
      }
    });

    document.querySelectorAll('[data-config-placeholder]').forEach((el) => {
      const spec = el.getAttribute('data-config-placeholder') || '';
      const [file, path] = spec.split(':');
      if (!file || !path) return;
      const val = getByPath(loaded[file], path, null);
      if (typeof val === 'string') {
        el.setAttribute('placeholder', val);
      }
    });

    return loaded;
  }

  global.ZyronConfig = {
    load: loadConfig,
    loadMany,
    hydrateDom,
    get(configObj, path, fallback) {
      return getByPath(configObj, path, fallback);
    }
  };
})(window);
