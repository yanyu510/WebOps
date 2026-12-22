const KNOWN_APP_ROUTES = [
  '/setup',
  '/login',
  '/hosts',
  '/ssh-keys',
  '/terminal',
  '/files',
  '/monitor',
  '/network',
  '/middleware',
  '/tasks',
  '/audit-logs',
];

export function normalizeBasePath(raw: string | null | undefined): string {
  const trimmed = (raw || '').trim();
  if (!trimmed || trimmed === '/' || trimmed === '.') return '';
  let p = trimmed.replace(/\/+$/, '');
  if (!p.startsWith('/')) p = '/' + p;
  if (p === '/') return '';
  return p;
}

function stripKnownTrailingRoute(prefix: string): string {
  let p = normalizeBasePath(prefix);
  if (!p) return '';
  for (const route of KNOWN_APP_ROUTES) {
    if (p === route) return '';
    if (p.endsWith(route)) {
      return normalizeBasePath(p.slice(0, -route.length));
    }
  }
  return p;
}

let cachedBasePath: string | null = null;

/**
 * Resolves the active mount prefix (e.g. "" at root or "/webops" behind Nginx `location /webops/`).
 * Works both with explicit `<meta name="webops-base-path">` (from `--base-path` / `X-Forwarded-Prefix`)
 * AND zero-config via relative Vite module URL resolution (`import.meta.url`).
 */
export function getBasePath(): string {
  if (cachedBasePath !== null) return cachedBasePath;

  if (typeof document !== 'undefined') {
    // 1. Explicit meta tag injected by Go server when --base-path or X-Forwarded-Prefix is configured
    const meta = document.querySelector('meta[name="webops-base-path"]')?.getAttribute('content');
    if (meta && meta.trim()) {
      cachedBasePath = normalizeBasePath(meta);
      return cachedBasePath;
    }

    // 2. <base href="..."> tag if present
    const baseHref = document.querySelector('base')?.getAttribute('href');
    if (baseHref && baseHref.trim()) {
      try {
        const u = new URL(baseHref, window.location.origin);
        cachedBasePath = normalizeBasePath(u.pathname);
        return cachedBasePath;
      } catch {
        // fall through
      }
    }
  }

  // 3. Zero-config detection from bundled Vite module URL (`<prefix>/assets/index-xxx.js`)
  try {
    const modUrl = new URL(import.meta.url);
    const pathname = modUrl.pathname;
    const assetsIdx = pathname.lastIndexOf('/assets/');
    if (assetsIdx >= 0) {
      cachedBasePath = stripKnownTrailingRoute(pathname.slice(0, assetsIdx));
      return cachedBasePath;
    }
    const srcIdx = pathname.lastIndexOf('/src/');
    if (srcIdx >= 0) {
      cachedBasePath = stripKnownTrailingRoute(pathname.slice(0, srcIdx));
      return cachedBasePath;
    }
  } catch {
    // fall through
  }

  cachedBasePath = '';
  return cachedBasePath;
}

/**
 * Prefixes an app-internal absolute path (e.g. "/api/hosts", "/login") with the detected base path.
 * Leaves full URLs (`http://`, `https://`, `ws://`, `wss://`) and already-prefixed paths unchanged.
 */
export function withBasePath(path: string): string {
  if (!path) return getBasePath() || '/';
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(path)) return path;
  const bp = getBasePath();
  if (!bp) return path;
  if (path === bp || path.startsWith(bp + '/')) return path;
  if (path.startsWith('/')) return bp + path;
  return `${bp}/${path}`;
}

/**
 * Strips the active base path from a browser pathname, returning an app-relative path starting with "/".
 */
export function stripBasePath(pathname: string): string {
  const bp = getBasePath();
  if (!bp) return pathname || '/';
  if (pathname === bp) return '/';
  if (pathname.startsWith(bp + '/')) {
    return pathname.slice(bp.length) || '/';
  }
  return pathname || '/';
}
