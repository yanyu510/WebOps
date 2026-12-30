import { getLocale } from '../i18n';
import { getBasePath, stripBasePath, withBasePath } from '../utils/basePath';
import {
  isSessionRefreshDueForUpload,
  markSessionRefreshed,
  recordActiveUploadProgress,
  shouldBlockRefreshForIdle,
} from '../utils/sessionActivity';

// Clean up any legacy JWT previously stored in localStorage.
// Sessions are now carried strictly in HttpOnly SameSite=Strict cookies so JS/XSS cannot read tokens.
try {
  if (typeof localStorage !== 'undefined') {
    localStorage.removeItem('webops_token');
  }
} catch {
  // ignore storage access errors
}

let inFlightRefresh: Promise<boolean> | null = null;

function isNoRefreshPath(url: string): boolean {
  const appPath = stripBasePath(url);
  return (
    appPath.startsWith('/api/auth/login') ||
    appPath.startsWith('/api/auth/passkey/login') ||
    appPath.startsWith('/api/auth/refresh') ||
    appPath.startsWith('/api/auth/logout') ||
    appPath.startsWith('/api/setup/')
  );
}

function isUploadRequest(url: string, options: RequestInit): boolean {
  if (options.body instanceof FormData) return true;
  const appPath = stripBasePath(url).split('?')[0];
  return appPath.endsWith('/upload') || appPath.endsWith('/chunk');
}

/**
 * Deduplicated silent refresh using the HttpOnly rotating refresh cookie (/api/auth/refresh).
 * Concurrent 401 responses share a single in-flight refresh so token rotation never races.
 */
export async function refreshSession(forceForUpload = false): Promise<boolean> {
  // Never let background polling silently extend an already-idle session
  if (!forceForUpload && shouldBlockRefreshForIdle()) {
    return false;
  }
  if (inFlightRefresh) {
    return inFlightRefresh;
  }
  inFlightRefresh = (async () => {
    try {
      const headers: Record<string, string> = {
        'Accept-Language': getLocale(),
        'X-Requested-With': 'WebOps',
      };
      const bp = getBasePath();
      if (bp) headers['X-WebOps-Base-Path'] = bp;
      const res = await fetch(withBasePath('/api/auth/refresh'), {
        method: 'POST',
        credentials: 'same-origin',
        headers,
      });
      if (res.ok) {
        markSessionRefreshed();
      }
      return res.ok;
    } catch {
      return false;
    } finally {
      inFlightRefresh = null;
    }
  })();
  return inFlightRefresh;
}

/**
 * Proactively refreshes the Access Token before large file uploads or chunk PUTs
 * so Go's authMiddleware never closes the socket early with 401 + TCP RST (ERR_CONNECTION_RESET).
 */
export async function ensureFreshSessionForUpload(force = false): Promise<void> {
  recordActiveUploadProgress();
  if (force || isSessionRefreshDueForUpload()) {
    await refreshSession(true);
  }
}

/**
 * Authenticated fetch wrapper using HttpOnly cookies + CSRF custom header + transparent 401 silent refresh.
 */
export async function fetchWithAuth(
  url: string,
  options: RequestInit = {},
  extra: { redirectOnUnauthorized?: boolean } = {}
): Promise<Response> {
  const locale = getLocale();
  const targetUrl = withBasePath(url);
  const bp = getBasePath();
  const uploadReq = isUploadRequest(url, options);
  if (uploadReq && !isNoRefreshPath(url)) {
    await ensureFreshSessionForUpload(false);
  }

  const buildHeaders = () => {
    const h = new Headers(options.headers || {});
    h.set('Accept-Language', locale);
    h.set('X-Requested-With', 'WebOps');
    if (bp) h.set('X-WebOps-Base-Path', bp);
    return h;
  };

  let res = await fetch(targetUrl, {
    ...options,
    credentials: 'same-origin',
    headers: buildHeaders(),
  });

  if (res.status === 401 && !isNoRefreshPath(url)) {
    const refreshed = await refreshSession(uploadReq);
    if (refreshed) {
      res = await fetch(targetUrl, {
        ...options,
        credentials: 'same-origin',
        headers: buildHeaders(),
      });
    }
  }

  if (res.status === 401 && extra.redirectOnUnauthorized !== false && !isNoRefreshPath(url)) {
    const curAppPath = stripBasePath(window.location.pathname);
    if (!curAppPath.startsWith('/login') && !curAppPath.startsWith('/setup')) {
      window.location.href = withBasePath('/login');
    }
  }
  return res;
}

export async function requestOneTimeTicket(path: string): Promise<string> {
  // Always send the app-relative path (e.g. /api/ws/...) so backend ticket verification matches after proxy prefix strip
  const appPath = stripBasePath(path);
  const res = await apiRequest<{ ticket: string; expiresIn: number }>('/api/auth/ticket', {
    method: 'POST',
    body: JSON.stringify({ path: appPath }),
  });
  return res.ticket;
}

export async function buildWsUrl(path: string): Promise<string> {
  const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
  const ticket = await requestOneTimeTicket(path);
  const fullPath = withBasePath(path);
  const sep = fullPath.includes('?') ? '&' : '?';
  return `${proto}//${window.location.host}${fullPath}${sep}ticket=${encodeURIComponent(ticket)}`;
}

export async function buildDownloadUrl(path: string): Promise<string> {
  const ticket = await requestOneTimeTicket(path);
  const fullPath = withBasePath(path);
  const sep = fullPath.includes('?') ? '&' : '?';
  return `${fullPath}${sep}ticket=${encodeURIComponent(ticket)}`;
}

export async function apiRequest<T = any>(
  url: string,
  options: RequestInit = {},
  extra: { redirectOnUnauthorized?: boolean } = {}
): Promise<T> {
  const locale = getLocale();
  const headers = new Headers(options.headers || {});
  if (!(options.body instanceof FormData) && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }

  const res = await fetchWithAuth(url, { ...options, headers }, extra);

  const text = await res.text();
  let data: any = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    data = text;
  }

  if (res.status === 401) {
    const serverMsg =
      data && typeof data === 'object' && typeof data.error === 'string' && data.error.trim()
        ? data.error.trim()
        : '';
    // For login / 2FA / Passkey endpoints, always surface the real server error (e.g. wrong password)
    // instead of misleadingly showing "Session expired".
    const msg =
      (isNoRefreshPath(url) && serverMsg) ||
      serverMsg ||
      (locale === 'en' ? 'Session expired, please sign in again' : '登录已过期，请重新登录');
    const err = new Error(msg) as Error & { status?: number; data?: any };
    err.status = 401;
    err.data = data;
    throw err;
  }

  if (!res.ok) {
    const msg =
      (data && typeof data === 'object' && data.error) ||
      (locale === 'en' ? `Request failed (${res.status})` : `请求失败 (${res.status})`);
    const err = new Error(msg) as Error & { status?: number; data?: any };
    err.status = res.status;
    err.data = data;
    throw err;
  }
  return data as T;
}

function parseDownloadFilename(disposition: string | null, fallback: string): string {
  if (!disposition) return fallback;
  const utf8Match = disposition.match(/filename\*\s*=\s*UTF-8''([^;]+)/i);
  if (utf8Match?.[1]) {
    try {
      return decodeURIComponent(utf8Match[1].trim());
    } catch {
      // fall through
    }
  }
  const plainMatch = disposition.match(/filename\s*=\s*"([^"]+)"|filename\s*=\s*([^;]+)/i);
  const raw = plainMatch?.[1] || plainMatch?.[2];
  return raw ? raw.trim() : fallback;
}

export async function apiDownload(
  url: string,
  opts: { method?: 'GET' | 'POST'; body?: any; fallbackFilename?: string } = {}
): Promise<string> {
  const locale = getLocale();
  const headers = new Headers();
  const method = opts.method || 'GET';
  let body: BodyInit | undefined;
  if (opts.body !== undefined) {
    headers.set('Content-Type', 'application/json');
    body = JSON.stringify(opts.body);
  }

  const res = await fetchWithAuth(url, { method, headers, body });

  if (res.status === 401) {
    throw new Error(locale === 'en' ? 'Session expired, please sign in again' : '登录已过期，请重新登录');
  }

  if (!res.ok) {
    const text = await res.text();
    let errMsg = locale === 'en' ? `Download failed (${res.status})` : `下载失败 (${res.status})`;
    try {
      const parsed = JSON.parse(text);
      if (parsed?.error) errMsg = parsed.error;
    } catch {
      if (text) errMsg = text;
    }
    throw new Error(errMsg);
  }

  const filename = parseDownloadFilename(
    res.headers.get('Content-Disposition'),
    opts.fallbackFilename || 'download'
  );
  const blob = await res.blob();
  const blobUrl = URL.createObjectURL(blob);
  try {
    const a = document.createElement('a');
    a.href = blobUrl;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
  } finally {
    window.setTimeout(() => URL.revokeObjectURL(blobUrl), 10000);
  }
  return filename;
}

export const api = {
  get: <T = any>(url: string, extra?: { redirectOnUnauthorized?: boolean }) =>
    apiRequest<T>(url, { method: 'GET' }, extra),
  post: <T = any>(url: string, body?: any) =>
    apiRequest<T>(url, {
      method: 'POST',
      body: body instanceof FormData ? body : body !== undefined ? JSON.stringify(body) : undefined,
    }),
  put: <T = any>(url: string, body?: any) =>
    apiRequest<T>(url, {
      method: 'PUT',
      body: body !== undefined ? JSON.stringify(body) : undefined,
    }),
  patch: <T = any>(url: string, body?: any) =>
    apiRequest<T>(url, {
      method: 'PATCH',
      body: body !== undefined ? JSON.stringify(body) : undefined,
    }),
  del: <T = any>(url: string) => apiRequest<T>(url, { method: 'DELETE' }),
  delete: <T = any>(url: string, body?: any) =>
    apiRequest<T>(url, {
      method: 'DELETE',
      body: body !== undefined ? JSON.stringify(body) : undefined,
    }),
  download: apiDownload,
};
