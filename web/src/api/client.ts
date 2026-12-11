import { getLocale } from '../i18n';

const TOKEN_KEY = 'webops_token';

export function getToken(): string | null {
  return localStorage.getItem(TOKEN_KEY);
}

export function setToken(token: string | null) {
  if (token) {
    localStorage.setItem(TOKEN_KEY, token);
  } else {
    localStorage.removeItem(TOKEN_KEY);
  }
}

export async function requestOneTimeTicket(path: string): Promise<string> {
  const res = await apiRequest<{ ticket: string; expiresIn: number }>('/api/auth/ticket', {
    method: 'POST',
    body: JSON.stringify({ path }),
  });
  return res.ticket;
}

export async function buildWsUrl(path: string): Promise<string> {
  const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
  const ticket = await requestOneTimeTicket(path);
  const sep = path.includes('?') ? '&' : '?';
  return `${proto}//${window.location.host}${path}${sep}ticket=${encodeURIComponent(ticket)}`;
}

export async function buildDownloadUrl(path: string): Promise<string> {
  const ticket = await requestOneTimeTicket(path);
  const sep = path.includes('?') ? '&' : '?';
  return `${path}${sep}ticket=${encodeURIComponent(ticket)}`;
}

export async function apiRequest<T = any>(
  url: string,
  options: RequestInit = {}
): Promise<T> {
  const token = getToken();
  const locale = getLocale();
  const headers = new Headers(options.headers || {});
  headers.set('Accept-Language', locale);
  if (token) {
    headers.set('Authorization', `Bearer ${token}`);
  }
  if (!(options.body instanceof FormData) && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }

  const res = await fetch(url, {
    ...options,
    headers,
  });

  if (res.status === 401) {
    setToken(null);
    if (!window.location.pathname.startsWith('/login') && !window.location.pathname.startsWith('/setup')) {
      window.location.href = '/login';
    }
    throw new Error(locale === 'en' ? 'Session expired, please sign in again' : '登录已过期，请重新登录');
  }

  const text = await res.text();
  let data: any = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    data = text;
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
  const token = getToken();
  const locale = getLocale();
  const headers = new Headers();
  headers.set('Accept-Language', locale);
  if (token) {
    headers.set('Authorization', `Bearer ${token}`);
  }
  const method = opts.method || 'GET';
  let body: BodyInit | undefined;
  if (opts.body !== undefined) {
    headers.set('Content-Type', 'application/json');
    body = JSON.stringify(opts.body);
  }

  const res = await fetch(url, { method, headers, body });

  if (res.status === 401) {
    setToken(null);
    if (!window.location.pathname.startsWith('/login') && !window.location.pathname.startsWith('/setup')) {
      window.location.href = '/login';
    }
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
  get: <T = any>(url: string) => apiRequest<T>(url, { method: 'GET' }),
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
