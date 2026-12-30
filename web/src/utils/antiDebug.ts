/// <reference types="vite/client" />
/**
 * Production runtime anti-debugging guard.
 * 100% CSP-compliant (`script-src 'self'`, zero `eval` / `new Function` / inline scripts).
 * Automatically inactive in `vite dev` and can be bypassed at build time via `VITE_DISABLE_ANTIDEBUG=1`.
 */

const OVERLAY_ATTR = 'data-wo-guard';

function isEditableOrTerminal(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false;
  if (target.isContentEditable) return true;
  const tag = target.tagName;
  if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT') return true;
  if (target.closest('.xterm, [contenteditable="true"], [data-allow-contextmenu]')) {
    return true;
  }
  return false;
}

function showOverlay(): void {
  if (typeof document === 'undefined' || !document.body) return;
  if (document.querySelector(`[${OVERLAY_ATTR}]`)) return;
  const el = document.createElement('div');
  el.setAttribute(OVERLAY_ATTR, '1');
  el.style.cssText = [
    'position:fixed',
    'inset:0',
    'z-index:2147483647',
    'display:flex',
    'flex-direction:column',
    'align-items:center',
    'justify-content:center',
    'gap:10px',
    'background:rgba(9,12,18,0.96)',
    'backdrop-filter:blur(12px)',
    'color:#e2e8f0',
    'font-family:system-ui,-apple-system,sans-serif',
    'text-align:center',
    'padding:24px',
    'user-select:none',
  ].join(';');

  const title = document.createElement('div');
  title.style.cssText = 'font-size:18px;font-weight:600;letter-spacing:0.02em;color:#f8fafc';
  title.textContent = '检测到调试工具 / Debugger Detected';

  const desc = document.createElement('div');
  desc.style.cssText = 'font-size:13px;color:#94a3b8;max-width:420px;line-height:1.6';
  desc.textContent = '当前环境已启用前端防调试保护，请关闭浏览器开发者工具后自动恢复访问。';

  el.appendChild(title);
  el.appendChild(desc);
  document.body.appendChild(el);
}

function hideOverlay(): void {
  if (typeof document === 'undefined') return;
  const existing = document.querySelector(`[${OVERLAY_ATTR}]`);
  if (existing) existing.remove();
}

function silenceConsole(): void {
  if (typeof console === 'undefined') return;
  const noop = () => {};
  const methods: string[] = [
    'log',
    'info',
    'debug',
    'warn',
    'table',
    'dir',
    'dirxml',
    'trace',
    'group',
    'groupCollapsed',
    'profile',
    'profileEnd',
  ];
  try {
    if (typeof console.clear === 'function') {
      console.clear();
    }
  } catch {
    // ignore
  }
  for (const m of methods) {
    try {
      Object.defineProperty(console, m, {
        value: noop,
        configurable: false,
        writable: false,
      });
    } catch {
      try {
        (console as unknown as Record<string, unknown>)[m] = noop;
      } catch {
        // ignore
      }
    }
  }
}

function runDebuggerProbe(): number {
  const start = performance.now();
  // CSP-safe literal debugger statement (no eval / new Function).
  // No-op (< 1ms) when DevTools is closed; pauses execution when DevTools is open.
  // eslint-disable-next-line no-debugger
  debugger;
  return performance.now() - start;
}

let initialized = false;

export function initAntiDebug(): void {
  if (initialized) return;
  if (!import.meta.env.PROD) return;
  if (import.meta.env.VITE_DISABLE_ANTIDEBUG === '1') return;
  if (typeof window === 'undefined') return;
  initialized = true;

  silenceConsole();

  // 1. Block DevTools & View-Source hotkeys without interfering with terminal/editor shortcuts
  window.addEventListener(
    'keydown',
    (e: KeyboardEvent) => {
      const key = e.key ? e.key.toUpperCase() : '';
      const ctrlOrMeta = e.ctrlKey || e.metaKey;

      // F12
      if (e.key === 'F12' || e.keyCode === 123) {
        e.preventDefault();
        e.stopPropagation();
        return;
      }

      // Ctrl+Shift+I / Cmd+Option+I (DevTools), Ctrl+Shift+J / Cmd+Option+J (Console)
      if (ctrlOrMeta && (e.shiftKey || e.altKey) && (key === 'I' || key === 'J')) {
        e.preventDefault();
        e.stopPropagation();
        return;
      }

      // Ctrl+Shift+C / Cmd+Option+C (Element Inspector) — allow inside xterm for Linux terminal copy
      if (ctrlOrMeta && (e.shiftKey || e.altKey) && key === 'C' && !isEditableOrTerminal(e.target)) {
        e.preventDefault();
        e.stopPropagation();
        return;
      }

      // Ctrl+U / Cmd+Option+U (View Source)
      if (ctrlOrMeta && key === 'U' && !isEditableOrTerminal(e.target)) {
        e.preventDefault();
        e.stopPropagation();
      }
    },
    true
  );

  // 2. Disable context menu on non-editable UI surfaces (preserve copy/paste inside inputs & terminal)
  window.addEventListener(
    'contextmenu',
    (e: MouseEvent) => {
      if (isEditableOrTerminal(e.target)) return;
      e.preventDefault();
    },
    true
  );

  // 3. Periodic CSP-safe debugger trap & timing probe
  let cleanStreak = 0;
  let blocked = false;
  const tick = () => {
    if (document.visibilityState !== 'visible') {
      return;
    }
    const elapsed = runDebuggerProbe();
    if (elapsed > 120) {
      cleanStreak = 0;
      if (!blocked) {
        blocked = true;
        showOverlay();
      }
    } else if (blocked) {
      cleanStreak += 1;
      if (cleanStreak >= 2) {
        blocked = false;
        hideOverlay();
      }
    }
  };

  // Start shortly after initial mount so first paint is never delayed
  window.setTimeout(() => {
    tick();
    window.setInterval(tick, 1200);
  }, 1500);
}
