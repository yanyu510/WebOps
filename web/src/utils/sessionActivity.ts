// Foreground human-interaction idle tracker for WebOps sessions.
//
// Rules:
//   - Counts ONLY genuine user input while the page is visible in the foreground
//     (document.visibilityState === 'visible'):
//       * Keyboard input (keydown, capture phase — includes typing inside xterm.js terminals)
//       * Mouse / pointer clicks (pointerdown)
//       * Mouse movement (mousemove with actual coordinate delta, throttled every 5s)
//       * Scroll wheel & touch input (wheel, touchstart)
//   - Background polling (monitor WS, Docker stats, log streams) NEVER counts as user activity.
//   - Syncs lastActivityAt across browser tabs via localStorage so activity in one foreground tab
//     keeps sibling tabs alive, while all tabs expire together when truly idle for idleTimeoutMs.

const ACTIVITY_STORAGE_KEY = 'webops_last_user_activity_at';
const IDLE_LOGOUT_BROADCAST_KEY = 'webops_idle_logout_at';
const DEFAULT_IDLE_TIMEOUT_MS = 30 * 60 * 1000; // 30 minutes
const DEFAULT_ACCESS_TTL_MS = 15 * 60 * 1000; // 15 minutes
const STORAGE_WRITE_THROTTLE_MS = 5000;

let idleTimeoutMs = DEFAULT_IDLE_TIMEOUT_MS;
let accessTtlMs = DEFAULT_ACCESS_TTL_MS;
let lastActivityAt = Date.now();
let lastStorageWriteAt = 0;
let lastSessionRefreshAt = Date.now();
let idleEnforcementActive = false;

function readStoredActivity(): number {
  try {
    const raw = Number(localStorage.getItem(ACTIVITY_STORAGE_KEY));
    if (Number.isFinite(raw) && raw > 0) return raw;
  } catch {
    // ignore storage errors
  }
  return 0;
}

function writeStoredActivity(ts: number): void {
  try {
    localStorage.setItem(ACTIVITY_STORAGE_KEY, String(ts));
  } catch {
    // ignore
  }
}

export function configureSessionTimeouts(opts: { idleTimeoutSec?: number; accessTokenTtlSec?: number }): void {
  if (opts.idleTimeoutSec && opts.idleTimeoutSec >= 60) {
    idleTimeoutMs = opts.idleTimeoutSec * 1000;
  }
  if (opts.accessTokenTtlSec && opts.accessTokenTtlSec >= 60) {
    accessTtlMs = opts.accessTokenTtlSec * 1000;
  }
}

export function getIdleTimeoutMs(): number {
  return idleTimeoutMs;
}

export function getAccessTtlMs(): number {
  return accessTtlMs;
}

export function getLastUserActivityAt(): number {
  const stored = readStoredActivity();
  if (stored > lastActivityAt) {
    lastActivityAt = stored;
  }
  return lastActivityAt;
}

export function isUserIdle(now = Date.now()): boolean {
  return now - getLastUserActivityAt() >= idleTimeoutMs;
}

export function shouldBlockRefreshForIdle(now = Date.now()): boolean {
  return idleEnforcementActive && isUserIdle(now);
}

export function resetUserActivity(): void {
  const now = Date.now();
  lastActivityAt = now;
  lastStorageWriteAt = now;
  lastSessionRefreshAt = now;
  writeStoredActivity(now);
}

export function markSessionRefreshed(): void {
  lastSessionRefreshAt = Date.now();
}

export function isSessionRefreshDueForUpload(now = Date.now()): boolean {
  // Refresh proactively if more than 50% of the access token TTL (or >= 5m) has elapsed
  // so large uploads never get hit by an early 401 TCP RST mid-stream.
  const threshold = Math.max(60 * 1000, Math.min(5 * 60 * 1000, Math.floor(accessTtlMs * 0.5)));
  return now - lastSessionRefreshAt >= threshold;
}

/**
 * Keeps an active long-running file upload alive even if the user isn't moving the mouse
 * while waiting for chunks to transmit over a slow public link.
 */
export function recordActiveUploadProgress(): void {
  const now = Date.now();
  lastActivityAt = now;
  if (now - lastStorageWriteAt >= STORAGE_WRITE_THROTTLE_MS) {
    lastStorageWriteAt = now;
    writeStoredActivity(now);
  }
}

export function broadcastIdleLogout(): void {
  try {
    localStorage.setItem(IDLE_LOGOUT_BROADCAST_KEY, String(Date.now()));
  } catch {
    // ignore
  }
}

/**
 * Records genuine user interaction ONLY when the page is currently visible in the foreground.
 */
export function recordForegroundActivity(forceStorage = false): void {
  if (typeof document !== 'undefined' && document.visibilityState !== 'visible') {
    return;
  }
  const now = Date.now();
  // Do not revive an already-expired idle session via a stray event before logout triggers
  if (now - getLastUserActivityAt() >= idleTimeoutMs) {
    return;
  }
  lastActivityAt = now;
  if (forceStorage || now - lastStorageWriteAt >= STORAGE_WRITE_THROTTLE_MS) {
    lastStorageWriteAt = now;
    writeStoredActivity(now);
  }
}

export interface ActivityMonitorOptions {
  onIdleTimeout: () => void;
  onSilentKeepalive: () => Promise<boolean>;
}

/**
 * Starts monitoring foreground visibility, keyboard input, mouse clicks/movement, wheel & touch.
 * Returns a cleanup function.
 */
export function startSessionActivityMonitor(opts: ActivityMonitorOptions): () => void {
  idleEnforcementActive = true;
  let lastMouseX = -1;
  let lastMouseY = -1;
  let lastMouseHandledAt = 0;
  let idleFired = false;
  let refreshing = false;

  const triggerIdle = () => {
    if (idleFired) return;
    idleFired = true;
    broadcastIdleLogout();
    opts.onIdleTimeout();
  };

  const onDiscreteInput = () => {
    if (document.visibilityState !== 'visible') return;
    if (isUserIdle()) {
      triggerIdle();
      return;
    }
    recordForegroundActivity(false);
  };

  const onMouseMove = (ev: MouseEvent) => {
    if (document.visibilityState !== 'visible') return;
    // Ignore synthetic/zero-delta mousemove events
    if (ev.clientX === lastMouseX && ev.clientY === lastMouseY) return;
    lastMouseX = ev.clientX;
    lastMouseY = ev.clientY;
    const now = Date.now();
    if (now - lastMouseHandledAt < STORAGE_WRITE_THROTTLE_MS) return;
    lastMouseHandledAt = now;
    if (isUserIdle(now)) {
      triggerIdle();
      return;
    }
    recordForegroundActivity(false);
  };

  const onVisibilityChange = () => {
    if (document.visibilityState === 'visible') {
      if (isUserIdle()) {
        triggerIdle();
      }
    }
  };

  const onStorage = (ev: StorageEvent) => {
    if (ev.key === ACTIVITY_STORAGE_KEY && ev.newValue) {
      const ts = Number(ev.newValue);
      if (Number.isFinite(ts) && ts > lastActivityAt) {
        lastActivityAt = ts;
      }
    } else if (ev.key === IDLE_LOGOUT_BROADCAST_KEY && ev.newValue) {
      if (!idleFired) {
        idleFired = true;
        opts.onIdleTimeout();
      }
    }
  };

  const captureOpts: AddEventListenerOptions = { capture: true, passive: true };
  window.addEventListener('keydown', onDiscreteInput, captureOpts);
  window.addEventListener('pointerdown', onDiscreteInput, captureOpts);
  window.addEventListener('wheel', onDiscreteInput, captureOpts);
  window.addEventListener('touchstart', onDiscreteInput, captureOpts);
  window.addEventListener('mousemove', onMouseMove, captureOpts);
  document.addEventListener('visibilitychange', onVisibilityChange);
  window.addEventListener('storage', onStorage);

  const checkTimer = window.setInterval(() => {
    if (idleFired) return;
    const now = Date.now();
    const lastAct = getLastUserActivityAt();
    if (now - lastAct >= idleTimeoutMs) {
      triggerIdle();
      return;
    }

    // Proactive silent keepalive for active users (e.g. continuously typing inside an SSH WebSocket
    // terminal without making REST calls): refresh access + idle refresh cookies before access expires.
    const refreshInterval = Math.max(60 * 1000, Math.floor(accessTtlMs * 0.65));
    const activeWindow = Math.min(idleTimeoutMs, Math.max(refreshInterval, 10 * 60 * 1000));
    const userWasRecentlyActive = now - lastAct < activeWindow;
    const dueForRefresh = now - lastSessionRefreshAt >= refreshInterval;

    if (userWasRecentlyActive && dueForRefresh && !refreshing) {
      refreshing = true;
      void opts
        .onSilentKeepalive()
        .then((ok) => {
          if (ok) {
            markSessionRefreshed();
          }
        })
        .finally(() => {
          refreshing = false;
        });
    }
  }, 15000);

  return () => {
    idleEnforcementActive = false;
    window.clearInterval(checkTimer);
    window.removeEventListener('keydown', onDiscreteInput, captureOpts);
    window.removeEventListener('pointerdown', onDiscreteInput, captureOpts);
    window.removeEventListener('wheel', onDiscreteInput, captureOpts);
    window.removeEventListener('touchstart', onDiscreteInput, captureOpts);
    window.removeEventListener('mousemove', onMouseMove, captureOpts);
    document.removeEventListener('visibilitychange', onVisibilityChange);
    window.removeEventListener('storage', onStorage);
  };
}
