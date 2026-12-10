import type { Terminal as XTerm } from '@xterm/xterm';

/**
 * Normalize a POSIX path transition from `base` (either '/', '/abs/...', '~', or '~/...')
 * to `target` (empty, '~', '~/...', '/...', or relative with '.' / '..').
 */
export function resolvePosixCwd(base: string, rawTarget: string): string {
  let target = rawTarget.trim();
  // Strip matching outer quotes
  if (
    (target.startsWith("'") && target.endsWith("'") && target.length >= 2) ||
    (target.startsWith('"') && target.endsWith('"') && target.length >= 2)
  ) {
    target = target.slice(1, -1);
  }
  target = target.replace(/\\ /g, ' ').trim();

  if (!target || target === '~' || target === '$HOME' || target === '${HOME}') {
    return '~';
  }
  if (target.startsWith('$HOME/')) {
    target = '~/' + target.slice('$HOME/'.length);
  } else if (target.startsWith('${HOME}/')) {
    target = '~/' + target.slice('${HOME}/'.length);
  }

  let isHome = false;
  let stack: string[] = [];

  if (target.startsWith('/')) {
    isHome = false;
    stack = [];
  } else if (target.startsWith('~/')) {
    isHome = true;
    stack = [];
    target = target.slice(2);
  } else {
    const cleanBase = (base || '~').trim();
    if (cleanBase === '~') {
      isHome = true;
      stack = [];
    } else if (cleanBase.startsWith('~/')) {
      isHome = true;
      stack = cleanBase.slice(2).split('/').filter(Boolean);
    } else if (cleanBase.startsWith('/')) {
      isHome = false;
      stack = cleanBase.slice(1).split('/').filter(Boolean);
    } else {
      isHome = true;
      stack = [];
    }
  }

  for (const part of target.split('/')) {
    if (!part || part === '.') continue;
    if (part === '..') {
      if (stack.length > 0) {
        stack.pop();
      }
      continue;
    }
    stack.push(part);
  }

  if (isHome) {
    return stack.length === 0 ? '~' : `~/${stack.join('/')}`;
  }
  return stack.length === 0 ? '/' : `/${stack.join('/')}`;
}

/**
 * Parse a shell command line (potentially chained with `&&`, `||`, `;`)
 * and apply any `cd` transitions to (cwd, prevCwd).
 */
export function applyCommandToCwd(
  cmd: string,
  cwd: string,
  prevCwd: string
): { cwd: string; prevCwd: string; changed: boolean } {
  const segments = splitShellSegments(cmd);
  let cur = cwd || '~';
  let prev = prevCwd || cur;
  let changed = false;

  for (const rawSeg of segments) {
    const seg = rawSeg.trim();
    if (!seg) continue;
    // Match leading `cd` builtin
    if (seg === 'cd') {
      prev = cur;
      cur = '~';
      changed = true;
      continue;
    }
    if (!/^cd\s+/.test(seg)) continue;

    const args = tokenizeSimple(seg.slice(2).trim());
    let target = '';
    for (const a of args) {
      if (a === '--') continue;
      if (a === '-L' || a === '-P' || a === '-e' || a === '-@') continue;
      target = a;
      break;
    }
    if (!target) {
      prev = cur;
      cur = '~';
      changed = true;
    } else if (target === '-') {
      const tmp = cur;
      cur = prev;
      prev = tmp;
      changed = true;
    } else if (!target.includes('$') && !target.includes('`')) {
      prev = cur;
      cur = resolvePosixCwd(cur, target);
      changed = true;
    }
  }

  return { cwd: cur, prevCwd: prev, changed };
}

function splitShellSegments(input: string): string[] {
  const out: string[] = [];
  let cur = '';
  let quote: string | null = null;
  let esc = false;

  for (let i = 0; i < input.length; i++) {
    const ch = input[i];
    if (esc) {
      cur += ch;
      esc = false;
      continue;
    }
    if (ch === '\\' && quote !== "'") {
      cur += ch;
      esc = true;
      continue;
    }
    if (quote) {
      if (ch === quote) quote = null;
      cur += ch;
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      cur += ch;
      continue;
    }
    if (ch === ';') {
      out.push(cur);
      cur = '';
      continue;
    }
    if ((ch === '&' && input[i + 1] === '&') || (ch === '|' && input[i + 1] === '|')) {
      out.push(cur);
      cur = '';
      i++;
      continue;
    }
    cur += ch;
  }
  if (cur) out.push(cur);
  return out;
}

function tokenizeSimple(input: string): string[] {
  const tokens: string[] = [];
  let cur = '';
  let quote: string | null = null;
  let esc = false;

  for (let i = 0; i < input.length; i++) {
    const ch = input[i];
    if (esc) {
      cur += ch;
      esc = false;
      continue;
    }
    if (ch === '\\' && quote !== "'") {
      esc = true;
      continue;
    }
    if (quote) {
      if (ch === quote) quote = null;
      else cur += ch;
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      continue;
    }
    if (/\s/.test(ch)) {
      if (cur) {
        tokens.push(cur);
        cur = '';
      }
      continue;
    }
    cur += ch;
  }
  if (cur) tokens.push(cur);
  return tokens;
}

/**
 * Parse OSC 7 payload (`file://hostname/path/to/dir`) into a clean POSIX path.
 */
export function parseOsc7Path(data: string): string {
  const trimmed = data.trim();
  if (!trimmed) return '';
  try {
    if (trimmed.startsWith('file://')) {
      const u = new URL(trimmed);
      const decoded = decodeURIComponent(u.pathname || '');
      if (decoded.startsWith('/')) {
        return decoded.length > 1 ? decoded.replace(/\/+$/, '') : '/';
      }
    }
  } catch {
    // Fallback for non-standard hostnames in file:// URI
    const m = trimmed.match(/^file:\/\/[^/]*(\/.*)$/);
    if (m && m[1]) {
      try {
        const decoded = decodeURIComponent(m[1]);
        return decoded.length > 1 ? decoded.replace(/\/+$/, '') : '/';
      } catch {
        return m[1];
      }
    }
  }
  return '';
}

/**
 * Best-effort extraction of an explicit path (`~`, `~/...`, or `/...`) from the
 * active shell prompt lines in the xterm buffer.
 */
export function detectDirFromPrompt(term: XTerm | null): string {
  if (!term) return '';
  const buf = term.buffer.active;
  const curRow = Math.min(buf.length - 1, buf.baseY + buf.cursorY);

  // Check current line and up to 2 lines above (supports multi-line prompts)
  for (let offset = 0; offset <= 2; offset++) {
    const row = curRow - offset;
    if (row < 0) break;
    const lineObj = buf.getLine(row);
    if (!lineObj) continue;
    const raw = lineObj.translateToString(true).trim();
    if (!raw) continue;

    // 1. Standard Linux/bash/zsh prompt: user@host:/path/to/dir# or user@host:~/dir (main)$
    const colonMatch = raw.match(
      /[A-Za-z0-9._-]+@[A-Za-z0-9._-]+:(~(?:\/[^\s$#%\]>)]*)?|\/[^\s$#%\]>)]*)(?:\s+\([^)]*\))?\s*[$#%➜❯>]/
    );
    if (colonMatch && colonMatch[1]) {
      return cleanDetectedPath(colonMatch[1]);
    }

    // 2. Bracketed prompt with explicit ~ or / path: [root@host /var/log]# or [user@host ~/app]$
    const bracketMatch = raw.match(
      /\[[A-Za-z0-9._-]+@[A-Za-z0-9._-]+\s+(~(?:\/[^\s\]]*)?|\/[^\s\]]*)\]\s*[$#%➜❯>]/
    );
    if (bracketMatch && bracketMatch[1]) {
      return cleanDetectedPath(bracketMatch[1]);
    }

    // 3. Space-separated prompt (zsh/fish/starship): `~/projects/app (main) ❯` or `/opt/data #`
    const spaceMatch = raw.match(
      /(?:^|\s)(~(?:\/[^\s$#%\]>)]*)?|\/[A-Za-z0-9._/@+-][^\s$#%\]>)]*)(?:\s+(?:git:\([^)]*\)|\([^)]*\)|on\s+\S+))?\s*[$#%➜❯>]\s*$/
    );
    if (spaceMatch && spaceMatch[1]) {
      return cleanDetectedPath(spaceMatch[1]);
    }
  }
  return '';
}

function cleanDetectedPath(p: string): string {
  const s = p.trim();
  if (s === '/' || s === '~') return s;
  return s.replace(/\/+$/, '') || '/';
}
