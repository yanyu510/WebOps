import type { Terminal as XTerm } from '@xterm/xterm';

const PASSWORD_PROMPT_RE = /(password|passphrase|pin|密码|口令)\s*(for\s+[^\s:]+)?\s*[:：]\s*$/i;

// Common shell prompts:
// - root@node-1:~# cmd
// - [ubuntu@gpu-01 /tmp]$ cmd
// - (venv) user@host:~/app$ cmd
// - bash-5.2# cmd / sh-5.1$ cmd / # cmd / $ cmd / ❯ cmd
const SHELL_PROMPT_RE = /^(?:[^\n]*?(?:\]\s*[$#%❯>]|[@:][^\n]*?[$#%❯>]|(?:bash|sh|zsh|ash|fish)[^\n]*?[$#%❯>])|\s*[$#%❯>])\s+/;

function readLogicalCursorLine(term: XTerm): string {
  const buf = term.buffer.active;
  const cursorRow = buf.baseY + buf.cursorY;
  let startRow = cursorRow;
  while (startRow > 0) {
    const cur = buf.getLine(startRow);
    if (!cur || !cur.isWrapped) break;
    startRow--;
  }
  let full = '';
  for (let r = startRow; r <= cursorRow; r++) {
    const line = buf.getLine(r);
    if (line) {
      full += line.translateToString(true);
    }
  }
  return full.trimEnd();
}

function extractCommandFromScreenLine(screenLine: string): string {
  const trimmed = screenLine.trim();
  if (!trimmed) return '';
  if (PASSWORD_PROMPT_RE.test(trimmed)) return '';
  const stripped = screenLine.replace(SHELL_PROMPT_RE, '').trim();
  // If regex didn't match any prompt prefix, fall back carefully
  if (stripped === screenLine.trim()) {
    // Handle continuation prompt like "> "
    if (trimmed.startsWith('> ')) {
      return trimmed.slice(2).trim();
    }
    return trimmed;
  }
  return stripped;
}

export class TerminalCommandRecorder {
  private commands: string[] = [];
  private lineBuf = '';
  private usedSpecial = false;

  reset() {
    this.commands = [];
    this.lineBuf = '';
    this.usedSpecial = false;
  }

  getCommands(): string[] {
    return [...this.commands];
  }

  getCount(): number {
    return this.commands.length;
  }

  getScript(): string {
    return this.commands.join('\n');
  }

  /**
   * Feed input and return any newly committed commands while clearing the internal list
   * (useful for always-on O(1) command history tracking).
   */
  feedAndDrain(data: string, term: XTerm | null): string[] {
    const added = this.feedInput(data, term);
    if (!added || this.commands.length === 0) return [];
    const out = [...this.commands];
    this.commands = [];
    return out;
  }

  /**
   * Feed raw data sent to the PTY (from keyboard, paste, or quick command).
   * Returns true if a new command was committed.
   */
  feedInput(data: string, term: XTerm | null): boolean {
    if (!data) return false;
    // Ignore full-screen interactive apps (vim, nano, htop, less, tmux)
    if (term && term.buffer.active.type === 'alternate') {
      return false;
    }

    // Strip bracketed paste wrappers if present
    const cleaned = data.replace(/\x1b\[200~/g, '').replace(/\x1b\[201~/g, '');

    // Multi-line paste or quick-command string containing newlines
    if (cleaned.length > 1 && (cleaned.includes('\r') || cleaned.includes('\n'))) {
      const normalized = cleaned.replace(/\r\n/g, '\n').replace(/\r/g, '\n');
      const parts = normalized.split('\n');
      let added = false;
      for (let i = 0; i < parts.length; i++) {
        const seg = parts[i];
        const isLast = i === parts.length - 1;
        if (!isLast) {
          const full = (this.lineBuf + seg).trim();
          this.lineBuf = '';
          this.usedSpecial = false;
          if (full && !this.isOnPasswordPrompt(term)) {
            this.commands.push(full);
            added = true;
          }
        } else {
          // Trailing text without newline remains in current line buffer
          this.lineBuf += seg;
        }
      }
      return added;
    }

    // Escape sequences (arrow keys, home/end, delete, etc.)
    if (cleaned.startsWith('\x1b')) {
      this.usedSpecial = true;
      return false;
    }

    let added = false;
    for (let i = 0; i < cleaned.length; i++) {
      const ch = cleaned[i];
      const code = ch.charCodeAt(0);

      if (ch === '\r' || ch === '\n') {
        if (this.commitCurrentLine(term)) {
          added = true;
        }
      } else if (code === 0x03 || code === 0x04) {
        // Ctrl+C or Ctrl+D aborts current line
        this.lineBuf = '';
        this.usedSpecial = false;
      } else if (code === 0x15) {
        // Ctrl+U clears line
        this.lineBuf = '';
        this.usedSpecial = false;
      } else if (code === 0x17) {
        // Ctrl+W deletes previous word
        this.lineBuf = this.lineBuf.replace(/\S+\s*$/, '');
      } else if (code === 0x7f || code === 0x08) {
        // Backspace
        if (this.lineBuf.length > 0) {
          this.lineBuf = this.lineBuf.slice(0, -1);
        } else {
          this.usedSpecial = true;
        }
      } else if (ch === '\t') {
        // Tab completion -> rely on terminal screen buffer on Enter
        this.usedSpecial = true;
      } else if (code >= 0x20) {
        this.lineBuf += ch;
      }
    }
    return added;
  }

  private isOnPasswordPrompt(term: XTerm | null): boolean {
    if (!term) return false;
    const screenLine = readLogicalCursorLine(term);
    return PASSWORD_PROMPT_RE.test(screenLine.trim());
  }

  private commitCurrentLine(term: XTerm | null): boolean {
    if (this.isOnPasswordPrompt(term)) {
      this.lineBuf = '';
      this.usedSpecial = false;
      return false;
    }

    let cmd = '';
    if (this.usedSpecial && term) {
      const screenLine = readLogicalCursorLine(term);
      cmd = extractCommandFromScreenLine(screenLine);
    } else {
      cmd = this.lineBuf.trim();
      // Fallback: if user pressed Enter after up-arrow/history without triggering special flag
      if (!cmd && term) {
        const screenLine = readLogicalCursorLine(term);
        const extracted = extractCommandFromScreenLine(screenLine);
        if (extracted) cmd = extracted;
      }
    }

    this.lineBuf = '';
    this.usedSpecial = false;

    if (!cmd) return false;
    this.commands.push(cmd);
    return true;
  }
}
