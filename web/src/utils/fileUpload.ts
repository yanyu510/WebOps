/**
 * Shared utilities for file & recursive folder uploads (both folder-picker inputs and drag-and-drop).
 * Preserves relative directory paths across SFTP single-host uploads and chunked resumable multi-host transfers.
 */

const REL_PATH_SYMBOL = '__webopsRelPath';
const FILE_ENTRY_SYMBOL = '__webopsFileEntry';

type FileWithRelPath = File & {
  [REL_PATH_SYMBOL]?: string;
  [FILE_ENTRY_SYMBOL]?: WebkitFileSystemEntry;
  webkitRelativePath?: string;
};

function attachFileEntry(file: File, entry: WebkitFileSystemEntry): File {
  try {
    Object.defineProperty(file, FILE_ENTRY_SYMBOL, {
      value: entry,
      configurable: true,
      enumerable: false,
      writable: true,
    });
  } catch {
    (file as FileWithRelPath)[FILE_ENTRY_SYMBOL] = entry;
  }
  return file;
}

/**
 * Re-acquire a fresh File snapshot from its underlying FileSystemFileEntry (drag-and-drop).
 * Useful when the OS / Finder / build tool updates mtime metadata mid-upload so the previous File handle
 * becomes unreadable in Chromium.
 */
export async function refreshFileHandle(file: File): Promise<File | null> {
  const entry = (file as FileWithRelPath)[FILE_ENTRY_SYMBOL];
  if (!entry || !entry.isFile || !entry.file) return null;
  const relPath = getFileRelativePath(file);
  return new Promise((resolve) => {
    entry.file!(
      (fresh) => {
        attachRelativePath(fresh, relPath);
        attachFileEntry(fresh, entry);
        resolve(fresh);
      },
      () => resolve(null)
    );
  });
}

/**
 * Attach a normalized relative path (e.g. "my-folder/sub/app.yaml") onto a native File object.
 */
export function attachRelativePath(file: File, relPath: string): File {
  const clean = normalizeRelPath(relPath) || file.name;
  try {
    Object.defineProperty(file, REL_PATH_SYMBOL, {
      value: clean,
      configurable: true,
      enumerable: false,
      writable: true,
    });
  } catch {
    (file as FileWithRelPath)[REL_PATH_SYMBOL] = clean;
  }
  return file;
}

/**
 * Read the normalized relative path of a File (from drag-and-drop folder traversal,
 * `<input webkitdirectory />`, or plain `file.name`).
 */
export function getFileRelativePath(file: File): string {
  const f = file as FileWithRelPath;
  const raw = f[REL_PATH_SYMBOL] || f.webkitRelativePath || file.name;
  return normalizeRelPath(raw) || file.name;
}

function normalizeRelPath(raw: string): string {
  if (!raw) return '';
  const parts = raw
    .replace(/\\/g, '/')
    .split('/')
    .map((s) => s.trim())
    .filter((s) => s !== '' && s !== '.' && s !== '..');
  return parts.join('/');
}

/**
 * Probe picked/dropped files in parallel and filter out unreadable entries
 * (e.g. broken/dangling symlinks in Python `.venv` or transient `__pycache__` temp files
 * that vanish mid-upload and otherwise cause browser `NotFoundError` / `ERR_FILE_NOT_FOUND`).
 */
export async function filterReadableFiles(
  files: File[],
  concurrency = 16
): Promise<{ readable: File[]; skipped: string[] }> {
  const results: Array<{ ok: boolean; file: File; path: string }> = new Array(files.length);
  let cursor = 0;

  const worker = async () => {
    while (true) {
      const idx = cursor++;
      if (idx >= files.length) return;
      const f = files[idx];
      const rel = getFileRelativePath(f);
      try {
        // Probing the first byte verifies the backing OS entry actually exists and is readable.
        await f.slice(0, Math.min(1, f.size)).arrayBuffer();
        results[idx] = { ok: true, file: f, path: rel };
      } catch {
        results[idx] = { ok: false, file: f, path: rel };
      }
    }
  };

  const workers = Array.from({ length: Math.min(concurrency, Math.max(1, files.length)) }, () => worker());
  await Promise.all(workers);

  const readable: File[] = [];
  const skipped: string[] = [];
  for (const r of results) {
    if (r?.ok) readable.push(r.file);
    else if (r) skipped.push(r.path);
  }
  return { readable, skipped };
}

/**
 * Build FormData for POST /api/files/:hostId/upload with parallel `relativePaths` entries
 * so the Go backend creates nested subdirectories cleanly.
 */
export function buildUploadFormData(files: File[], targetDir: string): FormData {
  const fd = new FormData();
  fd.append('path', targetDir || '~');
  for (const f of files) {
    fd.append('files', f);
    fd.append('relativePaths', getFileRelativePath(f));
  }
  return fd;
}

/**
 * Props spread helper for `<input type="file" {...FOLDER_INPUT_ATTRS} />` that avoids TS JSX complaints.
 */
export const FOLDER_INPUT_ATTRS = {
  webkitdirectory: '',
  directory: '',
} as unknown as React.InputHTMLAttributes<HTMLInputElement>;

// Minimal typings for browser FileSystemEntry API (supported in Chrome, Edge, Safari, Firefox)
interface WebkitFileSystemEntry {
  isFile: boolean;
  isDirectory: boolean;
  name: string;
  fullPath: string;
  file?: (success: (file: File) => void, error?: (err: unknown) => void) => void;
  createReader?: () => {
    readEntries: (
      success: (entries: WebkitFileSystemEntry[]) => void,
      error?: (err: unknown) => void
    ) => void;
  };
}

function readAllDirectoryEntries(entry: WebkitFileSystemEntry): Promise<WebkitFileSystemEntry[]> {
  return new Promise((resolve) => {
    if (!entry.createReader) {
      resolve([]);
      return;
    }
    const reader = entry.createReader();
    const collected: WebkitFileSystemEntry[] = [];
    const readNext = () => {
      reader.readEntries(
        (batch) => {
          if (!batch || batch.length === 0) {
            resolve(collected);
          } else {
            collected.push(...batch);
            readNext();
          }
        },
        () => resolve(collected)
      );
    };
    readNext();
  });
}

async function traverseEntry(entry: WebkitFileSystemEntry, prefix = ''): Promise<File[]> {
  if (entry.isFile && entry.file) {
    return new Promise((resolve) => {
      entry.file!(
        (file) => {
          const full = (entry.fullPath || (prefix ? `${prefix}/${entry.name}` : entry.name)).replace(
            /^\/+/,
            ''
          );
          attachRelativePath(file, full || file.name);
          attachFileEntry(file, entry);
          resolve([file]);
        },
        () => resolve([])
      );
    });
  }
  if (entry.isDirectory) {
    const dirPrefix = (entry.fullPath || (prefix ? `${prefix}/${entry.name}` : entry.name)).replace(
      /^\/+/,
      ''
    );
    const children = await readAllDirectoryEntries(entry);
    const results: File[] = [];
    for (const child of children) {
      const sub = await traverseEntry(child, dirPrefix);
      results.push(...sub);
    }
    return results;
  }
  return [];
}

/**
 * Extract all files from a DragEvent's DataTransfer, recursively traversing any dropped folders
 * while preserving each file's relative path inside the dropped folder(s).
 * IMPORTANT: Must be invoked synchronously inside the `onDrop` event handler before the event ends,
 * because `dataTransfer.items` is cleared after the handler returns.
 */
export async function extractDroppedFiles(dataTransfer: DataTransfer | null): Promise<File[]> {
  if (!dataTransfer) return [];

  // Snapshot entries synchronously before any `await`!
  const entries: WebkitFileSystemEntry[] = [];
  const items = dataTransfer.items;
  if (items && items.length > 0) {
    for (let i = 0; i < items.length; i++) {
      const item = items[i] as DataTransferItem & {
        webkitGetAsEntry?: () => WebkitFileSystemEntry | null;
      };
      if (item.kind !== 'file') continue;
      const entry = item.webkitGetAsEntry?.();
      if (entry) {
        entries.push(entry);
      }
    }
  }

  if (entries.length > 0) {
    const all: File[] = [];
    for (const entry of entries) {
      const files = await traverseEntry(entry);
      all.push(...files);
    }
    if (all.length > 0) {
      return all;
    }
  }

  // Fallback for browsers without webkitGetAsEntry
  return Array.from(dataTransfer.files || []).map((f) =>
    attachRelativePath(f, getFileRelativePath(f))
  );
}
