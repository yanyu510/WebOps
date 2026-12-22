function pad2(n: number): string {
  return String(n).padStart(2, '0');
}

function timestampSuffix(): string {
  const d = new Date();
  return `${d.getFullYear()}${pad2(d.getMonth() + 1)}${pad2(d.getDate())}_${pad2(d.getHours())}${pad2(d.getMinutes())}${pad2(d.getSeconds())}`;
}

function sanitizeFileBase(name: string, fallback: string): string {
  const cleaned = (name || '')
    .trim()
    .replace(/[^a-zA-Z0-9._-]+/g, '_')
    .replace(/^_+|_+$/g, '');
  return cleaned || fallback;
}

export function downloadTextFile(content: string, filename: string, mimeType: string): void {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function escapeCSVCell(val: unknown): string {
  if (val === null || val === undefined) return '';
  const s = typeof val === 'object' ? JSON.stringify(val) : String(val);
  if (/[",\r\n]/.test(s)) {
    return `"${s.replace(/"/g, '""')}"`;
  }
  return s;
}

export function buildCSVContent(columns: string[], rows: unknown[][]): string {
  const lines: string[] = [];
  lines.push(columns.map(escapeCSVCell).join(','));
  for (const row of rows) {
    const cells: string[] = [];
    for (let i = 0; i < columns.length; i++) {
      cells.push(escapeCSVCell(i < row.length ? row[i] : ''));
    }
    lines.push(cells.join(','));
  }
  // UTF-8 BOM ensures Excel opens CJK characters cleanly without mojibake
  return '\ufeff' + lines.join('\r\n') + '\r\n';
}

export function exportRowsToCSV(columns: string[], rows: unknown[][], filenameBase: string): string {
  const fname = `${sanitizeFileBase(filenameBase, 'export')}_${timestampSuffix()}.csv`;
  downloadTextFile(buildCSVContent(columns, rows), fname, 'text/csv;charset=utf-8;');
  return fname;
}

function quoteSQLIdent(engine: string, ident: string): string {
  const parts = ident.split('.');
  if (engine === 'postgres' || engine === 'sqlite') {
    return parts.map((p) => `"${p.replace(/"/g, '""')}"`).join('.');
  }
  return parts.map((p) => `\`${p.replace(/`/g, '``')}\``).join('.');
}

function isStrictNumericString(s: string): boolean {
  if (!s) return false;
  if (s.length > 1 && s[0] === '0' && s[1] !== '.') return false;
  if (s.length > 2 && s.startsWith('-0') && s[2] !== '.') return false;
  return /^-?\d+(?:\.\d+)?$/.test(s);
}

function formatSQLInsertLiteral(engine: string, val: unknown): string {
  if (val === null || val === undefined) return 'NULL';
  if (typeof val === 'boolean') return val ? 'TRUE' : 'FALSE';
  if (typeof val === 'number' && Number.isFinite(val)) return String(val);
  const s = typeof val === 'object' ? JSON.stringify(val) : String(val);
  if (isStrictNumericString(s)) return s;
  const eng = (engine || '').toLowerCase().trim();
  if (eng === 'mysql' || eng === 'starrocks' || eng === 'clickhouse') {
    return `'${s.replace(/\0/g, '').replace(/\\/g, '\\\\').replace(/'/g, "''")}'`;
  }
  return `'${s.replace(/'/g, "''")}'`;
}

export function buildSQLInsertContent(
  columns: string[],
  rows: unknown[][],
  engine: string,
  tableName: string
): string {
  const tbl = quoteSQLIdent(engine, (tableName || 'exported_table').trim());
  const colList = columns.map((c) => quoteSQLIdent(engine, c)).join(', ');
  const lines: string[] = [];
  for (const row of rows) {
    const vals: string[] = [];
    for (let i = 0; i < columns.length; i++) {
      vals.push(formatSQLInsertLiteral(engine, i < row.length ? row[i] : null));
    }
    lines.push(`INSERT INTO ${tbl} (${colList}) VALUES (${vals.join(', ')});`);
  }
  return lines.join('\n') + (lines.length > 0 ? '\n' : '');
}

export function exportRowsToSQL(
  columns: string[],
  rows: unknown[][],
  engine: string,
  tableName: string,
  filenameBase: string
): string {
  const fname = `${sanitizeFileBase(filenameBase || tableName, 'export')}_${timestampSuffix()}.sql`;
  downloadTextFile(buildSQLInsertContent(columns, rows, engine, tableName), fname, 'application/sql;charset=utf-8;');
  return fname;
}
