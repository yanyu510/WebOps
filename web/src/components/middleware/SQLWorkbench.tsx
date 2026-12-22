import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Bookmark,
  Check,
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  ChevronUp,
  Clock,
  Copy,
  Database,
  Download,
  FileCode2,
  GripVertical,
  Loader2,
  PanelRight,
  Pencil,
  Play,
  Plus,
  RefreshCw,
  Save,
  Search,
  Table2,
  Trash2,
  Upload,
  X,
} from 'lucide-react';
import { api, apiDownload } from '../../api/client';
import { useI18n } from '../../i18n';
import { confirmDialog, toast } from '../../stores/feedbackStore';
import type {
  MWQueryHistory,
  MWSavedQuery,
  MiddlewareConnection,
  SQLColumnMeta,
  SQLImportResult,
  SQLQueryResult,
  SQLTableDetail,
  SQLTableInfo,
} from '../../types';
import { SQLEditor } from './SQLEditor';
import { exportRowsToCSV, exportRowsToSQL } from '../../utils/resultExport';

interface Props {
  conn: MiddlewareConnection;
  isViewer: boolean;
}

interface QueryTab {
  id: string;
  title: string;
  sql: string;
  lastExecutedSql?: string;
  sourceTable?: string;
  result: SQLQueryResult | null;
  error: string | null;
  page: number;
  pageSize: number;
}

const EDITOR_HEIGHT_KEY = 'webops_sql_editor_height';

function stripIdentQuotes(s: string): string {
  return s
    .split('.')
    .map((p) => p.trim().replace(/^[`"\[]|[`"\]]$/g, ''))
    .filter(Boolean)
    .join('.');
}

function detectSingleSourceTable(sql: string, knownTables: SQLTableInfo[], currentDB: string): string {
  // Strip SQL comments before simple single-table SELECT detection
  const cleaned = sql
    .replace(/--[^\n]*/g, ' ')
    .replace(/\/\*[\s\S]*?\*\//g, ' ')
    .trim();
  if (!/^select\b/i.test(cleaned)) return '';
  if (/\b(join|union|intersect|except|group\s+by|having|distinct)\b/i.test(cleaned)) return '';
  const m = cleaned.match(/\bfrom\s+((?:[`"\[]?[a-zA-Z0-9_$-]+[`"\]]?\.)?[`"\[]?[a-zA-Z0-9_$-]+[`"\]]?)(?:\s+(?:as\s+)?[a-zA-Z_][a-zA-Z0-9_$]*)?(?:\s*(?:where|order\s+by|limit|offset|;|$))/i);
  if (!m) return '';
  let raw = stripIdentQuotes(m[1]);
  if (!raw) return '';
  // Strip database prefix when matching MySQL/ClickHouse `db.table`
  if (currentDB && raw.toLowerCase().startsWith(currentDB.toLowerCase() + '.')) {
    const withoutDB = raw.slice(currentDB.length + 1);
    if (knownTables.some((t) => t.name.toLowerCase() === withoutDB.toLowerCase())) {
      raw = withoutDB;
    }
  }
  const exact = knownTables.find((t) => t.name === raw);
  if (exact) return exact.name;
  const ci = knownTables.find((t) => t.name.toLowerCase() === raw.toLowerCase());
  if (ci) return ci.name;
  // PostgreSQL `public.<table>` match when query writes unqualified `<table>`
  const pgMatch = knownTables.find((t) => t.name.toLowerCase() === `public.${raw.toLowerCase()}`);
  if (pgMatch) return pgMatch.name;
  return raw;
}

export const SQLWorkbench: React.FC<Props> = ({ conn, isViewer }) => {
  const { L } = useI18n();

  const [databases, setDatabases] = useState<string[]>([]);
  const [selectedDB, setSelectedDB] = useState<string>(conn.databaseName || '');
  const [loadingDBs, setLoadingDBs] = useState(false);

  const [tables, setTables] = useState<SQLTableInfo[]>([]);
  const [loadingTables, setLoadingTables] = useState(false);
  const [tableSearch, setTableSearch] = useState('');
  const [selectedTable, setSelectedTable] = useState<string>('');
  const [tableDetail, setTableDetail] = useState<SQLTableDetail | null>(null);
  const [loadingDetailTable, setLoadingDetailTable] = useState<string>('');
  const [browsingTable, setBrowsingTable] = useState<string>('');

  // Column cache per table for lightweight SQL editor highlighting & completion
  const [tableColumns, setTableColumns] = useState<Record<string, SQLColumnMeta[]>>({});
  const fetchedColsRef = useRef<Set<string>>(new Set());

  const [tabs, setTabs] = useState<QueryTab[]>([
    { id: 'tab-1', title: 'Query 1', sql: '', result: null, error: null, page: 1, pageSize: 200 },
  ]);
  const [activeTabId, setActiveTabId] = useState('tab-1');
  const [selectedSql, setSelectedSql] = useState('');
  const [running, setRunning] = useState(false);
  const [bottomTab, setBottomTab] = useState<'results' | 'structure' | 'history'>('results');
  const [resultFilter, setResultFilter] = useState('');

  // Single-row vertical column inspector ("按字列显示") & inline cell editing
  const [selectedRowIdx, setSelectedRowIdx] = useState<number | null>(null);
  const [rowViewOpen, setRowViewOpen] = useState(false);
  const [rowFieldFilter, setRowFieldFilter] = useState('');
  const [cellPreview, setCellPreview] = useState<{ col: string; value: string } | null>(null);
  const [editingCell, setEditingCell] = useState<{
    origIdx: number;
    colIdx: number;
    col: string;
    value: string;
    isNull: boolean;
  } | null>(null);
  const [savingCell, setSavingCell] = useState(false);
  const [rowEditDrafts, setRowEditDrafts] = useState<Record<string, { value: string; isNull: boolean }> | null>(null);
  const [savingRowEdit, setSavingRowEdit] = useState(false);

  // Resizable editor/results split
  const splitContainerRef = useRef<HTMLDivElement | null>(null);
  const [editorHeight, setEditorHeight] = useState<number>(() => {
    try {
      const saved = Number(localStorage.getItem(EDITOR_HEIGHT_KEY));
      if (saved >= 100 && saved <= 650) return saved;
    } catch {
      // ignore
    }
    return 200;
  });
  const [isResizing, setIsResizing] = useState(false);

  const [history, setHistory] = useState<MWQueryHistory[]>([]);
  const [savedQueries, setSavedQueries] = useState<MWSavedQuery[]>([]);
  const [saveModalOpen, setSaveModalOpen] = useState(false);
  const [saveName, setSaveName] = useState('');
  const [savingFavorite, setSavingFavorite] = useState(false);
  const [deletingSavedId, setDeletingSavedId] = useState('');
  const [clearingHistory, setClearingHistory] = useState(false);

  // Export & Import modals
  const [exportModal, setExportModal] = useState<{ open: boolean; table: string; customSql: string }>({
    open: false,
    table: '',
    customSql: '',
  });
  const [exportFormat, setExportFormat] = useState<'csv' | 'json' | 'jsonl' | 'sql'>('csv');
  const [exportWhere, setExportWhere] = useState('');
  const [exporting, setExporting] = useState(false);

  const [importModal, setImportModal] = useState<{ open: boolean; table: string }>({ open: false, table: '' });
  const [importFile, setImportFile] = useState<File | null>(null);
  const [importFormat, setImportFormat] = useState<'auto' | 'csv' | 'json' | 'jsonl' | 'sql'>('auto');
  const [importConflict, setImportConflict] = useState<'append' | 'ignore' | 'replace'>('append');
  const [importing, setImporting] = useState(false);
  const [importResult, setImportResult] = useState<SQLImportResult | null>(null);

  const activeTab = useMemo(() => tabs.find((t) => t.id === activeTabId) || tabs[0], [tabs, activeTabId]);
  const tableNames = useMemo(() => tables.map((t) => t.name), [tables]);

  const updateActiveTab = useCallback(
    (patch: Partial<QueryTab>) => {
      setTabs((prev) => prev.map((t) => (t.id === activeTabId ? { ...t, ...patch } : t)));
    },
    [activeTabId]
  );

  // Lazily prefetch table columns in background for autocomplete
  const prefetchTableColumns = useCallback(
    (names: string[]) => {
      for (const tbl of names) {
        const cacheKey = `${conn.id}:${selectedDB}:${tbl}`;
        if (!tbl || fetchedColsRef.current.has(cacheKey)) continue;
        fetchedColsRef.current.add(cacheKey);
        api
          .get<SQLTableDetail>(
            `/api/mw/sql/${conn.id}/table-detail?database=${encodeURIComponent(selectedDB)}&table=${encodeURIComponent(tbl)}`
          )
          .then((detail) => {
            if (detail?.columns) {
              setTableColumns((prev) => ({ ...prev, [tbl]: detail.columns }));
            }
          })
          .catch(() => {
            fetchedColsRef.current.delete(cacheKey);
          });
      }
    },
    [conn.id, selectedDB]
  );

  const loadDatabases = useCallback(async () => {
    setLoadingDBs(true);
    try {
      const res = await api.get<{ databases: string[] }>(`/api/mw/sql/${conn.id}/databases`);
      const list = res.databases || [];
      setDatabases(list);
      setSelectedDB((cur) => {
        if (cur && list.includes(cur)) return cur;
        if (conn.databaseName && list.includes(conn.databaseName)) return conn.databaseName;
        return list[0] || conn.databaseName || '';
      });
    } catch (err: any) {
      toast.error(err.message);
    } finally {
      setLoadingDBs(false);
    }
  }, [conn.id, conn.databaseName]);

  const loadTables = useCallback(
    async (dbName: string) => {
      if (!dbName && conn.engine !== 'sqlite') {
        setTables([]);
        return;
      }
      setLoadingTables(true);
      try {
        const res = await api.get<{ tables: SQLTableInfo[] }>(
          `/api/mw/sql/${conn.id}/tables?database=${encodeURIComponent(dbName)}`
        );
        setTables(res.tables || []);
      } catch (err: any) {
        toast.error(err.message);
      } finally {
        setLoadingTables(false);
      }
    },
    [conn.id, conn.engine]
  );

  const loadHistoryAndSaved = useCallback(async () => {
    try {
      const [h, s] = await Promise.all([
        api.get<MWQueryHistory[]>(`/api/mw/connections/${conn.id}/history?limit=60`),
        api.get<MWSavedQuery[]>(`/api/mw/connections/${conn.id}/saved-queries`),
      ]);
      setHistory(h || []);
      setSavedQueries(s || []);
    } catch {
      // ignore
    }
  }, [conn.id]);

  // Reset when switching connections
  useEffect(() => {
    setDatabases([]);
    setTables([]);
    setSelectedTable('');
    setTableDetail(null);
    setTableColumns({});
    fetchedColsRef.current.clear();
    setSelectedRowIdx(null);
    setRowViewOpen(false);
    setSelectedDB(conn.databaseName || '');
    setTabs([{ id: 'tab-1', title: 'Query 1', sql: '', result: null, error: null, page: 1, pageSize: 200 }]);
    setActiveTabId('tab-1');
    setSelectedSql('');
    void loadDatabases();
    void loadHistoryAndSaved();
  }, [conn.id, conn.databaseName, loadDatabases, loadHistoryAndSaved]);

  useEffect(() => {
    setTableColumns({});
    fetchedColsRef.current.clear();
    if (selectedDB || conn.engine === 'sqlite') {
      void loadTables(selectedDB);
    }
  }, [selectedDB, conn.engine, loadTables]);

  // Vertical split resize drag handlers
  const handleStartResize = (e: React.MouseEvent) => {
    e.preventDefault();
    const startY = e.clientY;
    const startH = editorHeight;
    const containerH = splitContainerRef.current?.clientHeight || 640;
    const maxH = Math.max(160, containerH - 180);
    setIsResizing(true);

    const onMove = (ev: MouseEvent) => {
      const next = Math.max(96, Math.min(maxH, startH + (ev.clientY - startY)));
      setEditorHeight(next);
    };
    const onUp = (ev: MouseEvent) => {
      const finalH = Math.max(96, Math.min(maxH, startH + (ev.clientY - startY)));
      setEditorHeight(finalH);
      setIsResizing(false);
      try {
        localStorage.setItem(EDITOR_HEIGHT_KEY, String(Math.round(finalH)));
      } catch {
        // ignore
      }
      window.removeEventListener('mousemove', onMove);
      window.removeEventListener('mouseup', onUp);
    };
    window.addEventListener('mousemove', onMove);
    window.addEventListener('mouseup', onUp);
  };

  const loadTableDetail = async (tableName: string) => {
    setSelectedTable(tableName);
    setBottomTab('structure');
    setLoadingDetailTable(tableName);
    try {
      const res = await api.get<SQLTableDetail>(
        `/api/mw/sql/${conn.id}/table-detail?database=${encodeURIComponent(selectedDB)}&table=${encodeURIComponent(tableName)}`
      );
      setTableDetail(res);
      if (res?.columns) {
        setTableColumns((prev) => ({ ...prev, [tableName]: res.columns }));
        fetchedColsRef.current.add(`${conn.id}:${selectedDB}:${tableName}`);
      }
    } catch (err: any) {
      toast.error(err.message);
    } finally {
      setLoadingDetailTable('');
    }
  };

  const quoteTableRef = useCallback(
    (tbl: string) => {
      if (conn.engine === 'postgres') {
        const parts = tbl.split('.');
        return parts.map((p) => `"${p.replace(/"/g, '""')}"`).join('.');
      }
      if (conn.engine === 'sqlite') return `"${tbl.replace(/"/g, '""')}"`;
      return `\`${tbl.replace(/`/g, '``')}\``;
    },
    [conn.engine]
  );

  const runQuery = async (
    sqlOverride?: string,
    pageOverride?: number,
    confirmDangerous = false,
    sourceTableOverride?: string
  ) => {
    const sqlText = (sqlOverride ?? activeTab.sql).trim();
    if (!sqlText) {
      toast.warning(L('请输入 SQL 查询语句', 'Please enter a SQL query'));
      return;
    }
    const page = pageOverride ?? 1;
    const detectedTable =
      sourceTableOverride !== undefined
        ? sourceTableOverride
        : detectSingleSourceTable(sqlText, tables, selectedDB);
    if (detectedTable) {
      prefetchTableColumns([detectedTable]);
    }
    setRunning(true);
    setBottomTab('results');
    setSelectedRowIdx(null);
    setEditingCell(null);
    setRowEditDrafts(null);
    updateActiveTab({ error: null, page, lastExecutedSql: sqlText, sourceTable: detectedTable });
    try {
      const res = await api.post<SQLQueryResult>(`/api/mw/sql/${conn.id}/query`, {
        database: selectedDB,
        sql: sqlText,
        page,
        pageSize: activeTab.pageSize,
        confirmDangerous,
      });
      updateActiveTab({ result: res, error: null, page, sourceTable: detectedTable });
      void loadHistoryAndSaved();
    } catch (err: any) {
      if (err.status === 428 && err.data?.confirmError) {
        const ok = await confirmDialog({
          title: L('高危 SQL 操作确认', 'Confirm Destructive SQL'),
          message: L(
            `检测到高危操作（${err.message}），执行后数据可能不可恢复，是否继续？`,
            `Destructive SQL detected (${err.message}). This action may be irreversible. Proceed anyway?`
          ),
          confirmText: L('确认执行', 'Execute Anyway'),
          danger: true,
        });
        if (ok) {
          await runQuery(sqlText, page, true, detectedTable);
        }
        return;
      }
      updateActiveTab({ error: err.message });
    } finally {
      setRunning(false);
      setBrowsingTable('');
    }
  };

  const handleBrowseTable = (tbl: string) => {
    setSelectedTable(tbl);
    setBrowsingTable(tbl);
    prefetchTableColumns([tbl]);
    const q = `SELECT * FROM ${quoteTableRef(tbl)} LIMIT 100;`;
    updateActiveTab({ sql: q, sourceTable: tbl });
    void runQuery(q, 1, false, tbl);
  };

  const handleAddTab = () => {
    const nextIdx = tabs.length + 1;
    const id = `tab-${Date.now()}`;
    setTabs((prev) => [...prev, { id, title: `Query ${nextIdx}`, sql: '', result: null, error: null, page: 1, pageSize: 200 }]);
    setActiveTabId(id);
    setSelectedSql('');
    setSelectedRowIdx(null);
  };

  const handleCloseTab = (id: string) => {
    if (tabs.length <= 1) return;
    const next = tabs.filter((t) => t.id !== id);
    setTabs(next);
    if (activeTabId === id) {
      setActiveTabId(next[0].id);
      setSelectedSql('');
      setSelectedRowIdx(null);
    }
  };

  const handleSaveFavorite = async () => {
    if (!saveName.trim() || !activeTab.sql.trim()) return;
    setSavingFavorite(true);
    try {
      await api.post(`/api/mw/connections/${conn.id}/saved-queries`, {
        name: saveName.trim(),
        databaseName: selectedDB,
        queryText: activeTab.sql,
      });
      toast.success(L('已保存到常用查询', 'Query saved'));
      setSaveModalOpen(false);
      setSaveName('');
      void loadHistoryAndSaved();
    } catch (err: any) {
      toast.error(err.message);
    } finally {
      setSavingFavorite(false);
    }
  };

  const handleExportCurrentResult = (fmt: 'csv' | 'sql') => {
    const res = activeTab.result;
    if (!res || res.columns.length === 0) {
      toast.warning(L('当前没有可导出的查询结果', 'No query result to export'));
      return;
    }
    const rows = filteredRows.map((entry) => entry.row);
    const tbl = activeTab.sourceTable || selectedTable || 'exported_table';
    const base = activeTab.sourceTable || selectedTable || `${conn.name}_result`;
    const fname =
      fmt === 'csv'
        ? exportRowsToCSV(res.columns, rows, base)
        : exportRowsToSQL(res.columns, rows, conn.engine, tbl, base);
    toast.success(
      L(
        `已导出 ${rows.length} 行 (${fmt.toUpperCase()})：${fname}`,
        `Exported ${rows.length} row(s) as ${fmt.toUpperCase()}: ${fname}`
      )
    );
  };

  const handleExport = async () => {
    setExporting(true);
    try {
      const fname = await apiDownload(`/api/mw/sql/${conn.id}/export`, {
        method: 'POST',
        body: {
          database: selectedDB,
          table: exportModal.table,
          whereClause: exportWhere.trim(),
          customSql: exportModal.customSql,
          format: exportFormat,
        },
        fallbackFilename: `${exportModal.table || 'query'}.${exportFormat}`,
      });
      toast.success(L(`已导出文件：${fname}`, `Exported: ${fname}`));
      setExportModal({ open: false, table: '', customSql: '' });
    } catch (err: any) {
      toast.error(err.message);
    } finally {
      setExporting(false);
    }
  };

  const handleImport = async () => {
    if (!importFile) {
      toast.warning(L('请选择要导入的文件', 'Please select a file'));
      return;
    }
    const isSql = importFormat === 'sql' || (importFormat === 'auto' && importFile.name.toLowerCase().endsWith('.sql'));
    if (!isSql && !importModal.table) {
      toast.warning(L('请选择目标数据表', 'Please select a target table'));
      return;
    }
    setImporting(true);
    setImportResult(null);
    try {
      const fd = new FormData();
      fd.append('file', importFile);
      fd.append('database', selectedDB);
      fd.append('table', importModal.table);
      if (importFormat !== 'auto') fd.append('format', importFormat);
      fd.append('conflictMode', importConflict);
      const res = await api.post<SQLImportResult>(`/api/mw/sql/${conn.id}/import`, fd);
      setImportResult(res);
      toast.success(res.message || L('导入完成', 'Import completed'));
      void loadTables(selectedDB);
    } catch (err: any) {
      toast.error(err.message);
    } finally {
      setImporting(false);
    }
  };

  const filteredTables = useMemo(() => {
    const q = tableSearch.trim().toLowerCase();
    if (!q) return tables;
    return tables.filter((t) => t.name.toLowerCase().includes(q));
  }, [tables, tableSearch]);

  const filteredRows = useMemo(() => {
    if (!activeTab.result) return [] as { row: any[]; origIdx: number }[];
    const all = activeTab.result.rows.map((row, origIdx) => ({ row, origIdx }));
    const q = resultFilter.trim().toLowerCase();
    if (!q) return all;
    return all.filter(({ row }) =>
      row.some((cell) => cell !== null && cell !== undefined && String(cell).toLowerCase().includes(q))
    );
  }, [activeTab.result, resultFilter]);

  const selectedRowEntry = useMemo(() => {
    if (selectedRowIdx === null || !activeTab.result) return null;
    if (selectedRowIdx < 0 || selectedRowIdx >= filteredRows.length) return null;
    return filteredRows[selectedRowIdx];
  }, [selectedRowIdx, activeTab.result, filteredRows]);

  const selectedRowData = selectedRowEntry?.row ?? null;

  const editableTable = useMemo(() => {
    if (isViewer || conn.readOnly || !activeTab.result || activeTab.result.columns.length === 0) return '';
    return activeTab.sourceTable || '';
  }, [isViewer, conn.readOnly, activeTab.result, activeTab.sourceTable]);

  const editableTableCols = useMemo(
    () => (editableTable ? tableColumns[editableTable] || [] : []),
    [editableTable, tableColumns]
  );

  const editablePKCols = useMemo(() => {
    if (!editableTable || !activeTab.result) return [] as string[];
    const resultCols = new Set(activeTab.result.columns);
    return editableTableCols
      .filter((c) => c.key?.toUpperCase() === 'PRI' && resultCols.has(c.name))
      .map((c) => c.name);
  }, [editableTable, activeTab.result, editableTableCols]);

  const buildRowWherePayload = useCallback(
    (row: any[]) => {
      const cols = activeTab.result?.columns || [];
      const where: Record<string, any> = {};
      if (editablePKCols.length > 0) {
        for (const pk of editablePKCols) {
          const idx = cols.indexOf(pk);
          if (idx >= 0) {
            where[pk] = row[idx] === undefined ? null : row[idx];
          }
        }
        return where;
      }
      // No primary key detected: match on original column values of the row
      cols.forEach((col, idx) => {
        const val = row[idx];
        where[col] = val === undefined ? null : val;
      });
      return where;
    },
    [activeTab.result, editablePKCols]
  );

  const buildColTypesMap = useCallback(() => {
    const m: Record<string, string> = {};
    for (const c of editableTableCols) {
      if (c.type) m[c.name] = c.type;
    }
    return m;
  }, [editableTableCols]);

  const applyLocalRowPatch = useCallback(
    (origIdx: number, patch: Record<string, any>) => {
      setTabs((prev) =>
        prev.map((tab) => {
          if (tab.id !== activeTabId || !tab.result) return tab;
          const cols = tab.result.columns;
          const nextRows = tab.result.rows.map((r, i) => {
            if (i !== origIdx) return r;
            const copy = [...r];
            for (const [colName, nextVal] of Object.entries(patch)) {
              const ci = cols.indexOf(colName);
              if (ci >= 0) copy[ci] = nextVal;
            }
            return copy;
          });
          return { ...tab, result: { ...tab.result, rows: nextRows } };
        })
      );
    },
    [activeTabId]
  );

  const startInlineCellEdit = (origIdx: number, colIdx: number, col: string, rawVal: any) => {
    if (!editableTable) return;
    const isNull = rawVal === null || rawVal === undefined;
    setEditingCell({
      origIdx,
      colIdx,
      col,
      value: isNull ? '' : String(rawVal),
      isNull,
    });
  };

  const commitInlineCellEdit = async () => {
    if (!editingCell || !editableTable || !activeTab.result) return;
    const origRow = activeTab.result.rows[editingCell.origIdx];
    if (!origRow) {
      setEditingCell(null);
      return;
    }
    const origVal = origRow[editingCell.colIdx];
    const origIsNull = origVal === null || origVal === undefined;
    const nextVal = editingCell.isNull ? null : editingCell.value;
    if ((origIsNull && editingCell.isNull) || (!origIsNull && !editingCell.isNull && String(origVal) === editingCell.value)) {
      setEditingCell(null);
      return;
    }

    setSavingCell(true);
    try {
      const res = await api.post<{ success: boolean; sql: string; durationMs: number }>(`/api/mw/sql/${conn.id}/update-row`, {
        database: selectedDB,
        table: editableTable,
        set: { [editingCell.col]: nextVal },
        where: buildRowWherePayload(origRow),
        columnTypes: buildColTypesMap(),
      });
      applyLocalRowPatch(editingCell.origIdx, { [editingCell.col]: nextVal });
      toast.success(L(`已更新 ${editingCell.col} (${res.durationMs} ms)`, `Updated ${editingCell.col} (${res.durationMs} ms)`));
      setEditingCell(null);
      void loadHistoryAndSaved();
    } catch (err: any) {
      toast.error(err.message);
    } finally {
      setSavingCell(false);
    }
  };

  const startRowInspectorEdit = () => {
    if (!editableTable || !activeTab.result || !selectedRowData) return;
    const drafts: Record<string, { value: string; isNull: boolean }> = {};
    activeTab.result.columns.forEach((col, idx) => {
      const v = selectedRowData[idx];
      const isNull = v === null || v === undefined;
      drafts[col] = { value: isNull ? '' : String(v), isNull };
    });
    setRowEditDrafts(drafts);
  };

  const commitRowInspectorEdit = async () => {
    if (!rowEditDrafts || !editableTable || !activeTab.result || !selectedRowEntry) return;
    const origRow = selectedRowEntry.row;
    const setPayload: Record<string, any> = {};
    activeTab.result.columns.forEach((col, idx) => {
      const draft = rowEditDrafts[col];
      if (!draft) return;
      const origVal = origRow[idx];
      const origIsNull = origVal === null || origVal === undefined;
      if (origIsNull && draft.isNull) return;
      if (!origIsNull && !draft.isNull && String(origVal) === draft.value) return;
      setPayload[col] = draft.isNull ? null : draft.value;
    });
    const changedCount = Object.keys(setPayload).length;
    if (changedCount === 0) {
      setRowEditDrafts(null);
      return;
    }

    setSavingRowEdit(true);
    try {
      const res = await api.post<{ success: boolean; sql: string; durationMs: number }>(`/api/mw/sql/${conn.id}/update-row`, {
        database: selectedDB,
        table: editableTable,
        set: setPayload,
        where: buildRowWherePayload(origRow),
        columnTypes: buildColTypesMap(),
      });
      applyLocalRowPatch(selectedRowEntry.origIdx, setPayload);
      toast.success(
        L(`已更新 ${changedCount} 个字段 (${res.durationMs} ms)`, `Updated ${changedCount} field(s) (${res.durationMs} ms)`)
      );
      setRowEditDrafts(null);
      void loadHistoryAndSaved();
    } catch (err: any) {
      toast.error(err.message);
    } finally {
      setSavingRowEdit(false);
    }
  };

  const formatCellDetail = (val: string) => {
    try {
      return JSON.stringify(JSON.parse(val), null, 2);
    } catch {
      return val;
    }
  };

  const copySelectedRowAsJSON = () => {
    if (!selectedRowData || !activeTab.result) return;
    const obj: Record<string, any> = {};
    activeTab.result.columns.forEach((col, i) => {
      obj[col] = selectedRowData[i] ?? null;
    });
    void navigator.clipboard.writeText(JSON.stringify(obj, null, 2));
    toast.success(L('已复制当前行 JSON', 'Row JSON copied'));
  };

  return (
    <div className={`flex min-h-0 flex-1 overflow-hidden ${isResizing ? 'select-none' : ''}`}>
      {/* Left Schema Explorer */}
      <aside className="flex w-64 shrink-0 flex-col border-r border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)]">
        <div className="space-y-2 border-b border-[var(--border-subtle)] p-2.5">
          <div className="flex items-center justify-between gap-1.5">
            <div className="flex items-center gap-1.5 text-xs font-semibold text-[var(--text-secondary)]">
              <Database className="h-3.5 w-3.5 text-[var(--accent-text)]" />
              {L('数据库对象', 'Schema Explorer')}
            </div>
            <button
              onClick={() => {
                void loadDatabases();
                if (selectedDB) void loadTables(selectedDB);
              }}
              disabled={loadingDBs || loadingTables}
              className="rounded p-1 text-[var(--text-muted)] hover:bg-[var(--bg-elevated)] hover:text-[var(--text-primary)] disabled:opacity-50"
              title={L('刷新', 'Refresh')}
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loadingDBs || loadingTables ? 'animate-spin' : ''}`} />
            </button>
          </div>

          <select
            value={selectedDB}
            onChange={(e) => setSelectedDB(e.target.value)}
            className="ops-input w-full rounded-lg px-2 py-1.5 text-xs font-medium"
          >
            {databases.length === 0 && <option value={selectedDB}>{selectedDB || L('(未选择库)', '(no database)')}</option>}
            {databases.map((dbName) => (
              <option key={dbName} value={dbName}>
                {dbName}
              </option>
            ))}
          </select>

          <div className="relative">
            <Search className="pointer-events-none absolute left-2 top-2 h-3.5 w-3.5 text-[var(--text-faint)]" />
            <input
              value={tableSearch}
              onChange={(e) => setTableSearch(e.target.value)}
              placeholder={L('过滤表 / 视图（可拖动到编辑区）', 'Filter tables (drag into editor)')}
              className="ops-input w-full rounded-lg py-1.5 pl-7 pr-2 text-xs"
            />
          </div>
        </div>

        <div className="flex-1 overflow-y-auto p-1.5">
          {loadingTables ? (
            <div className="flex items-center justify-center py-8 text-xs text-[var(--text-muted)]">
              <Loader2 className="mr-1.5 h-3.5 w-3.5 animate-spin" />
              {L('加载表列表...', 'Loading tables...')}
            </div>
          ) : filteredTables.length === 0 ? (
            <div className="py-8 text-center text-xs text-[var(--text-muted)]">
              {L('暂无数据表', 'No tables found')}
            </div>
          ) : (
            <div className="space-y-0.5">
              {filteredTables.map((tbl) => {
                const isSelected = selectedTable === tbl.name;
                const isBusy = browsingTable === tbl.name || loadingDetailTable === tbl.name;
                return (
                  <div
                    key={tbl.name}
                    draggable
                    onDragStart={(e) => {
                      e.dataTransfer.setData('text/webops-sql-table', tbl.name);
                      e.dataTransfer.setData('text/plain', quoteTableRef(tbl.name));
                      e.dataTransfer.effectAllowed = 'copy';
                    }}
                    className={`group flex cursor-grab items-center justify-between rounded-md px-1.5 py-1.5 text-xs transition-colors active:cursor-grabbing ${
                      isSelected
                        ? 'bg-[var(--accent-soft)] text-[var(--accent-text)]'
                        : 'text-[var(--text-secondary)] hover:bg-[var(--bg-elevated)]'
                    }`}
                    title={L(`点击查看数据，或拖动「${tbl.name}」到 SQL 编辑区插入表名`, `Click to browse, or drag "${tbl.name}" into SQL editor`)}
                  >
                    <button
                      onClick={() => handleBrowseTable(tbl.name)}
                      className="flex min-w-0 flex-1 items-center gap-1 text-left"
                    >
                      <GripVertical className="h-3 w-3 shrink-0 opacity-0 transition-opacity group-hover:opacity-50" />
                      {isBusy ? (
                        <Loader2 className="h-3.5 w-3.5 shrink-0 animate-spin text-sky-400" />
                      ) : (
                        <Table2 className="h-3.5 w-3.5 shrink-0 opacity-75" />
                      )}
                      <span className="truncate font-mono">{tbl.name}</span>
                    </button>
                    <div className="hidden shrink-0 items-center gap-0.5 group-hover:flex">
                      <button
                        onClick={() => void loadTableDetail(tbl.name)}
                        disabled={loadingDetailTable === tbl.name}
                        className="rounded p-1 hover:bg-[var(--bg-surface)]"
                        title={L('查看表结构与 DDL', 'Structure & DDL')}
                      >
                        <FileCode2 className="h-3 w-3" />
                      </button>
                      <button
                        onClick={() => {
                          setExportWhere('');
                          setExportModal({ open: true, table: tbl.name, customSql: '' });
                        }}
                        className="rounded p-1 hover:bg-[var(--bg-surface)]"
                        title={L('导出该表', 'Export table')}
                      >
                        <Download className="h-3 w-3" />
                      </button>
                      {!isViewer && !conn.readOnly && (
                        <button
                          onClick={() => {
                            setImportFile(null);
                            setImportResult(null);
                            setImportModal({ open: true, table: tbl.name });
                          }}
                          className="rounded p-1 hover:bg-[var(--bg-surface)]"
                          title={L('导入数据到该表', 'Import into table')}
                        >
                          <Upload className="h-3 w-3" />
                        </button>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </aside>

      {/* Main Editor + Resizable Results Split */}
      <div ref={splitContainerRef} className="flex min-w-0 flex-1 flex-col overflow-hidden">
        {/* Query Tabs Bar */}
        <div className="flex items-center justify-between border-b border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] px-2">
          <div className="flex items-center gap-0.5 overflow-x-auto py-1">
            {tabs.map((tab) => (
              <div
                key={tab.id}
                onClick={() => {
                  setActiveTabId(tab.id);
                  setSelectedSql('');
                  setSelectedRowIdx(null);
                }}
                className={`flex cursor-pointer items-center gap-1.5 rounded-md px-2.5 py-1 text-xs font-medium ${
                  tab.id === activeTabId
                    ? 'bg-[var(--bg-surface)] text-[var(--text-primary)] shadow-2xs'
                    : 'text-[var(--text-muted)] hover:text-[var(--text-primary)]'
                }`}
              >
                <span>{tab.title}</span>
                {tabs.length > 1 && (
                  <button
                    onClick={(e) => {
                      e.stopPropagation();
                      handleCloseTab(tab.id);
                    }}
                    className="rounded p-0.5 hover:bg-[var(--bg-elevated)]"
                  >
                    <X className="h-3 w-3" />
                  </button>
                )}
              </div>
            ))}
            <button
              onClick={handleAddTab}
              className="rounded-md p-1 text-[var(--text-muted)] hover:bg-[var(--bg-elevated)] hover:text-[var(--text-primary)]"
              title={L('新建查询标签页', 'New Query Tab')}
            >
              <Plus className="h-3.5 w-3.5" />
            </button>
          </div>

          <div className="flex items-center gap-1.5 py-1">
            <button
              onClick={() => void runQuery(undefined, 1)}
              disabled={running}
              className="keep-white inline-flex items-center gap-1 rounded-md bg-sky-600 px-3 py-1 text-xs font-medium text-white hover:bg-sky-500 disabled:opacity-50"
            >
              {running ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Play className="h-3.5 w-3.5" />}
              {running ? L('执行中...', 'Running...') : L('执行 (⌘/Ctrl+Enter)', 'Run (⌘/Ctrl+Enter)')}
            </button>
            <button
              type="button"
              onMouseDown={(e) => e.preventDefault()}
              onClick={() => {
                if (!selectedSql.trim()) {
                  toast.warning(L('请先在编辑区拖选需要执行的 SQL 文本', 'Select SQL text in the editor first'));
                  return;
                }
                void runQuery(selectedSql, 1);
              }}
              disabled={running || !selectedSql.trim()}
              title={
                selectedSql.trim()
                  ? L('仅执行当前选中的文本 (⌘/Ctrl+Shift+Enter)', 'Run only the selected text (⌘/Ctrl+Shift+Enter)')
                  : L('请先在 SQL 编辑区拖选部分文本以启用选择执行', 'Highlight text in the editor to enable Run Selected')
              }
              className={`inline-flex items-center gap-1 rounded-md border px-2.5 py-1 text-xs font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-45 ${
                selectedSql.trim()
                  ? 'border-emerald-500/50 bg-emerald-500/15 text-emerald-500 hover:bg-emerald-500/25'
                  : 'border-[var(--border-subtle)] bg-[var(--bg-surface)] text-[var(--text-secondary)]'
              }`}
            >
              <Play className="h-3.5 w-3.5" />
              {L('选择执行', 'Run Selected')}
            </button>
            <button
              onClick={() => {
                setSaveName('');
                setSaveModalOpen(true);
              }}
              className="inline-flex items-center gap-1 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2.5 py-1 text-xs text-[var(--text-secondary)] hover:bg-[var(--bg-elevated)]"
            >
              <Bookmark className="h-3.5 w-3.5" />
              {L('收藏', 'Save')}
            </button>
            <button
              onClick={() => {
                setExportWhere('');
                setExportModal({
                  open: true,
                  table: activeTab.sourceTable || selectedTable,
                  customSql: (activeTab.lastExecutedSql || activeTab.sql).trim(),
                });
              }}
              className="inline-flex items-center gap-1 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2.5 py-1 text-xs text-[var(--text-secondary)] hover:bg-[var(--bg-elevated)]"
            >
              <Download className="h-3.5 w-3.5" />
              {L('导出', 'Export')}
            </button>
            {!isViewer && !conn.readOnly && (
              <button
                onClick={() => {
                  setImportFile(null);
                  setImportResult(null);
                  setImportModal({ open: true, table: selectedTable });
                }}
                className="inline-flex items-center gap-1 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2.5 py-1 text-xs text-[var(--text-secondary)] hover:bg-[var(--bg-elevated)]"
              >
                <Upload className="h-3.5 w-3.5" />
                {L('导入', 'Import')}
              </button>
            )}
          </div>
        </div>

        {/* Resizable Lightweight SQL Editor Area */}
        <div style={{ height: editorHeight }} className="shrink-0">
          <SQLEditor
            value={activeTab.sql}
            onChange={(val) => updateActiveTab({ sql: val })}
            onRun={() => void runQuery(undefined, 1)}
            onRunSelected={(sel) => void runQuery(sel, 1)}
            onSelectionChange={setSelectedSql}
            tables={tableNames}
            tableColumns={tableColumns}
            activeTable={selectedTable}
            quoteIdent={quoteTableRef}
            onTablesReferenced={prefetchTableColumns}
            placeholder={L(
              '输入 SQL 语句（支持关键字/表名/字段高亮与自动补全，或将左侧表拖放到此处）...',
              'Write SQL here (keyword/table/column highlight & hints, or drag tables from the left)...'
            )}
            dropHint={L('松开鼠标以插入表名 / 字段', 'Drop to insert table / column name')}
          />
        </div>

        {/* Draggable Horizontal Resize Handle */}
        <div
          onMouseDown={handleStartResize}
          title={L('上下拖动调整编辑区与结果表高度占比', 'Drag vertically to resize editor and result grid')}
          className={`group flex h-2 shrink-0 cursor-row-resize items-center justify-center border-y border-[var(--border-subtle)] transition-colors ${
            isResizing ? 'bg-[var(--accent-soft)]' : 'bg-[var(--bg-surface-subtle)] hover:bg-[var(--accent-soft)]'
          }`}
        >
          <div
            className={`h-1 w-10 rounded-full transition-colors ${
              isResizing ? 'bg-[var(--accent)]' : 'bg-[var(--border-strong)] group-hover:bg-[var(--accent)]'
            }`}
          />
        </div>

        {/* Bottom Workspace Tabs */}
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] px-3 py-1.5">
          <div className="flex items-center gap-1">
            {(['results', 'structure', 'history'] as const).map((tKey) => (
              <button
                key={tKey}
                onClick={() => setBottomTab(tKey)}
                className={`inline-flex items-center gap-1 rounded-md px-2.5 py-1 text-xs font-medium ${
                  bottomTab === tKey
                    ? 'bg-[var(--accent-soft)] text-[var(--accent-text)]'
                    : 'text-[var(--text-muted)] hover:text-[var(--text-primary)]'
                }`}
              >
                {tKey === 'results' && (
                  <>
                    {running && <Loader2 className="h-3 w-3 animate-spin" />}
                    {L('查询结果', 'Results')}
                  </>
                )}
                {tKey === 'structure' && (
                  <>
                    {loadingDetailTable && <Loader2 className="h-3 w-3 animate-spin" />}
                    {L('表结构与 DDL', 'Structure & DDL')}
                  </>
                )}
                {tKey === 'history' && L('历史与收藏', 'History & Saved')}
              </button>
            ))}
          </div>

          {bottomTab === 'results' && activeTab.result && (
            <div className="flex flex-wrap items-center gap-2 text-xs text-[var(--text-muted)]">
              <span>
                {activeTab.result.rowCount} {L('行', 'rows')} · {activeTab.result.durationMs} ms
              </span>
              {editableTable && (
                <span
                  className="hidden items-center gap-1 rounded-md border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 text-[11px] text-emerald-400 md:inline-flex"
                  title={
                    editablePKCols.length > 0
                      ? L(`按主键 (${editablePKCols.join(', ')}) 定位更新`, `Updates match by PK (${editablePKCols.join(', ')})`)
                      : L('未检测到主键，将按原行全部字段定位更新', 'No primary key detected; updates match by full original row values')
                  }
                >
                  <Pencil className="h-3 w-3" />
                  {L('双击单元格可编辑', 'Double-click to edit')}
                  {editablePKCols.length > 0 ? ` · PK: ${editablePKCols.join(',')}` : ''}
                </span>
              )}
              <input
                value={resultFilter}
                onChange={(e) => setResultFilter(e.target.value)}
                placeholder={L('过滤当前页...', 'Filter rows...')}
                className="ops-input w-36 rounded-md px-2 py-0.5 text-xs"
              />
              <button
                onClick={() => handleExportCurrentResult('csv')}
                disabled={activeTab.result.columns.length === 0}
                className="inline-flex items-center gap-1 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2 py-0.5 text-xs text-[var(--text-secondary)] hover:bg-[var(--bg-elevated)] hover:text-[var(--text-primary)] disabled:opacity-40"
                title={L('将当前查询结果导出为 CSV 文件（UTF-8，兼容 Excel）', 'Export current query result to CSV (UTF-8, Excel-friendly)')}
              >
                <Download className="h-3.5 w-3.5" />
                {L('导出 CSV', 'CSV')}
              </button>
              <button
                onClick={() => handleExportCurrentResult('sql')}
                disabled={activeTab.result.columns.length === 0}
                className="inline-flex items-center gap-1 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2 py-0.5 text-xs text-[var(--text-secondary)] hover:bg-[var(--bg-elevated)] hover:text-[var(--text-primary)] disabled:opacity-40"
                title={L('将当前查询结果导出为 INSERT SQL 脚本', 'Export current query result as INSERT SQL statements')}
              >
                <FileCode2 className="h-3.5 w-3.5" />
                {L('导出 SQL', 'SQL')}
              </button>
              <button
                onClick={() => {
                  if (!rowViewOpen && selectedRowIdx === null && filteredRows.length > 0) {
                    setSelectedRowIdx(0);
                  }
                  setRowViewOpen((v) => !v);
                }}
                disabled={filteredRows.length === 0}
                className={`inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-xs disabled:opacity-40 ${
                  rowViewOpen
                    ? 'border-[var(--accent-border)] bg-[var(--accent-soft)] text-[var(--accent-text)]'
                    : 'border-[var(--border-subtle)] bg-[var(--bg-surface)] text-[var(--text-secondary)] hover:bg-[var(--bg-elevated)]'
                }`}
                title={L('切换单行按字列（纵向字段）视图', 'Toggle vertical single-row field view')}
              >
                <PanelRight className="h-3.5 w-3.5" />
                {L('字列视图', 'Row View')}
              </button>
              <div className="flex items-center gap-1">
                <button
                  disabled={activeTab.page <= 1 || running}
                  onClick={() => void runQuery(activeTab.lastExecutedSql || undefined, activeTab.page - 1)}
                  className="rounded p-1 hover:bg-[var(--bg-elevated)] disabled:opacity-40"
                >
                  <ChevronLeft className="h-3.5 w-3.5" />
                </button>
                <span className="font-mono text-[11px]">P{activeTab.page}</span>
                <button
                  disabled={!activeTab.result.hasMore || running}
                  onClick={() => void runQuery(activeTab.lastExecutedSql || undefined, activeTab.page + 1)}
                  className="rounded p-1 hover:bg-[var(--bg-elevated)] disabled:opacity-40"
                >
                  <ChevronRight className="h-3.5 w-3.5" />
                </button>
              </div>
            </div>
          )}
        </div>

        {/* Bottom Content */}
        <div className="flex min-h-0 flex-1 overflow-hidden bg-[var(--bg-surface)]">
          {bottomTab === 'results' && (
            <>
              <div className="min-w-0 flex-1 overflow-auto">
                {running && !activeTab.result ? (
                  <div className="flex h-full items-center justify-center gap-2 text-xs text-[var(--text-muted)]">
                    <Loader2 className="h-4 w-4 animate-spin text-sky-400" />
                    {L('正在执行 SQL 查询...', 'Executing SQL query...')}
                  </div>
                ) : activeTab.error ? (
                  <div className="m-4 rounded-lg border border-rose-500/30 bg-rose-500/10 p-3 font-mono text-xs text-rose-400">
                    {activeTab.error}
                  </div>
                ) : !activeTab.result ? (
                  <div className="flex h-full items-center justify-center text-xs text-[var(--text-muted)]">
                    {L('执行 SQL 或点击左侧数据表查看结果；点击任意数据行可按字列纵向查看', 'Run SQL or click a table; click any row to inspect fields vertically')}
                  </div>
                ) : activeTab.result.columns.length === 0 ? (
                  <div className="p-4 text-xs text-emerald-400">
                    {activeTab.result.message || L('语句执行成功', 'Statement executed successfully')} ({activeTab.result.durationMs} ms)
                  </div>
                ) : (
                  <table className={`w-full border-collapse text-left text-xs ${running ? 'opacity-60' : ''}`}>
                    <thead className="sticky top-0 z-10 bg-[var(--bg-table-head)]">
                      <tr>
                        <th className="w-10 border-b border-r border-[var(--border-subtle)] px-2 py-2 text-center font-mono text-[11px] text-[var(--text-faint)]">
                          #
                        </th>
                        {activeTab.result.columns.map((col, idx) => (
                          <th
                            key={`${col}-${idx}`}
                            className="whitespace-nowrap border-b border-r border-[var(--border-subtle)] px-3 py-2 font-mono font-semibold text-[var(--text-secondary)]"
                          >
                            {col}
                          </th>
                        ))}
                      </tr>
                    </thead>
                    <tbody>
                      {filteredRows.map(({ row, origIdx }, rIdx) => {
                        const isRowSelected = selectedRowIdx === rIdx;
                        return (
                          <tr
                            key={origIdx}
                            onClick={() => {
                              setSelectedRowIdx(rIdx);
                              setRowEditDrafts(null);
                              setRowViewOpen(true);
                            }}
                            className={`cursor-pointer transition-colors ${
                              isRowSelected ? 'bg-[var(--accent-soft)]' : 'hover:bg-[var(--bg-surface-hover)]'
                            }`}
                          >
                            <td className="border-b border-r border-[var(--border-subtle)] px-2 py-1.5 text-center font-mono text-[11px] text-[var(--text-faint)]">
                              {(activeTab.page - 1) * activeTab.pageSize + origIdx + 1}
                            </td>
                            {activeTab.result!.columns.map((col, cIdx) => {
                              const v = row[cIdx];
                              const isNull = v === null || v === undefined;
                              const strVal = isNull ? '' : String(v);
                              const isEditingThis =
                                editingCell?.origIdx === origIdx && editingCell?.colIdx === cIdx;
                              if (isEditingThis) {
                                return (
                                  <td
                                    key={cIdx}
                                    onClick={(e) => e.stopPropagation()}
                                    onDoubleClick={(e) => e.stopPropagation()}
                                    className="min-w-[200px] border-b border-r border-sky-500/60 bg-[var(--bg-surface)] p-1 font-mono"
                                  >
                                    <div className="flex items-center gap-1">
                                      <input
                                        autoFocus
                                        disabled={savingCell || editingCell.isNull}
                                        value={editingCell.isNull ? '' : editingCell.value}
                                        placeholder={editingCell.isNull ? 'NULL' : ''}
                                        onChange={(e) =>
                                          setEditingCell((prev) =>
                                            prev ? { ...prev, value: e.target.value, isNull: false } : prev
                                          )
                                        }
                                        onKeyDown={(e) => {
                                          if (e.key === 'Enter') {
                                            e.preventDefault();
                                            void commitInlineCellEdit();
                                          } else if (e.key === 'Escape') {
                                            e.preventDefault();
                                            setEditingCell(null);
                                          }
                                        }}
                                        className="ops-input min-w-0 flex-1 rounded px-1.5 py-0.5 font-mono text-xs disabled:opacity-50"
                                      />
                                      <button
                                        type="button"
                                        disabled={savingCell}
                                        onClick={() =>
                                          setEditingCell((prev) =>
                                            prev ? { ...prev, isNull: !prev.isNull } : prev
                                          )
                                        }
                                        title={L('切换 NULL 值', 'Toggle NULL')}
                                        className={`rounded border px-1 py-0.5 text-[10px] font-semibold ${
                                          editingCell.isNull
                                            ? 'border-amber-500/60 bg-amber-500/20 text-amber-400'
                                            : 'border-[var(--border-subtle)] text-[var(--text-faint)] hover:text-[var(--text-primary)]'
                                        }`}
                                      >
                                        NULL
                                      </button>
                                      <button
                                        type="button"
                                        disabled={savingCell}
                                        onClick={() => void commitInlineCellEdit()}
                                        title={L('保存更新 (Enter)', 'Save update (Enter)')}
                                        className="rounded bg-emerald-600 p-1 text-white hover:bg-emerald-500 disabled:opacity-50"
                                      >
                                        {savingCell ? (
                                          <Loader2 className="h-3 w-3 animate-spin" />
                                        ) : (
                                          <Check className="h-3 w-3" />
                                        )}
                                      </button>
                                      <button
                                        type="button"
                                        disabled={savingCell}
                                        onClick={() => setEditingCell(null)}
                                        title={L('取消 (Esc)', 'Cancel (Esc)')}
                                        className="rounded p-1 text-[var(--text-muted)] hover:bg-[var(--bg-elevated)]"
                                      >
                                        <X className="h-3 w-3" />
                                      </button>
                                    </div>
                                  </td>
                                );
                              }
                              return (
                                <td
                                  key={cIdx}
                                  onDoubleClick={(e) => {
                                    e.stopPropagation();
                                    if (editableTable) {
                                      startInlineCellEdit(origIdx, cIdx, col, v);
                                    } else if (!isNull) {
                                      setCellPreview({ col, value: strVal });
                                    }
                                  }}
                                  className="group/cell max-w-xs border-b border-r border-[var(--border-subtle)] px-3 py-1.5 font-mono text-[var(--text-primary)]"
                                  title={
                                    editableTable
                                      ? `${isNull ? 'NULL' : strVal}\n(${L('双击直接编辑', 'Double-click to edit')})`
                                      : isNull
                                        ? 'NULL'
                                        : strVal
                                  }
                                >
                                  <div className="flex items-center justify-between gap-1.5">
                                    <span className="min-w-0 flex-1 truncate">
                                      {isNull ? (
                                        <span className="rounded bg-[var(--bg-elevated)] px-1.5 py-0.5 text-[10px] italic text-[var(--text-faint)]">
                                          NULL
                                        </span>
                                      ) : (
                                        strVal
                                      )}
                                    </span>
                                    {editableTable && (
                                      <button
                                        type="button"
                                        onClick={(e) => {
                                          e.stopPropagation();
                                          startInlineCellEdit(origIdx, cIdx, col, v);
                                        }}
                                        className="shrink-0 rounded p-0.5 text-[var(--text-faint)] opacity-0 hover:bg-[var(--bg-elevated)] hover:text-sky-400 group-hover/cell:opacity-100"
                                        title={L('编辑该单元格', 'Edit cell')}
                                      >
                                        <Pencil className="h-3 w-3" />
                                      </button>
                                    )}
                                  </div>
                                </td>
                              );
                            })}
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                )}
              </div>

              {/* Single-Row Vertical Column View (按字列显示) */}
              {rowViewOpen && activeTab.result && selectedRowData && (
                <aside className="flex w-96 shrink-0 flex-col border-l border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)]">
                  <div className="flex items-center justify-between border-b border-[var(--border-subtle)] px-3 py-2">
                    <div className="flex items-center gap-1.5">
                      <span className="text-xs font-semibold text-[var(--text-primary)]">
                        {L('单行字列视图', 'Row Inspector')}
                      </span>
                      <span className="rounded bg-[var(--bg-elevated)] px-1.5 py-0.5 font-mono text-[10.5px] text-[var(--text-muted)]">
                        #{(activeTab.page - 1) * activeTab.pageSize + (selectedRowIdx ?? 0) + 1} / {filteredRows.length}
                      </span>
                    </div>
                    <div className="flex items-center gap-0.5">
                      {editableTable && !rowEditDrafts && (
                        <button
                          onClick={startRowInspectorEdit}
                          className="mr-1 inline-flex items-center gap-1 rounded border border-sky-500/35 bg-sky-500/10 px-2 py-0.5 text-[11px] font-medium text-sky-400 hover:bg-sky-500/20"
                          title={L('编辑当前行多个字段', 'Edit multiple fields of this row')}
                        >
                          <Pencil className="h-3 w-3" />
                          {L('编辑', 'Edit')}
                        </button>
                      )}
                      {rowEditDrafts && (
                        <>
                          <button
                            onClick={() => void commitRowInspectorEdit()}
                            disabled={savingRowEdit}
                            className="keep-white mr-1 inline-flex items-center gap-1 rounded bg-emerald-600 px-2 py-0.5 text-[11px] font-medium text-white hover:bg-emerald-500 disabled:opacity-50"
                          >
                            {savingRowEdit ? <Loader2 className="h-3 w-3 animate-spin" /> : <Save className="h-3 w-3" />}
                            {L('保存', 'Save')}
                          </button>
                          <button
                            onClick={() => setRowEditDrafts(null)}
                            disabled={savingRowEdit}
                            className="mr-1 rounded px-1.5 py-0.5 text-[11px] text-[var(--text-muted)] hover:bg-[var(--bg-elevated)]"
                          >
                            {L('取消', 'Cancel')}
                          </button>
                        </>
                      )}
                      <button
                        disabled={(selectedRowIdx ?? 0) <= 0 || Boolean(rowEditDrafts)}
                        onClick={() => setSelectedRowIdx((i) => (i !== null && i > 0 ? i - 1 : 0))}
                        className="rounded p-1 text-[var(--text-muted)] hover:bg-[var(--bg-elevated)] disabled:opacity-30"
                        title={L('上一行', 'Previous row')}
                      >
                        <ChevronUp className="h-3.5 w-3.5" />
                      </button>
                      <button
                        disabled={(selectedRowIdx ?? 0) >= filteredRows.length - 1 || Boolean(rowEditDrafts)}
                        onClick={() =>
                          setSelectedRowIdx((i) => (i !== null && i < filteredRows.length - 1 ? i + 1 : filteredRows.length - 1))
                        }
                        className="rounded p-1 text-[var(--text-muted)] hover:bg-[var(--bg-elevated)] disabled:opacity-30"
                        title={L('下一行', 'Next row')}
                      >
                        <ChevronDown className="h-3.5 w-3.5" />
                      </button>
                      <button
                        onClick={copySelectedRowAsJSON}
                        className="rounded p-1 text-[var(--text-muted)] hover:bg-[var(--bg-elevated)] hover:text-sky-400"
                        title={L('复制整行 JSON', 'Copy row as JSON')}
                      >
                        <Copy className="h-3.5 w-3.5" />
                      </button>
                      <button
                        onClick={() => {
                          setRowEditDrafts(null);
                          setRowViewOpen(false);
                        }}
                        className="rounded p-1 text-[var(--text-muted)] hover:bg-[var(--bg-elevated)]"
                        title={L('关闭', 'Close')}
                      >
                        <X className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  </div>

                  <div className="border-b border-[var(--border-subtle)] px-3 py-1.5">
                    <input
                      value={rowFieldFilter}
                      onChange={(e) => setRowFieldFilter(e.target.value)}
                      placeholder={L('过滤列名或值...', 'Filter field or value...')}
                      className="ops-input w-full rounded-md px-2 py-1 text-xs"
                    />
                  </div>

                  <div className="flex-1 divide-y divide-[var(--border-subtle)] overflow-y-auto">
                    {activeTab.result.columns
                      .map((col, idx) => ({ col, val: selectedRowData[idx] }))
                      .filter(({ col, val }) => {
                        const q = rowFieldFilter.trim().toLowerCase();
                        if (!q) return true;
                        return col.toLowerCase().includes(q) || String(val ?? '').toLowerCase().includes(q);
                      })
                      .map(({ col, val }, i) => {
                        const isNull = val === null || val === undefined;
                        const strVal = isNull ? '' : String(val);
                        const pretty = !isNull ? formatCellDetail(strVal) : '';
                        const draft = rowEditDrafts?.[col];
                        const isDirty =
                          draft !== undefined &&
                          ((isNull && !draft.isNull) ||
                            (!isNull && draft.isNull) ||
                            (!isNull && !draft.isNull && strVal !== draft.value));
                        return (
                          <div
                            key={`${col}-${i}`}
                            className={`group px-3 py-2 hover:bg-[var(--bg-surface)] ${
                              isDirty ? 'border-l-2 border-l-amber-400 bg-amber-500/5' : ''
                            }`}
                          >
                            <div className="flex items-center justify-between gap-2">
                              <span className="font-mono text-[11px] font-semibold text-[var(--accent-text)]">
                                {col}
                                {editablePKCols.includes(col) && (
                                  <span className="ml-1 rounded bg-sky-500/15 px-1 py-0.5 text-[9px] text-sky-400">PK</span>
                                )}
                              </span>
                              {draft ? (
                                <button
                                  type="button"
                                  onClick={() =>
                                    setRowEditDrafts((prev) =>
                                      prev ? { ...prev, [col]: { ...prev[col], isNull: !prev[col].isNull } } : prev
                                    )
                                  }
                                  className={`rounded border px-1.5 py-0.5 text-[10px] font-semibold ${
                                    draft.isNull
                                      ? 'border-amber-500/60 bg-amber-500/20 text-amber-400'
                                      : 'border-[var(--border-subtle)] text-[var(--text-faint)] hover:text-[var(--text-primary)]'
                                  }`}
                                >
                                  NULL
                                </button>
                              ) : (
                                !isNull && (
                                  <button
                                    onClick={() => {
                                      void navigator.clipboard.writeText(strVal);
                                      toast.success(L(`已复制 ${col}`, `Copied ${col}`));
                                    }}
                                    className="rounded px-1.5 py-0.5 text-[10px] text-[var(--text-muted)] opacity-0 hover:bg-[var(--bg-elevated)] group-hover:opacity-100"
                                  >
                                    {L('复制', 'Copy')}
                                  </button>
                                )
                              )}
                            </div>
                            <div className="mt-1 font-mono text-xs text-[var(--text-primary)]">
                              {draft ? (
                                draft.isNull ? (
                                  <div className="rounded border border-dashed border-[var(--border-subtle)] px-2 py-1 text-[11px] italic text-[var(--text-faint)]">
                                    NULL
                                  </div>
                                ) : (
                                  <textarea
                                    rows={draft.value.includes('\n') || draft.value.length > 60 ? 3 : 1}
                                    value={draft.value}
                                    onChange={(e) =>
                                      setRowEditDrafts((prev) =>
                                        prev ? { ...prev, [col]: { value: e.target.value, isNull: false } } : prev
                                      )
                                    }
                                    className="ops-input w-full rounded px-2 py-1 font-mono text-xs"
                                  />
                                )
                              ) : isNull ? (
                                <span className="rounded bg-[var(--bg-elevated)] px-1.5 py-0.5 text-[10px] italic text-[var(--text-faint)]">
                                  NULL
                                </span>
                              ) : (
                                <pre className="max-h-40 overflow-auto whitespace-pre-wrap break-all text-xs leading-relaxed">
                                  {pretty}
                                </pre>
                              )}
                            </div>
                          </div>
                        );
                      })}
                  </div>
                </aside>
              )}
            </>
          )}

          {bottomTab === 'structure' && (
            <div className="flex-1 space-y-4 overflow-auto p-4">
              {loadingDetailTable ? (
                <div className="flex items-center gap-2 text-xs text-[var(--text-muted)]">
                  <Loader2 className="h-4 w-4 animate-spin" />
                  {L('加载表结构...', 'Loading structure...')}
                </div>
              ) : !tableDetail ? (
                <div className="text-xs text-[var(--text-muted)]">
                  {L('在左侧表列表中悬停并点击“结构”图标查看列定义、索引与 DDL', 'Hover a table on the left and click the Structure icon to inspect columns, indexes, and DDL')}
                </div>
              ) : (
                <>
                  <div>
                    <h4 className="mb-2 text-xs font-semibold text-[var(--text-secondary)]">
                      {L('列定义（可拖动列名到 SQL 编辑区）', 'Columns (drag column name into SQL editor)')} —{' '}
                      <span className="font-mono text-[var(--text-primary)]">{tableDetail.table}</span>
                    </h4>
                    <div className="overflow-x-auto rounded-lg border border-[var(--border-subtle)]">
                      <table className="w-full text-left text-xs">
                        <thead className="bg-[var(--bg-table-head)] text-[var(--text-muted)]">
                          <tr>
                            <th className="px-3 py-2">{L('列名', 'Name')}</th>
                            <th className="px-3 py-2">{L('类型', 'Type')}</th>
                            <th className="px-3 py-2">{L('可空', 'Nullable')}</th>
                            <th className="px-3 py-2">{L('键', 'Key')}</th>
                            <th className="px-3 py-2">{L('默认值', 'Default')}</th>
                            <th className="px-3 py-2">{L('注释', 'Comment')}</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-[var(--border-subtle)]">
                          {tableDetail.columns.map((col) => (
                            <tr
                              key={col.name}
                              draggable
                              onDragStart={(e) => {
                                e.dataTransfer.setData('text/webops-sql-col', col.name);
                                e.dataTransfer.setData('text/plain', col.name);
                              }}
                              className="cursor-grab hover:bg-[var(--bg-surface-hover)]"
                            >
                              <td className="px-3 py-1.5 font-mono font-medium text-[var(--text-primary)]">{col.name}</td>
                              <td className="px-3 py-1.5 font-mono text-sky-400">{col.type}</td>
                              <td className="px-3 py-1.5">{col.nullable ? 'YES' : 'NO'}</td>
                              <td className="px-3 py-1.5 font-mono text-amber-400">{col.key || '-'}</td>
                              <td className="px-3 py-1.5 font-mono text-[var(--text-muted)]">{col.default || '-'}</td>
                              <td className="px-3 py-1.5 text-[var(--text-muted)]">{col.comment || '-'}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </div>

                  {tableDetail.indexes.length > 0 && (
                    <div>
                      <h4 className="mb-2 text-xs font-semibold text-[var(--text-secondary)]">{L('索引', 'Indexes')}</h4>
                      <div className="overflow-x-auto rounded-lg border border-[var(--border-subtle)]">
                        <table className="w-full text-left text-xs">
                          <thead className="bg-[var(--bg-table-head)] text-[var(--text-muted)]">
                            <tr>
                              <th className="px-3 py-2">{L('索引名', 'Index')}</th>
                              <th className="px-3 py-2">{L('唯一', 'Unique')}</th>
                              <th className="px-3 py-2">{L('字段 / 定义', 'Columns / Definition')}</th>
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-[var(--border-subtle)]">
                            {tableDetail.indexes.map((idx) => (
                              <tr key={idx.name}>
                                <td className="px-3 py-1.5 font-mono font-medium">{idx.name}</td>
                                <td className="px-3 py-1.5">{idx.unique ? 'YES' : 'NO'}</td>
                                <td className="px-3 py-1.5 font-mono text-[var(--text-secondary)]">
                                  {(idx.columns || []).join(', ')}
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    </div>
                  )}

                  {tableDetail.ddl && (
                    <div>
                      <div className="mb-1.5 flex items-center justify-between">
                        <h4 className="text-xs font-semibold text-[var(--text-secondary)]">DDL</h4>
                        <button
                          onClick={() => {
                            void navigator.clipboard.writeText(tableDetail.ddl);
                            toast.success(L('已复制 DDL', 'DDL copied'));
                          }}
                          className="inline-flex items-center gap-1 rounded px-2 py-0.5 text-xs text-[var(--text-muted)] hover:bg-[var(--bg-elevated)]"
                        >
                          <Copy className="h-3 w-3" />
                          {L('复制', 'Copy')}
                        </button>
                      </div>
                      <pre className="overflow-x-auto rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-code)] p-3 font-mono text-xs text-[var(--text-primary)]">
                        {tableDetail.ddl}
                      </pre>
                    </div>
                  )}
                </>
              )}
            </div>
          )}

          {bottomTab === 'history' && (
            <div className="grid flex-1 grid-cols-1 gap-4 overflow-auto p-4 lg:grid-cols-2">
              <div>
                <div className="mb-2 flex items-center justify-between">
                  <span className="flex items-center gap-1.5 text-xs font-semibold text-[var(--text-secondary)]">
                    <Bookmark className="h-3.5 w-3.5 text-amber-400" />
                    {L('常用收藏', 'Saved Queries')}
                  </span>
                </div>
                <div className="space-y-1.5">
                  {savedQueries.length === 0 ? (
                    <div className="text-xs text-[var(--text-muted)]">{L('暂无收藏查询', 'No saved queries')}</div>
                  ) : (
                    savedQueries.map((sq) => (
                      <div
                        key={sq.id}
                        className="flex items-start justify-between gap-2 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] p-2.5"
                      >
                        <button
                          onClick={() => {
                            updateActiveTab({ sql: sq.queryText });
                            if (sq.databaseName) setSelectedDB(sq.databaseName);
                          }}
                          className="min-w-0 flex-1 text-left"
                        >
                          <div className="text-xs font-semibold text-[var(--text-primary)]">{sq.name}</div>
                          <div className="mt-0.5 truncate font-mono text-[11px] text-[var(--text-muted)]">{sq.queryText}</div>
                        </button>
                        {!isViewer && (
                          <button
                            disabled={deletingSavedId === sq.id}
                            onClick={async () => {
                              setDeletingSavedId(sq.id);
                              try {
                                await api.delete(`/api/mw/saved-queries/${sq.id}`);
                                void loadHistoryAndSaved();
                              } finally {
                                setDeletingSavedId('');
                              }
                            }}
                            className="rounded p-1 text-[var(--text-muted)] hover:text-rose-400 disabled:opacity-50"
                          >
                            {deletingSavedId === sq.id ? (
                              <Loader2 className="h-3.5 w-3.5 animate-spin" />
                            ) : (
                              <Trash2 className="h-3.5 w-3.5" />
                            )}
                          </button>
                        )}
                      </div>
                    ))
                  )}
                </div>
              </div>

              <div>
                <div className="mb-2 flex items-center justify-between">
                  <span className="flex items-center gap-1.5 text-xs font-semibold text-[var(--text-secondary)]">
                    <Clock className="h-3.5 w-3.5 text-sky-400" />
                    {L('执行历史', 'Query History')}
                  </span>
                  {!isViewer && history.length > 0 && (
                    <button
                      disabled={clearingHistory}
                      onClick={async () => {
                        setClearingHistory(true);
                        try {
                          await api.delete(`/api/mw/connections/${conn.id}/history`);
                          setHistory([]);
                        } finally {
                          setClearingHistory(false);
                        }
                      }}
                      className="inline-flex items-center gap-1 text-[11px] text-[var(--text-muted)] hover:text-rose-400 disabled:opacity-50"
                    >
                      {clearingHistory && <Loader2 className="h-3 w-3 animate-spin" />}
                      {L('清空', 'Clear')}
                    </button>
                  )}
                </div>
                <div className="space-y-1.5">
                  {history.length === 0 ? (
                    <div className="text-xs text-[var(--text-muted)]">{L('暂无执行历史', 'No query history')}</div>
                  ) : (
                    history.map((h) => (
                      <button
                        key={h.id}
                        onClick={() => updateActiveTab({ sql: h.queryText })}
                        className="block w-full rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface-subtle)] p-2 text-left hover:border-[var(--accent-border)]"
                      >
                        <div className="truncate font-mono text-[11px] text-[var(--text-primary)]">{h.queryText}</div>
                        <div className="mt-1 flex items-center gap-2 text-[10px] text-[var(--text-muted)]">
                          <span className={h.status === 'success' ? 'text-emerald-400' : 'text-rose-400'}>{h.status}</span>
                          <span>{h.durationMs} ms</span>
                          <span>{h.rowCount} rows</span>
                        </div>
                      </button>
                    ))
                  )}
                </div>
              </div>
            </div>
          )}
        </div>
      </div>

      {/* Cell Detail Modal (on double-click) */}
      {cellPreview && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4" onClick={() => setCellPreview(null)}>
          <div className="ops-card w-full max-w-xl rounded-xl p-4" onClick={(e) => e.stopPropagation()}>
            <div className="mb-2 flex items-center justify-between">
              <span className="font-mono text-xs font-semibold text-[var(--text-primary)]">{cellPreview.col}</span>
              <div className="flex items-center gap-1">
                <button
                  onClick={() => {
                    void navigator.clipboard.writeText(cellPreview.value);
                    toast.success(L('已复制内容', 'Copied'));
                  }}
                  className="rounded px-2 py-1 text-xs text-[var(--text-muted)] hover:bg-[var(--bg-elevated)]"
                >
                  {L('复制', 'Copy')}
                </button>
                <button onClick={() => setCellPreview(null)} className="rounded p-1 hover:bg-[var(--bg-elevated)]">
                  <X className="h-4 w-4" />
                </button>
              </div>
            </div>
            <pre className="max-h-96 overflow-auto rounded-lg bg-[var(--bg-code)] p-3 font-mono text-xs text-[var(--text-primary)]">
              {formatCellDetail(cellPreview.value)}
            </pre>
          </div>
        </div>
      )}

      {/* Save Favorite Modal */}
      {saveModalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4">
          <div className="ops-card w-full max-w-md rounded-xl p-4">
            <h3 className="mb-3 text-sm font-semibold">{L('保存常用查询', 'Save Favorite Query')}</h3>
            <input
              value={saveName}
              onChange={(e) => setSaveName(e.target.value)}
              placeholder={L('输入查询名称...', 'Query name...')}
              className="ops-input mb-4 w-full rounded-lg px-3 py-2 text-sm"
            />
            <div className="flex justify-end gap-2">
              <button onClick={() => setSaveModalOpen(false)} className="rounded-lg px-3 py-1.5 text-xs text-[var(--text-muted)]">
                {L('取消', 'Cancel')}
              </button>
              <button
                onClick={handleSaveFavorite}
                disabled={savingFavorite}
                className="keep-white inline-flex items-center gap-1.5 rounded-lg bg-sky-600 px-3.5 py-1.5 text-xs font-medium text-white disabled:opacity-50"
              >
                {savingFavorite && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                {L('保存', 'Save')}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Export Modal */}
      {exportModal.open && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4">
          <div className="ops-card w-full max-w-md space-y-3 rounded-xl p-4">
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-semibold">{L('导出数据', 'Export Data')}</h3>
              <button onClick={() => setExportModal({ open: false, table: '', customSql: '' })}>
                <X className="h-4 w-4" />
              </button>
            </div>
            <div>
              <label className="mb-1 block text-xs text-[var(--text-muted)]">{L('导出格式', 'Format')}</label>
              <div className="grid grid-cols-4 gap-1.5">
                {(['csv', 'json', 'jsonl', 'sql'] as const).map((fmt) => (
                  <button
                    key={fmt}
                    type="button"
                    onClick={() => setExportFormat(fmt)}
                    className={`rounded-lg border py-1.5 text-xs font-semibold uppercase ${
                      exportFormat === fmt
                        ? 'border-[var(--accent-border)] bg-[var(--accent-soft)] text-[var(--accent-text)]'
                        : 'border-[var(--border-subtle)] text-[var(--text-secondary)]'
                    }`}
                  >
                    {fmt}
                  </button>
                ))}
              </div>
            </div>
            {!exportModal.customSql && (
              <div>
                <label className="mb-1 block text-xs text-[var(--text-muted)]">{L('可选 WHERE 过滤条件', 'Optional WHERE clause')}</label>
                <input
                  value={exportWhere}
                  onChange={(e) => setExportWhere(e.target.value)}
                  placeholder="status = 'active'"
                  className="ops-input w-full rounded-lg px-3 py-1.5 font-mono text-xs"
                />
              </div>
            )}
            <div className="flex justify-end gap-2 pt-2">
              <button
                onClick={() => setExportModal({ open: false, table: '', customSql: '' })}
                className="rounded-lg px-3 py-1.5 text-xs text-[var(--text-muted)]"
              >
                {L('取消', 'Cancel')}
              </button>
              <button
                onClick={handleExport}
                disabled={exporting}
                className="keep-white inline-flex items-center gap-1.5 rounded-lg bg-sky-600 px-3.5 py-1.5 text-xs font-medium text-white disabled:opacity-50"
              >
                {exporting && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                {exporting ? L('导出中...', 'Exporting...') : L('开始下载', 'Download')}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Import Modal */}
      {importModal.open && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4">
          <div className="ops-card w-full max-w-md space-y-3 rounded-xl p-4">
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-semibold">{L('导入数据 / SQL 脚本', 'Import Data / SQL Script')}</h3>
              <button onClick={() => setImportModal({ open: false, table: '' })}>
                <X className="h-4 w-4" />
              </button>
            </div>
            <div>
              <label className="mb-1 block text-xs text-[var(--text-muted)]">{L('选择文件 (.csv / .json / .jsonl / .sql)', 'Select File (.csv / .json / .jsonl / .sql)')}</label>
              <input
                type="file"
                accept=".csv,.json,.jsonl,.ndjson,.sql"
                onChange={(e) => setImportFile(e.target.files?.[0] || null)}
                className="ops-input w-full rounded-lg px-2.5 py-1.5 text-xs"
              />
            </div>
            <div className="grid grid-cols-2 gap-2">
              <div>
                <label className="mb-1 block text-xs text-[var(--text-muted)]">{L('目标表（SQL 脚本可留空）', 'Target Table (optional for .sql)')}</label>
                <select
                  value={importModal.table}
                  onChange={(e) => setImportModal((m) => ({ ...m, table: e.target.value }))}
                  className="ops-input w-full rounded-lg px-2 py-1.5 text-xs"
                >
                  <option value="">{L('-- 选择表 --', '-- Select Table --')}</option>
                  {tables.map((t) => (
                    <option key={t.name} value={t.name}>
                      {t.name}
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label className="mb-1 block text-xs text-[var(--text-muted)]">{L('冲突策略', 'Conflict Policy')}</label>
                <select
                  value={importConflict}
                  onChange={(e) => setImportConflict(e.target.value as any)}
                  className="ops-input w-full rounded-lg px-2 py-1.5 text-xs"
                >
                  <option value="append">{L('直接追加', 'Append')}</option>
                  <option value="ignore">{L('忽略冲突', 'Ignore Conflicts')}</option>
                  <option value="replace">{L('替换覆盖', 'Replace')}</option>
                </select>
              </div>
            </div>
            {importResult && (
              <div
                className={`rounded-lg border p-2.5 text-xs ${
                  importResult.success
                    ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-400'
                    : 'border-amber-500/30 bg-amber-500/10 text-amber-300'
                }`}
              >
                <div>{importResult.message}</div>
                {importResult.errors && importResult.errors.length > 0 && (
                  <div className="mt-1 max-h-24 overflow-y-auto font-mono text-[11px]">
                    {importResult.errors.join('\n')}
                  </div>
                )}
              </div>
            )}
            <div className="flex justify-end gap-2 pt-2">
              <button onClick={() => setImportModal({ open: false, table: '' })} className="rounded-lg px-3 py-1.5 text-xs text-[var(--text-muted)]">
                {L('关闭', 'Close')}
              </button>
              <button
                onClick={handleImport}
                disabled={importing}
                className="keep-white inline-flex items-center gap-1.5 rounded-lg bg-sky-600 px-3.5 py-1.5 text-xs font-medium text-white disabled:opacity-50"
              >
                {importing && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                {importing ? L('导入中...', 'Importing...') : L('开始导入', 'Start Import')}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
