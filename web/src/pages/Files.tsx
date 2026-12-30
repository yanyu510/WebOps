import React, { useEffect, useRef, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import {
  CheckCircle2,
  ChevronRight,
  Download,
  Edit3,
  File as FileIcon,
  Folder,
  FolderDown,
  FolderPlus,
  FolderUp,
  Home,
  Network,
  PackageCheck,
  Pause,
  Play,
  RefreshCw,
  RotateCw,
  Save,
  Square,
  Trash2,
  Upload,
  X,
  XCircle,
} from 'lucide-react';
import { api, buildDownloadUrl } from '../api/client';
import { HostMultiSelect } from '../components/HostMultiSelect';
import { useI18n } from '../i18n';
import { useAppStore } from '../stores/appStore';
import { confirmDialog, toast } from '../stores/feedbackStore';
import { useTransferStore } from '../stores/transferStore';
import type { FileEntry, TransferJob } from '../types';
import {
  FOLDER_INPUT_ATTRS,
  extractDroppedFiles,
  filterReadableFiles,
  getFileRelativePath,
} from '../utils/fileUpload';
import { formatBps, formatBytes, formatTime } from '../utils/format';

export const FilesPage: React.FC = () => {
  const [searchParams, setSearchParams] = useSearchParams();
  const rawTab = searchParams.get('tab');
  const initialTab: 'sftp' | 'sync' | 'download' =
    rawTab === 'sync' ? 'sync' : rawTab === 'download' ? 'download' : 'sftp';
  const [activeTab, setActiveTab] = useState<'sftp' | 'sync' | 'download'>(initialTab);

  const { hosts, clusters, preselectedHostIds, setPreselectedHostIds } = useAppStore();
  const { L } = useI18n();

  // ---- Tab 1: Single-host SFTP state ----
  const [sftpHostId, setSftpHostId] = useState<string>('');
  const [curPath, setCurPath] = useState<string>('~');
  const [pathInput, setPathInput] = useState<string>('~');
  const [entries, setEntries] = useState<FileEntry[]>([]);
  const [selectedPaths, setSelectedPaths] = useState<string[]>([]);
  const [loadingDir, setLoadingDir] = useState(false);
  const [sftpErr, setSftpErr] = useState('');
  const [uploadingSingle, setUploadingSingle] = useState(false);
  const [sftpChunkedJobId, setSftpChunkedJobId] = useState<string | null>(null);
  const sftpChunkedRefreshedRef = useRef<string | null>(null);
  const [sftpDragOver, setSftpDragOver] = useState(false);
  const sftpDragDepthRef = useRef(0);
  const [downloadingPath, setDownloadingPath] = useState<string | null>(null);
  const [downloadingBatch, setDownloadingBatch] = useState(false);
  const singleFileInputRef = useRef<HTMLInputElement | null>(null);
  const singleFolderInputRef = useRef<HTMLInputElement | null>(null);

  // Inline text editor
  const [editingFile, setEditingFile] = useState<{ path: string; content: string } | null>(null);
  const [savingFile, setSavingFile] = useState(false);

  // ---- Tab 2: Multi-Machine Sync Upload state (backed by global background transferStore) ----
  const [syncHostIds, setSyncHostIds] = useState<string[]>([]);
  const [selectedFiles, setSelectedFiles] = useState<File[]>([]);
  const [targetDir, setTargetDir] = useState('/tmp/webops-upload');
  const [conflictPolicy, setConflictPolicy] = useState<'overwrite' | 'skip'>('overwrite');
  const [fileMode, setFileMode] = useState('');
  const [postCommand, setPostCommand] = useState('');
  const [postUseSudo, setPostUseSudo] = useState(false);
  const [concurrency, setConcurrency] = useState(8);
  const [relayMode, setRelayMode] = useState<'relay' | 'direct'>('relay');
  const [relayHostId, setRelayHostId] = useState('');
  const [submittingJob, setSubmittingJob] = useState(false);
  const [reselectJobId, setReselectJobId] = useState<string | null>(null);
  const multiFileInputRef = useRef<HTMLInputElement | null>(null);
  const multiFolderInputRef = useRef<HTMLInputElement | null>(null);
  const resumeFileInputRef = useRef<HTMLInputElement | null>(null);

  const {
    jobs: jobHistory,
    activeJobId,
    clientSpeedBps,
    clientError,
    setActiveJobId,
    fetchJobs,
    startResumableUpload,
    pauseJob,
    resumeJob,
    stopJob,
    retryJob,
    deleteJob,
  } = useTransferStore();

  const activeJob: TransferJob | null =
    jobHistory.find((j) => j.id === activeJobId) || jobHistory[0] || null;
  const sftpChunkedJob: TransferJob | null =
    sftpChunkedJobId ? jobHistory.find((j) => j.id === sftpChunkedJobId) || null : null;

  // ---- Tab 3: Multi-Host Batch Download state ----
  const [dlHostIds, setDlHostIds] = useState<string[]>([]);
  const [dlRemotePath, setDlRemotePath] = useState('/etc/hostname');
  const [dlRunning, setDlRunning] = useState(false);
  const [dlFeedback, setDlFeedback] = useState<{ ok: boolean; msg: string } | null>(null);

  // Sync preselected hosts from Hosts page
  useEffect(() => {
    if (preselectedHostIds.length > 0) {
      setSyncHostIds(preselectedHostIds);
      setDlHostIds(preselectedHostIds);
      setSftpHostId(preselectedHostIds[0]);
      setPreselectedHostIds([]);
    } else if (!sftpHostId && hosts.length > 0) {
      setSftpHostId(hosts[0].id);
    }
  }, [hosts, preselectedHostIds, sftpHostId, setPreselectedHostIds]);

  const loadDirectory = async (hostId: string, dirPath: string) => {
    if (!hostId) return;
    setLoadingDir(true);
    setSftpErr('');
    setSelectedPaths([]);
    try {
      const res = await api.get<{ path: string; entries: FileEntry[] }>(
        `/api/files/${hostId}/list?path=${encodeURIComponent(dirPath)}`
      );
      setCurPath(res.path);
      setPathInput(res.path);
      setEntries(res.entries || []);
    } catch (err: any) {
      setSftpErr(err.message);
      setEntries([]);
    } finally {
      setLoadingDir(false);
    }
  };

  useEffect(() => {
    if (activeTab === 'sftp' && sftpHostId) {
      void loadDirectory(sftpHostId, curPath);
    }
  }, [sftpHostId, activeTab]);

  useEffect(() => {
    if (activeTab === 'sync') {
      void fetchJobs();
    }
  }, [activeTab, fetchJobs]);

  // Auto-refresh SFTP directory when a single-host >4MB chunked upload completes
  useEffect(() => {
    if (!sftpChunkedJob || !sftpHostId) return;
    if (
      (sftpChunkedJob.status === 'completed' || sftpChunkedJob.status === 'partial_failed') &&
      sftpChunkedRefreshedRef.current !== sftpChunkedJob.id
    ) {
      sftpChunkedRefreshedRef.current = sftpChunkedJob.id;
      void loadDirectory(sftpHostId, curPath);
      toast.success(
        L(
          `分片上传完成（${sftpChunkedJob.files.length} 个文件）至 ${sftpChunkedJob.targetDir}`,
          `Chunked upload finished (${sftpChunkedJob.files.length} file(s)) to ${sftpChunkedJob.targetDir}`
        )
      );
    }
  }, [sftpChunkedJob?.id, sftpChunkedJob?.status, sftpHostId, curPath]);

  // Single-host actions (supports both files and recursive folders; always uses adaptive resumable chunked upload)
  const handleSingleUpload = async (fileList: FileList | File[] | null) => {
    if (!fileList || !sftpHostId) return;
    const rawFiles = Array.isArray(fileList) ? fileList : Array.from(fileList);
    if (rawFiles.length === 0) return;
    setUploadingSingle(true);
    try {
      const { readable: files, skipped } = await filterReadableFiles(rawFiles);
      if (skipped.length > 0) {
        const preview = skipped.slice(0, 3).join(', ') + (skipped.length > 3 ? ` … (+${skipped.length - 3})` : '');
        toast.warning(
          L(
            `已自动跳过 ${skipped.length} 个不可读/失效软链或已消失的文件：${preview}`,
            `Skipped ${skipped.length} unreadable/broken symlink or vanished file(s): ${preview}`
          ),
          7000
        );
      }
      if (files.length === 0) {
        toast.warning(L('没有可上传的有效文件', 'No readable files to upload'));
        return;
      }
      const totalBytes = files.reduce((sum, f) => sum + f.size, 0);
      const job = await startResumableUpload({
        hostIds: [sftpHostId],
        files,
        targetDir: curPath,
        conflictPolicy: 'overwrite',
        relayMode: 'direct',
        concurrency: 1,
      });
      setSftpChunkedJobId(job.id);
      sftpChunkedRefreshedRef.current = null;
      toast.info(
        L(
          `开始分片上传 ${files.length} 个文件（${formatBytes(totalBytes)}）至 ${curPath}`,
          `Started chunked upload of ${files.length} file(s) (${formatBytes(totalBytes)}) to ${curPath}`
        ),
        4000
      );
    } catch (err: any) {
      toast.error(`${L('上传失败', 'Upload failed')}: ${err.message}`);
    } finally {
      setUploadingSingle(false);
    }
  };

  const handleOpenEditor = async (entry: FileEntry) => {
    try {
      const res = await api.get<{ path: string; content: string }>(
        `/api/files/${sftpHostId}/read?path=${encodeURIComponent(entry.path)}`
      );
      setEditingFile(res);
    } catch (err: any) {
      toast.error(`${L('无法编辑文件', 'Cannot edit file')}: ${err.message}`);
    }
  };

  const handleSaveEditor = async () => {
    if (!editingFile || !sftpHostId) return;
    setSavingFile(true);
    try {
      await api.put(`/api/files/${sftpHostId}/write`, editingFile);
      setEditingFile(null);
      await loadDirectory(sftpHostId, curPath);
      toast.success(L('文件已保存', 'File saved'));
    } catch (err: any) {
      toast.error(err.message);
    } finally {
      setSavingFile(false);
    }
  };

  const handleMkdir = async () => {
    const name = prompt(L('输入新目录名称：', 'New directory name:'));
    if (!name || !sftpHostId) return;
    const full = curPath === '/' ? `/${name}` : `${curPath}/${name}`;
    await api.post(`/api/files/${sftpHostId}/mkdir`, { path: full });
    await loadDirectory(sftpHostId, curPath);
  };

  const handleRemove = async (entry: FileEntry) => {
    const ok = await confirmDialog({
      title: L('删除文件/目录', 'Delete Item'),
      message: L(
        `确定删除 ${entry.isDir ? '目录' : '文件'}「${entry.path}」吗？`,
        `Delete ${entry.isDir ? 'directory' : 'file'} "${entry.path}"?`
      ),
      confirmText: L('删除', 'Delete'),
      cancelText: L('取消', 'Cancel'),
      danger: true,
    });
    if (!ok) return;
    await api.del(`/api/files/${sftpHostId}/remove?path=${encodeURIComponent(entry.path)}`);
    await loadDirectory(sftpHostId, curPath);
    toast.success(L(`已删除 ${entry.name}`, `Deleted ${entry.name}`));
  };

  const handleChmod = async (entry: FileEntry) => {
    const mode = prompt(
      L(
        `修改 ${entry.name} 权限（八进制，例如 0644 或 0755）：`,
        `Change permissions for ${entry.name} (octal, e.g. 0644 or 0755):`
      ),
      '0644'
    );
    if (!mode) return;
    await api.post(`/api/files/${sftpHostId}/chmod`, { path: entry.path, mode });
    await loadDirectory(sftpHostId, curPath);
  };

  const handleDownloadEntry = async (entry: FileEntry) => {
    if (!sftpHostId) return;
    const downloadUrl = `/api/files/${sftpHostId}/download?path=${encodeURIComponent(entry.path)}`;
    // Stream large (>100MB) single files directly via native browser download so RAM isn't buffered.
    if (!entry.isDir && entry.size > 100 * 1024 * 1024) {
      try {
        const a = document.createElement('a');
        a.href = await buildDownloadUrl(downloadUrl);
        a.download = entry.name;
        document.body.appendChild(a);
        a.click();
        a.remove();
      } catch (err: any) {
        setSftpErr(`${L('下载失败', 'Download failed')}: ${err.message}`);
      }
      return;
    }
    setDownloadingPath(entry.path);
    setSftpErr('');
    try {
      await api.download(downloadUrl, {
        fallbackFilename: entry.isDir ? `${entry.name}.zip` : entry.name,
      });
    } catch (err: any) {
      setSftpErr(`${L('下载失败', 'Download failed')}: ${err.message}`);
    } finally {
      setDownloadingPath(null);
    }
  };

  const handleDownloadSelected = async () => {
    if (!sftpHostId || selectedPaths.length === 0) return;
    setDownloadingBatch(true);
    setSftpErr('');
    try {
      const hostObj = hosts.find((h) => h.id === sftpHostId);
      const archiveName = `${hostObj?.name || 'host'}-selected.zip`;
      await api.download(`/api/files/${sftpHostId}/download-archive`, {
        method: 'POST',
        body: { paths: selectedPaths, archiveName },
        fallbackFilename: archiveName,
      });
    } catch (err: any) {
      setSftpErr(`${L('打包下载失败', 'Archive download failed')}: ${err.message}`);
    } finally {
      setDownloadingBatch(false);
    }
  };

  const handleStartMultiDownload = async (e: React.FormEvent) => {
    e.preventDefault();
    if (dlHostIds.length === 0) {
      toast.warning(L('请至少选择一台目标主机', 'Please select at least one host'));
      return;
    }
    if (!dlRemotePath.trim()) {
      toast.warning(L('请填写远端文件或目录路径', 'Please enter a remote file or directory path'));
      return;
    }
    setDlRunning(true);
    setDlFeedback(null);
    try {
      const filename = await api.download('/api/transfers/download', {
        method: 'POST',
        body: { hostIds: dlHostIds, remotePath: dlRemotePath.trim() },
        fallbackFilename: 'webops-multi-host-download.zip',
      });
      setDlFeedback({
        ok: true,
        msg: L(
          `已打包下载 ${filename}（包含 ${dlHostIds.length} 台主机目录及 _summary.txt 汇总报告）`,
          `Downloaded ${filename} (organized by ${dlHostIds.length} host folder(s) with _summary.txt report)`
        ),
      });
    } catch (err: any) {
      setDlFeedback({ ok: false, msg: `${L('多机下载失败', 'Multi-host download failed')}: ${err.message}` });
    } finally {
      setDlRunning(false);
    }
  };

  const toggleSelectPath = (p: string) => {
    setSelectedPaths((prev) => (prev.includes(p) ? prev.filter((x) => x !== p) : [...prev, p]));
  };

  // Multi-host resumable background upload submit
  const handleStartMultiUpload = async (e: React.FormEvent) => {
    e.preventDefault();
    if (syncHostIds.length === 0) {
      toast.warning(L('请至少选择一台目标主机', 'Please select at least one target host'));
      return;
    }
    if (selectedFiles.length === 0) {
      toast.warning(L('请选择需要上传的文件', 'Please select files to upload'));
      return;
    }
    setSubmittingJob(true);
    try {
      await startResumableUpload({
        hostIds: syncHostIds,
        files: selectedFiles,
        targetDir,
        conflictPolicy,
        fileMode,
        postCommand,
        postUseSudo,
        concurrency,
        relayMode: syncHostIds.length > 1 ? relayMode : 'direct',
        relayHostId: syncHostIds.length > 1 && relayMode === 'relay' ? relayHostId : '',
      });
      setSelectedFiles([]);
    } catch (err: any) {
      toast.error(`${L('启动分发任务失败', 'Failed to start transfer job')}: ${err.message}`);
    } finally {
      setSubmittingJob(false);
    }
  };

  const handleResumeJob = async (job: TransferJob) => {
    try {
      const res = await resumeJob(job.id);
      if (res.needReselectFiles) {
        setReselectJobId(job.id);
        resumeFileInputRef.current?.click();
      }
    } catch (err: any) {
      toast.error(err.message);
    }
  };

  const handlePauseJob = async (job: TransferJob) => {
    try {
      await pauseJob(job.id);
    } catch (err: any) {
      toast.error(err.message);
    }
  };

  const handleStopJob = async (job: TransferJob) => {
    const ok = await confirmDialog({
      title: L('停止传输任务', 'Stop Transfer Job'),
      message: L('确定停止该上传分发任务？未完成主机的临时断点将被清理。', 'Stop this transfer job? Incomplete partial files will be cleaned up.'),
      confirmText: L('停止任务', 'Stop Job'),
      cancelText: L('取消', 'Cancel'),
      danger: true,
    });
    if (!ok) {
      return;
    }
    try {
      await stopJob(job.id);
    } catch (err: any) {
      toast.error(err.message);
    }
  };

  const handleRetryJob = async (job: TransferJob) => {
    try {
      await retryJob(job.id);
    } catch (err: any) {
      toast.error(err.message);
    }
  };

  const handleDeleteJob = async (job: TransferJob) => {
    const ok = await confirmDialog({
      title: L('删除传输记录', 'Delete Transfer Record'),
      message: L('确定删除该传输任务记录？', 'Delete this transfer job record?'),
      confirmText: L('删除', 'Delete'),
      cancelText: L('取消', 'Cancel'),
      danger: true,
    });
    if (!ok) return;
    try {
      await deleteJob(job.id);
    } catch (err: any) {
      toast.error(err.message);
    }
  };

  const formatJobStatus = (status: TransferJob['status']) => {
    switch (status) {
      case 'uploading_client':
        return L('分片上传中', 'Chunk Upload');
      case 'running':
        return L('后台分发中', 'Distributing');
      case 'paused':
        return L('已暂停', 'Paused');
      case 'stopped':
        return L('已停止', 'Stopped');
      case 'completed':
        return L('已完成', 'Completed');
      case 'partial_failed':
        return L('部分失败', 'Partial Failed');
      case 'failed':
        return L('失败', 'Failed');
      default:
        return status;
    }
  };

  const formatViaRelayBadge = (via?: string) => {
    if (!via) return null;
    if (via === 'relay') return { text: L('中转节点', 'Relay Node'), cls: 'bg-amber-500/20 text-amber-300' };
    if (via.startsWith('via:')) {
      return {
        text: L(`经 ${via.slice(4)} 内网中转`, `Relay via ${via.slice(4)}`),
        cls: 'bg-cyan-500/15 text-cyan-300',
      };
    }
    if (via === 'fallback-serial') {
      return { text: L('单路串行降级', 'Serial Fallback'), cls: 'bg-indigo-500/20 text-indigo-300' };
    }
    return { text: L('控制端直传', 'Direct'), cls: 'bg-slate-800 text-slate-400' };
  };

  const pathSegments = curPath.split('/').filter(Boolean);

  return (
    <div className="flex h-full flex-col overflow-hidden p-5">
      {/* Header & Mode Tabs */}
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-bold text-white">
            {L('文件管理与多机上传下载', 'Files & Multi-Host Transfers')}
          </h1>
          <p className="text-xs text-slate-400">
            {L(
              '支持单机 SFTP 浏览/在线编辑/单文件与文件夹打包下载，以及多机同步上传与多机批量采集下载',
              'Single-host SFTP browser/editor/file & folder zip download, multi-host sync upload, and multi-host batch download'
            )}
          </p>
        </div>
        <div className="flex rounded-xl border border-slate-800 bg-[#0e1420] p-1 text-xs">
          <button
            onClick={() => {
              setActiveTab('sftp');
              setSearchParams({});
            }}
            className={`rounded-lg px-3.5 py-1.5 font-medium transition-colors ${
              activeTab === 'sftp' ? 'bg-cyan-600 text-white' : 'text-slate-400 hover:text-white'
            }`}
          >
            {L('SFTP 文件浏览器', 'SFTP Explorer')}
          </button>
          <button
            onClick={() => {
              setActiveTab('sync');
              setSearchParams({ tab: 'sync' });
            }}
            className={`flex items-center gap-1.5 rounded-lg px-3.5 py-1.5 font-medium transition-colors ${
              activeTab === 'sync' ? 'bg-cyan-600 text-white' : 'text-slate-400 hover:text-white'
            }`}
          >
            <FolderUp className="h-3.5 w-3.5" />
            {L('多机同步上传', 'Multi-Host Upload')}
          </button>
          <button
            onClick={() => {
              setActiveTab('download');
              setSearchParams({ tab: 'download' });
            }}
            className={`flex items-center gap-1.5 rounded-lg px-3.5 py-1.5 font-medium transition-colors ${
              activeTab === 'download' ? 'bg-cyan-600 text-white' : 'text-slate-400 hover:text-white'
            }`}
          >
            <FolderDown className="h-3.5 w-3.5" />
            {L('多机批量下载', 'Multi-Host Download')}
          </button>
        </div>
      </div>

      {/* TAB 1: SFTP Explorer */}
      {activeTab === 'sftp' && (
        <div className="flex min-h-0 flex-1 flex-col overflow-hidden rounded-xl border border-slate-800 bg-[#101725]">
          {/* Toolbar */}
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 bg-[#0d1320] p-3 text-xs">
            <div className="flex flex-wrap items-center gap-2">
              <select
                value={sftpHostId}
                onChange={(e) => {
                  setSftpHostId(e.target.value);
                  setCurPath('~');
                }}
                className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 font-medium text-white"
              >
                {hosts.length === 0 && <option value="">{L('无可用主机', 'No hosts available')}</option>}
                {hosts.map((h) => (
                  <option key={h.id} value={h.id}>
                    {h.name} ({h.host}:{h.port})
                  </option>
                ))}
              </select>

              {/* Path Jump Input */}
              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  void loadDirectory(sftpHostId, pathInput.trim() || '~');
                }}
                className="flex items-center gap-1"
              >
                <input
                  value={pathInput}
                  onChange={(e) => setPathInput(e.target.value)}
                  placeholder="/path/to/dir"
                  className="w-56 rounded-lg border border-slate-800 bg-slate-950 px-2.5 py-1.5 font-mono text-[11px] text-slate-200 focus:border-cyan-500 focus:outline-none sm:w-72"
                />
              </form>

              {/* Breadcrumbs */}
              <div className="hidden items-center gap-1 rounded-lg border border-slate-800 bg-slate-950 px-2.5 py-1 font-mono text-[11px] xl:flex">
                <button
                  onClick={() => loadDirectory(sftpHostId, '/')}
                  className="text-slate-400 hover:text-cyan-400"
                >
                  /
                </button>
                {pathSegments.map((seg, i) => {
                  const p = '/' + pathSegments.slice(0, i + 1).join('/');
                  return (
                    <React.Fragment key={p}>
                      <ChevronRight className="h-3 w-3 text-slate-600" />
                      <button
                        onClick={() => loadDirectory(sftpHostId, p)}
                        className="text-slate-300 hover:text-cyan-400"
                      >
                        {seg}
                      </button>
                    </React.Fragment>
                  );
                })}
              </div>
            </div>

            <div className="flex items-center gap-1.5">
              <button
                onClick={() => loadDirectory(sftpHostId, '~')}
                title={L('主目录', 'Home Directory')}
                className="rounded-lg border border-slate-700 bg-slate-800 p-1.5 text-slate-300 hover:text-white"
              >
                <Home className="h-3.5 w-3.5" />
              </button>
              <button
                onClick={() => loadDirectory(sftpHostId, curPath)}
                title={L('刷新', 'Refresh')}
                className="rounded-lg border border-slate-700 bg-slate-800 p-1.5 text-slate-300 hover:text-white"
              >
                <RefreshCw className={`h-3.5 w-3.5 ${loadingDir ? 'animate-spin text-cyan-400' : ''}`} />
              </button>
              <button
                onClick={handleMkdir}
                className="flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-800 px-2.5 py-1.5 text-slate-200 hover:bg-slate-700"
              >
                <FolderPlus className="h-3.5 w-3.5" />
                {L('新建目录', 'New Folder')}
              </button>
              <input
                ref={singleFileInputRef}
                type="file"
                multiple
                className="hidden"
                onChange={(e) => {
                  void handleSingleUpload(e.target.files);
                  e.target.value = '';
                }}
              />
              <input
                ref={singleFolderInputRef}
                type="file"
                multiple
                {...FOLDER_INPUT_ATTRS}
                className="hidden"
                onChange={(e) => {
                  void handleSingleUpload(e.target.files);
                  e.target.value = '';
                }}
              />
              <button
                onClick={() => singleFileInputRef.current?.click()}
                disabled={uploadingSingle || !sftpHostId}
                className="flex items-center gap-1 rounded-lg bg-cyan-600 px-3 py-1.5 font-medium text-white hover:bg-cyan-500 disabled:opacity-40"
              >
                <Upload className="h-3.5 w-3.5" />
                {uploadingSingle ? L('上传中...', 'Uploading...') : L('上传文件', 'Upload Files')}
              </button>
              <button
                onClick={() => singleFolderInputRef.current?.click()}
                disabled={uploadingSingle || !sftpHostId}
                title={L('上传整个文件夹（自动保留子目录结构）', 'Upload entire folder (preserves subdirectories)')}
                className="flex items-center gap-1 rounded-lg border border-cyan-500/40 bg-cyan-600/15 px-3 py-1.5 font-medium text-cyan-300 hover:bg-cyan-600/25 disabled:opacity-40"
              >
                <FolderUp className="h-3.5 w-3.5" />
                {L('上传文件夹', 'Upload Folder')}
              </button>
            </div>
          </div>

          {sftpErr && (
            <div className="flex items-center justify-between border-b border-rose-500/30 bg-rose-500/10 px-4 py-2 text-xs text-rose-300">
              <span>{sftpErr}</span>
              <button onClick={() => setSftpErr('')} className="text-rose-300 hover:text-white">
                <X className="h-3.5 w-3.5" />
              </button>
            </div>
          )}

          {/* Inline 4MB Chunked Upload Progress Banner for >4MB Single-Host Uploads */}
          {sftpChunkedJob && (
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-cyan-500/30 bg-cyan-500/10 px-4 py-2.5 text-xs">
              {(() => {
                const hr = (sftpChunkedJob.hostResults || [])[0];
                const total = Math.max(1, sftpChunkedJob.totalBytes || 1);
                const isClientStage = sftpChunkedJob.status === 'uploading_client';
                const sent = isClientStage
                  ? sftpChunkedJob.uploadedBytes || 0
                  : hr?.sentBytes ?? sftpChunkedJob.uploadedBytes ?? 0;
                const pct =
                  sftpChunkedJob.status === 'completed'
                    ? 100
                    : Math.min(99, Math.round((sent / total) * 100));
                const speed = isClientStage ? clientSpeedBps[sftpChunkedJob.id] || 0 : hr?.speedBps || 0;
                const errText = clientError[sftpChunkedJob.id] || hr?.error;
                return (
                  <>
                    <div className="min-w-[240px] flex-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-semibold text-cyan-200">
                          {isClientStage
                            ? L('分片上传中（阶段 1/2：浏览器 → 控制节点）', 'Chunked Upload (1/2: Browser → Control)')
                            : sftpChunkedJob.status === 'running'
                            ? L('分发中（阶段 2/2：控制节点 → 宿主机 SFTP）', 'Transferring (2/2: Control → Host SFTP)')
                            : sftpChunkedJob.status === 'paused'
                            ? L('分片上传已暂停', 'Chunked Upload Paused')
                            : sftpChunkedJob.status === 'completed'
                            ? L('分片上传已完成', 'Chunked Upload Completed')
                            : L(`分片上传状态：${sftpChunkedJob.status}`, `Chunked Upload: ${sftpChunkedJob.status}`)}
                        </span>
                        <span className="font-mono text-[11px] text-cyan-300">
                          {pct}% ({formatBytes(sent)} / {formatBytes(sftpChunkedJob.totalBytes)})
                          {speed > 0 ? ` · ${formatBytes(speed)}/s` : ''}
                        </span>
                      </div>
                      <div className="mt-1.5 h-1.5 w-full overflow-hidden rounded-full bg-slate-800">
                        <div
                          className={`h-full rounded-full transition-all ${
                            sftpChunkedJob.status === 'completed'
                              ? 'bg-emerald-400'
                              : sftpChunkedJob.status === 'failed'
                              ? 'bg-rose-400'
                              : 'bg-cyan-400'
                          }`}
                          style={{ width: `${Math.max(2, pct)}%` }}
                        />
                      </div>
                      {errText && <div className="mt-1 text-[11px] text-rose-300">{errText}</div>}
                    </div>
                    <div className="flex items-center gap-1.5">
                      {(sftpChunkedJob.status === 'uploading_client' || sftpChunkedJob.status === 'running') && (
                        <button
                          type="button"
                          onClick={() => void pauseJob(sftpChunkedJob.id)}
                          className="rounded-md border border-amber-500/40 bg-amber-500/15 px-2 py-1 text-[11px] text-amber-300 hover:bg-amber-500/25"
                        >
                          {L('暂停', 'Pause')}
                        </button>
                      )}
                      {sftpChunkedJob.status === 'paused' && (
                        <button
                          type="button"
                          onClick={() => void resumeJob(sftpChunkedJob.id)}
                          className="rounded-md border border-emerald-500/40 bg-emerald-500/15 px-2 py-1 text-[11px] text-emerald-300 hover:bg-emerald-500/25"
                        >
                          {L('继续', 'Resume')}
                        </button>
                      )}
                      {(sftpChunkedJob.status === 'uploading_client' ||
                        sftpChunkedJob.status === 'running' ||
                        sftpChunkedJob.status === 'paused') && (
                        <button
                          type="button"
                          onClick={() => void stopJob(sftpChunkedJob.id)}
                          className="rounded-md border border-rose-500/40 bg-rose-500/15 px-2 py-1 text-[11px] text-rose-300 hover:bg-rose-500/25"
                        >
                          {L('停止', 'Stop')}
                        </button>
                      )}
                      <button
                        type="button"
                        onClick={() => {
                          setActiveJobId(sftpChunkedJob.id);
                          setActiveTab('sync');
                          setSearchParams({ tab: 'sync' });
                        }}
                        className="rounded-md border border-slate-700 bg-slate-800 px-2 py-1 text-[11px] text-slate-300 hover:text-white"
                      >
                        {L('任务详情', 'Details')}
                      </button>
                      <button
                        type="button"
                        onClick={() => setSftpChunkedJobId(null)}
                        className="rounded p-1 text-slate-400 hover:text-white"
                      >
                        <X className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  </>
                );
              })()}
            </div>
          )}

          {/* Batch Selection Bar */}
          {selectedPaths.length > 0 && (
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-cyan-500/30 bg-cyan-500/10 px-4 py-2 text-xs">
              <span className="font-medium text-cyan-200">
                {L(`已勾选 ${selectedPaths.length} 项（文件/目录）`, `${selectedPaths.length} item(s) selected`)}
              </span>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={handleDownloadSelected}
                  disabled={downloadingBatch}
                  className="flex items-center gap-1.5 rounded-lg bg-emerald-600 px-3 py-1 font-medium text-white hover:bg-emerald-500 disabled:opacity-50"
                >
                  {downloadingBatch ? (
                    <RefreshCw className="h-3.5 w-3.5 animate-spin" />
                  ) : (
                    <PackageCheck className="h-3.5 w-3.5" />
                  )}
                  {downloadingBatch
                    ? L('正在打包下载...', 'Archiving & downloading...')
                    : L('打包下载 (.zip)', 'Download Archive (.zip)')}
                </button>
                <button
                  type="button"
                  onClick={() => setSelectedPaths([])}
                  className="text-slate-400 hover:text-white"
                >
                  {L('取消选择', 'Clear')}
                </button>
              </div>
            </div>
          )}

          {/* File List Table (supports direct file & folder drag-and-drop) */}
          <div
            onDragEnter={(e) => {
              if (!e.dataTransfer.types.includes('Files') || !sftpHostId) return;
              e.preventDefault();
              sftpDragDepthRef.current += 1;
              setSftpDragOver(true);
            }}
            onDragOver={(e) => {
              if (!e.dataTransfer.types.includes('Files') || !sftpHostId) return;
              e.preventDefault();
              e.dataTransfer.dropEffect = 'copy';
            }}
            onDragLeave={(e) => {
              if (!e.dataTransfer.types.includes('Files')) return;
              e.preventDefault();
              sftpDragDepthRef.current = Math.max(0, sftpDragDepthRef.current - 1);
              if (sftpDragDepthRef.current === 0) setSftpDragOver(false);
            }}
            onDrop={(e) => {
              if (!e.dataTransfer.types.includes('Files') || !sftpHostId) return;
              e.preventDefault();
              sftpDragDepthRef.current = 0;
              setSftpDragOver(false);
              void extractDroppedFiles(e.dataTransfer).then((dropped) => {
                if (dropped.length > 0) {
                  void handleSingleUpload(dropped);
                }
              });
            }}
            className="relative flex-1 overflow-auto"
          >
            {sftpDragOver && (
              <div className="pointer-events-none absolute inset-0 z-20 flex flex-col items-center justify-center bg-slate-950/75 backdrop-blur-[2px]">
                <div className="flex flex-col items-center rounded-2xl border-2 border-dashed border-cyan-400/80 bg-cyan-500/15 px-8 py-6 text-center text-cyan-200">
                  <FolderUp className="mb-2 h-8 w-8" />
                  <div className="text-sm font-semibold">
                    {L('松开上传文件或文件夹到当前目录', 'Drop files or folders to upload here')}
                  </div>
                  <div className="mt-1 font-mono text-xs opacity-90">{curPath}</div>
                </div>
              </div>
            )}
            <table className="w-full text-left text-xs">
              <thead className="sticky top-0 border-b border-slate-800 bg-[#0d1320] text-[11px] text-slate-400">
                <tr>
                  <th className="w-9 px-3 py-2">
                    <input
                      type="checkbox"
                      checked={entries.length > 0 && entries.every((e) => selectedPaths.includes(e.path))}
                      onChange={(e) =>
                        setSelectedPaths(e.target.checked ? entries.map((x) => x.path) : [])
                      }
                      className="accent-cyan-500"
                    />
                  </th>
                  <th className="px-3 py-2">{L('名称', 'Name')}</th>
                  <th className="px-3 py-2">{L('大小', 'Size')}</th>
                  <th className="px-3 py-2">{L('权限', 'Mode')}</th>
                  <th className="px-3 py-2">{L('修改时间', 'Modified')}</th>
                  <th className="px-4 py-2 text-right">{L('操作', 'Actions')}</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {curPath !== '/' && (
                  <tr
                    onClick={() => {
                      const parent = curPath.split('/').slice(0, -1).join('/') || '/';
                      void loadDirectory(sftpHostId, parent);
                    }}
                    className="cursor-pointer hover:bg-slate-800/40"
                  >
                    <td colSpan={6} className="px-4 py-2 font-mono text-slate-400">
                      {L('.. (返回上级目录)', '.. (Parent Directory)')}
                    </td>
                  </tr>
                )}
                {entries.map((entry) => {
                  const isDownloading = downloadingPath === entry.path;
                  return (
                  <tr key={entry.path} className="hover:bg-slate-800/30">
                    <td className="px-3 py-2">
                      <input
                        type="checkbox"
                        checked={selectedPaths.includes(entry.path)}
                        onChange={() => toggleSelectPath(entry.path)}
                        className="accent-cyan-500"
                      />
                    </td>
                    <td className="px-3 py-2">
                      <button
                        onClick={() =>
                          entry.isDir
                            ? loadDirectory(sftpHostId, entry.path)
                            : handleOpenEditor(entry)
                        }
                        className="flex items-center gap-2 text-left hover:text-cyan-300"
                      >
                        {entry.isDir ? (
                          <Folder className="h-4 w-4 shrink-0 text-amber-400" />
                        ) : (
                          <FileIcon className="h-4 w-4 shrink-0 text-slate-400" />
                        )}
                        <span className="font-mono text-slate-200">{entry.name}</span>
                      </button>
                    </td>
                    <td className="px-3 py-2 font-mono text-slate-400">
                      {entry.isDir ? '-' : formatBytes(entry.size)}
                    </td>
                    <td className="px-3 py-2">
                      <button
                        onClick={() => handleChmod(entry)}
                        title={L('点击修改权限', 'Click to chmod')}
                        className="font-mono text-[11px] text-slate-400 hover:text-cyan-300"
                      >
                        {entry.mode}
                      </button>
                    </td>
                    <td className="px-3 py-2 font-mono text-[11px] text-slate-500">
                      {formatTime(entry.modTime)}
                    </td>
                    <td className="px-4 py-2">
                      <div className="flex items-center justify-end gap-1">
                        {!entry.isDir && (
                          <button
                            onClick={() => handleOpenEditor(entry)}
                            title={L('在线编辑', 'Edit online')}
                            className="rounded p-1 text-slate-400 hover:bg-slate-800 hover:text-cyan-400"
                          >
                            <Edit3 className="h-3.5 w-3.5" />
                          </button>
                        )}
                        <button
                          type="button"
                          onClick={() => handleDownloadEntry(entry)}
                          disabled={isDownloading}
                          title={
                            entry.isDir
                              ? L('打包下载整个目录 (.zip)', 'Download directory as .zip')
                              : L('下载文件', 'Download file')
                          }
                          className="flex items-center gap-1 rounded px-1.5 py-1 text-[11px] text-emerald-400 hover:bg-emerald-500/15 hover:text-emerald-300 disabled:opacity-50"
                        >
                          {isDownloading ? (
                            <RefreshCw className="h-3.5 w-3.5 animate-spin" />
                          ) : (
                            <Download className="h-3.5 w-3.5" />
                          )}
                          <span className="hidden sm:inline">
                            {entry.isDir ? L('打包下载', 'Zip') : L('下载', 'Download')}
                          </span>
                        </button>
                        <button
                          onClick={() => handleRemove(entry)}
                          title={L('删除', 'Delete')}
                          className="rounded p-1 text-slate-400 hover:bg-slate-800 hover:text-rose-400"
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </button>
                      </div>
                    </td>
                  </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* TAB 2: Multi-Machine Sync Upload Center */}
      {activeTab === 'sync' && (
        <div className="grid min-h-0 flex-1 grid-cols-1 gap-4 overflow-y-auto lg:grid-cols-12">
          {/* Left: Upload Form */}
          <form
            onSubmit={handleStartMultiUpload}
            className="flex flex-col space-y-4 rounded-xl border border-slate-800 bg-[#101725] p-4 lg:col-span-5"
          >
            <h2 className="text-sm font-bold text-white">
              {L('1. 选择目标服务器集群 / 主机', '1. Select Target Cluster / Hosts')}
            </h2>
            <HostMultiSelect
              clusters={clusters}
              hosts={hosts}
              selectedIds={syncHostIds}
              onChange={setSyncHostIds}
              maxHeightClass="max-h-44"
            />

            <div>
              <div className="mb-1.5 text-xs font-medium text-slate-300">
                {L('2. 选择上传文件或文件夹（支持文件/文件夹拖拽）', '2. Select Files or Folder (Drag & Drop Supported)')}
              </div>
              <div
                onDragOver={(e) => e.preventDefault()}
                onDrop={(e) => {
                  e.preventDefault();
                  void extractDroppedFiles(e.dataTransfer).then((dropped) => {
                    if (dropped.length > 0) {
                      setSelectedFiles((prev) => [...prev, ...dropped]);
                    }
                  });
                }}
                className="flex flex-col items-center justify-center rounded-xl border-2 border-dashed border-slate-700 bg-slate-900/50 p-5 text-center transition-colors hover:border-cyan-500/60"
              >
                <FolderUp className="mb-2 h-7 w-7 text-cyan-400" />
                <div className="text-xs font-medium text-slate-200">
                  {L('拖拽文件或整个文件夹到此处，或点击下方按钮选择', 'Drag & drop files or entire folders here, or pick below')}
                </div>
                <div className="mt-2.5 flex flex-wrap items-center justify-center gap-2">
                  <button
                    type="button"
                    onClick={() => multiFileInputRef.current?.click()}
                    className="flex items-center gap-1.5 rounded-lg bg-cyan-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-cyan-500"
                  >
                    <Upload className="h-3.5 w-3.5" />
                    {L('选择文件', 'Select Files')}
                  </button>
                  <button
                    type="button"
                    onClick={() => multiFolderInputRef.current?.click()}
                    className="flex items-center gap-1.5 rounded-lg border border-cyan-500/40 bg-cyan-500/15 px-3 py-1.5 text-xs font-medium text-cyan-300 hover:bg-cyan-500/25"
                  >
                    <FolderUp className="h-3.5 w-3.5" />
                    {L('选择文件夹', 'Select Folder')}
                  </button>
                </div>
                <div className="mt-2 text-[11px] text-slate-500">
                  {L(
                    '支持保留嵌套目录结构、4MB 分片断点续传与后台任务；多机上传默认经单台机器中转节省带宽',
                    'Preserves nested directories with 4MB chunked resumable upload & single-host LAN relay'
                  )}
                </div>
                <input
                  ref={multiFileInputRef}
                  type="file"
                  multiple
                  className="hidden"
                  onChange={(e) => {
                    if (e.target.files?.length) {
                      setSelectedFiles((prev) => [...prev, ...Array.from(e.target.files!)]);
                    }
                    e.target.value = '';
                  }}
                />
                <input
                  ref={multiFolderInputRef}
                  type="file"
                  multiple
                  {...FOLDER_INPUT_ATTRS}
                  className="hidden"
                  onChange={(e) => {
                    if (e.target.files?.length) {
                      setSelectedFiles((prev) => [...prev, ...Array.from(e.target.files!)]);
                    }
                    e.target.value = '';
                  }}
                />
              </div>

              {selectedFiles.length > 0 && (
                <div className="mt-2">
                  <div className="mb-1 flex items-center justify-between text-[11px] text-slate-400">
                    <span>
                      {L(
                        `已选 ${selectedFiles.length} 个文件 · 共 ${formatBytes(selectedFiles.reduce((s, f) => s + f.size, 0))}`,
                        `${selectedFiles.length} file(s) · ${formatBytes(selectedFiles.reduce((s, f) => s + f.size, 0))}`
                      )}
                    </span>
                    <button
                      type="button"
                      onClick={() => setSelectedFiles([])}
                      className="text-slate-400 hover:text-rose-400"
                    >
                      {L('清空列表', 'Clear all')}
                    </button>
                  </div>
                  <div className="max-h-28 space-y-1 overflow-y-auto">
                    {selectedFiles.map((f, idx) => {
                      const rel = getFileRelativePath(f);
                      return (
                        <div
                          key={`${rel}-${idx}`}
                          className="flex items-center justify-between rounded-lg bg-slate-900 px-2.5 py-1.5 text-xs"
                        >
                          <span title={rel} className="truncate font-mono text-slate-200">{rel}</span>
                          <div className="flex shrink-0 items-center gap-2">
                            <span className="font-mono text-[11px] text-slate-400">{formatBytes(f.size)}</span>
                            <button
                              type="button"
                              onClick={() => setSelectedFiles((list) => list.filter((_, i) => i !== idx))}
                              className="text-slate-500 hover:text-rose-400"
                            >
                              <X className="h-3.5 w-3.5" />
                            </button>
                          </div>
                        </div>
                      );
                    })}
                  </div>
                </div>
              )}
            </div>

            <div className="grid grid-cols-2 gap-3 text-xs">
              <div className="col-span-2">
                <label className="mb-1 block text-slate-300">
                  {L('远端目标目录（不存在将自动创建）', 'Remote Target Directory (auto-created if missing)')}
                </label>
                <input
                  value={targetDir}
                  onChange={(e) => setTargetDir(e.target.value)}
                  required
                  className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 font-mono text-white"
                />
              </div>
              <div>
                <label className="mb-1 block text-slate-300">{L('同名文件策略', 'Conflict Policy')}</label>
                <select
                  value={conflictPolicy}
                  onChange={(e) => setConflictPolicy(e.target.value as 'overwrite' | 'skip')}
                  className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-white"
                >
                  <option value="overwrite">{L('覆盖已有文件', 'Overwrite existing')}</option>
                  <option value="skip">{L('跳过已存在文件', 'Skip existing')}</option>
                </select>
              </div>
              <div>
                <label className="mb-1 block text-slate-300">{L('文件权限 / 并发数', 'Chmod / Concurrency')}</label>
                <div className="flex gap-2">
                  <input
                    value={fileMode}
                    onChange={(e) => setFileMode(e.target.value)}
                    placeholder={L('如 0755', 'e.g. 0755')}
                    className="w-1/2 rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-2 font-mono text-white"
                  />
                  <input
                    type="number"
                    min={1}
                    max={32}
                    value={concurrency}
                    onChange={(e) => setConcurrency(Number(e.target.value))}
                    className="w-1/2 rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-2 font-mono text-white"
                  />
                </div>
              </div>
              {syncHostIds.length > 1 && (
                <div className="col-span-2 space-y-2 rounded-xl border border-amber-500/25 bg-amber-500/5 p-3">
                  <div className="flex items-center justify-between gap-2">
                    <span className="flex items-center gap-1.5 font-medium text-amber-200">
                      <Network className="h-3.5 w-3.5 text-amber-400" />
                      {L('多机带宽优化策略', 'Multi-Host Transfer Mode')}
                    </span>
                    <div className="flex rounded-lg border border-slate-800 bg-slate-950 p-0.5 text-[11px]">
                      <button
                        type="button"
                        onClick={() => setRelayMode('relay')}
                        className={`rounded px-2 py-0.5 font-medium ${
                          relayMode === 'relay' ? 'bg-amber-500/25 text-amber-200' : 'text-slate-400 hover:text-white'
                        }`}
                      >
                        {L('单机中转 (推荐)', 'Single Relay')}
                      </button>
                      <button
                        type="button"
                        onClick={() => setRelayMode('direct')}
                        className={`rounded px-2 py-0.5 font-medium ${
                          relayMode === 'direct' ? 'bg-cyan-600/30 text-cyan-200' : 'text-slate-400 hover:text-white'
                        }`}
                      >
                        {L('控制端直传', 'Direct')}
                      </button>
                    </div>
                  </div>
                  {relayMode === 'relay' && (
                    <div className="space-y-1">
                      <div className="text-[11px] text-slate-400">
                        {L(
                          '仅上传 1 份到中转机，再由中转机经集群内网断点续传分发到其他目标主机（若内网不可达则自动降级为单路串行续传）。',
                          'Uploads once to a relay host, then pushes over cluster LAN to remaining hosts (auto-falls back to serialized resumable SFTP if unreachable).'
                        )}
                      </div>
                      <select
                        value={relayHostId}
                        onChange={(e) => setRelayHostId(e.target.value)}
                        className="w-full rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-white"
                      >
                        <option value="">{L('自动选择首个目标主机作为中转机', 'Auto-select first target host as relay')}</option>
                        {hosts.map((h) => (
                          <option key={h.id} value={h.id}>
                            {L('指定中转机', 'Relay')}: {h.name} ({h.host})
                          </option>
                        ))}
                      </select>
                    </div>
                  )}
                </div>
              )}

              <div className="col-span-2">
                <div className="mb-1 flex items-center justify-between">
                  <label className="text-slate-300">
                    {L('上传后置命令（可选，在目标目录中自动执行）', 'Post-Upload Command (optional, runs in target dir)')}
                  </label>
                  <label className="flex cursor-pointer items-center gap-1.5 text-[11px] text-amber-300">
                    <input
                      type="checkbox"
                      checked={postUseSudo}
                      onChange={(e) => setPostUseSudo(e.target.checked)}
                      className="accent-amber-500"
                    />
                    {L('以 sudo 提权执行', 'Run with sudo')}
                  </label>
                </div>
                <input
                  value={postCommand}
                  onChange={(e) => setPostCommand(e.target.value)}
                  placeholder={L(
                    '例如：tar -xzf release.tar.gz && systemctl restart myapp',
                    'e.g. tar -xzf release.tar.gz && systemctl restart myapp'
                  )}
                  className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 font-mono text-white"
                />
              </div>
            </div>

            <button
              type="submit"
              disabled={submittingJob || syncHostIds.length === 0 || selectedFiles.length === 0}
              className="flex w-full items-center justify-center gap-2 rounded-xl bg-gradient-to-r from-cyan-600 to-blue-600 py-2.5 text-xs font-semibold text-white shadow-lg shadow-cyan-600/20 hover:from-cyan-500 hover:to-blue-500 disabled:opacity-40"
            >
              <Upload className="h-4 w-4" />
              {submittingJob
                ? L('正在初始化后台断点续传任务...', 'Initializing resumable transfer job...')
                : L(
                    `启动后台断点上传 → ${syncHostIds.length} 台主机 (${selectedFiles.length} 个文件)`,
                    `Start Background Upload → ${syncHostIds.length} Host(s) (${selectedFiles.length} File(s))`
                  )}
            </button>
          </form>

          {/* Hidden file picker for resuming Stage-1 after browser page reload */}
          <input
            ref={resumeFileInputRef}
            type="file"
            multiple
            className="hidden"
            onChange={(e) => {
              const picked = Array.from(e.target.files || []);
              if (reselectJobId && picked.length > 0) {
                void resumeJob(reselectJobId, picked).catch((err: any) => toast.error(err.message));
              }
              setReselectJobId(null);
              e.target.value = '';
            }}
          />

          {/* Right: Live Progress & Background Task Controls + History */}
          <div className="flex flex-col space-y-4 lg:col-span-7">
            <div className="rounded-xl border border-slate-800 bg-[#101725] p-4">
              <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
                <h2 className="text-sm font-bold text-white">
                  {L('后台传输任务监控与控制', 'Background Transfer Monitor & Controls')}
                </h2>
                {activeJob && (
                  <div className="flex flex-wrap items-center gap-1.5">
                    {(activeJob.status === 'uploading_client' || activeJob.status === 'running') && (
                      <button
                        type="button"
                        onClick={() => handlePauseJob(activeJob)}
                        className="flex items-center gap-1 rounded-lg border border-amber-500/40 bg-amber-500/15 px-2.5 py-1 text-xs font-medium text-amber-200 hover:bg-amber-500/25"
                      >
                        <Pause className="h-3.5 w-3.5" />
                        {L('暂停', 'Pause')}
                      </button>
                    )}
                    {(activeJob.status === 'paused' ||
                      activeJob.status === 'stopped' ||
                      activeJob.status === 'partial_failed' ||
                      activeJob.status === 'failed') && (
                      <button
                        type="button"
                        onClick={() => handleResumeJob(activeJob)}
                        className="flex items-center gap-1 rounded-lg bg-emerald-600 px-2.5 py-1 text-xs font-medium text-white hover:bg-emerald-500"
                      >
                        <Play className="h-3.5 w-3.5" />
                        {L('断点恢复', 'Resume')}
                      </button>
                    )}
                    {(activeJob.status === 'uploading_client' ||
                      activeJob.status === 'running' ||
                      activeJob.status === 'paused') && (
                      <button
                        type="button"
                        onClick={() => handleStopJob(activeJob)}
                        className="flex items-center gap-1 rounded-lg border border-rose-500/40 bg-rose-500/15 px-2.5 py-1 text-xs font-medium text-rose-200 hover:bg-rose-500/25"
                      >
                        <Square className="h-3 w-3 fill-current" />
                        {L('停止', 'Stop')}
                      </button>
                    )}
                    {activeJob.hostResults?.some((hr) => hr.status === 'failed') &&
                      activeJob.status !== 'running' &&
                      activeJob.status !== 'uploading_client' && (
                        <button
                          type="button"
                          onClick={() => handleRetryJob(activeJob)}
                          className="flex items-center gap-1 rounded-lg bg-amber-600 px-2.5 py-1 text-xs font-medium text-white hover:bg-amber-500"
                        >
                          <RotateCw className="h-3.5 w-3.5" />
                          {L('重试失败', 'Retry Failed')}
                        </button>
                      )}
                  </div>
                )}
              </div>

              {!activeJob ? (
                <div className="py-10 text-center text-xs text-slate-500">
                  {L(
                    '在左侧选择目标主机与文件并启动后台任务，支持随时暂停、断点恢复、停止及切换页面不中断',
                    'Select target hosts and files on the left to start a resumable background transfer.'
                  )}
                </div>
              ) : (
                <div className="space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg bg-slate-900/70 px-3 py-2 text-xs">
                    <div className="min-w-0 font-mono text-slate-300">
                      {L('目标目录', 'Target')}: <span className="text-cyan-300">{activeJob.targetDir}</span> ·{' '}
                      {L('文件', 'Files')}: {activeJob.files.map((f) => f.name).join(', ')} (
                      {formatBytes(activeJob.totalBytes)})
                    </div>
                    <div className="flex shrink-0 items-center gap-1.5">
                      {activeJob.relayMode === 'relay' && activeJob.relayHostName && (
                        <span className="flex items-center gap-1 rounded bg-amber-500/20 px-2 py-0.5 text-[10px] font-medium text-amber-300">
                          <Network className="h-3 w-3" />
                          {L(`中转机: ${activeJob.relayHostName}`, `Relay: ${activeJob.relayHostName}`)}
                        </span>
                      )}
                      <span
                        className={`rounded px-2 py-0.5 font-mono text-[10px] font-medium ${
                          activeJob.status === 'completed'
                            ? 'bg-emerald-500/20 text-emerald-300'
                            : activeJob.status === 'paused'
                            ? 'bg-amber-500/20 text-amber-300'
                            : activeJob.status === 'stopped' || activeJob.status === 'failed'
                            ? 'bg-rose-500/20 text-rose-300'
                            : 'bg-cyan-500/20 text-cyan-300'
                        }`}
                      >
                        {formatJobStatus(activeJob.status)}
                      </span>
                    </div>
                  </div>

                  {/* Stage 1: Browser -> Control Node Resumable Chunk Upload Progress */}
                  {(() => {
                    const uploaded = activeJob.uploadedBytes ?? activeJob.totalBytes;
                    const cPct =
                      activeJob.totalBytes > 0
                        ? Math.min(100, Math.round((uploaded / activeJob.totalBytes) * 100))
                        : 100;
                    const cSpeed = clientSpeedBps[activeJob.id] || 0;
                    const cErr = clientError[activeJob.id];
                    const stage1Incomplete = uploaded < activeJob.totalBytes;
                    if (!stage1Incomplete && activeJob.status !== 'uploading_client' && !cErr) {
                      return null;
                    }
                    return (
                      <div className="rounded-xl border border-indigo-500/30 bg-indigo-500/5 p-3 text-xs">
                        <div className="mb-1.5 flex items-center justify-between gap-2">
                          <span className="font-medium text-indigo-200">
                            {L('阶段 1：浏览器 → 控制端分片断点上传', 'Stage 1: Browser → Control Node Chunked Upload')}
                          </span>
                          <span className="font-mono text-[11px] text-indigo-200">
                            {cSpeed > 0 && `${formatBps(cSpeed)} · `}
                            {cPct}% ({formatBytes(uploaded)} / {formatBytes(activeJob.totalBytes)})
                          </span>
                        </div>
                        <div className="h-1.5 overflow-hidden rounded-full bg-slate-800">
                          <div
                            className={`h-full transition-all ${
                              activeJob.status === 'paused' ? 'bg-amber-400' : 'bg-indigo-400'
                            }`}
                            style={{ width: `${cPct}%` }}
                          />
                        </div>
                        {cErr && <div className="mt-1.5 font-mono text-[11px] text-rose-400">{cErr}</div>}
                      </div>
                    );
                  })()}

                  {/* Stage 2: Per-Host Resumable Distribution Cards */}
                  <div className="max-h-72 space-y-2 overflow-y-auto pr-1">
                    {(activeJob.hostResults || []).map((hr) => {
                      const p =
                        hr.totalBytes > 0
                          ? Math.min(100, Math.round((hr.sentBytes / hr.totalBytes) * 100))
                          : hr.status === 'success'
                          ? 100
                          : 0;
                      const relayBadge = formatViaRelayBadge(hr.viaRelay);
                      return (
                        <div
                          key={hr.hostId}
                          className="rounded-xl border border-slate-800 bg-[#0d1421] p-3 text-xs"
                        >
                          <div className="mb-1.5 flex flex-wrap items-center justify-between gap-1.5">
                            <div className="flex items-center gap-2">
                              {hr.status === 'success' ? (
                                <CheckCircle2 className="h-4 w-4 text-emerald-400" />
                              ) : hr.status === 'failed' || hr.status === 'stopped' ? (
                                <XCircle className="h-4 w-4 text-rose-400" />
                              ) : hr.status === 'paused' ? (
                                <Pause className="h-3.5 w-3.5 text-amber-400" />
                              ) : hr.status === 'pending' ? (
                                <span className="h-2.5 w-2.5 rounded-full bg-slate-600" />
                              ) : (
                                <RefreshCw className="h-3.5 w-3.5 animate-spin text-cyan-400" />
                              )}
                              <span className="font-semibold text-white">{hr.hostName}</span>
                              <span className="font-mono text-[11px] text-slate-500">{hr.hostAddr}</span>
                              {relayBadge && (
                                <span className={`rounded px-1.5 py-0.2 text-[10px] ${relayBadge.cls}`}>
                                  {relayBadge.text}
                                </span>
                              )}
                            </div>
                            <div className="font-mono text-[11px] text-slate-300">
                              {hr.status === 'uploading' && hr.speedBps > 0 && `${formatBps(hr.speedBps)} · `}
                              {p}% ({formatBytes(hr.sentBytes)} / {formatBytes(hr.totalBytes)})
                            </div>
                          </div>
                          <div className="h-1.5 overflow-hidden rounded-full bg-slate-800">
                            <div
                              className={`h-full transition-all ${
                                hr.status === 'failed' || hr.status === 'stopped'
                                  ? 'bg-rose-500'
                                  : hr.status === 'paused'
                                  ? 'bg-amber-400'
                                  : hr.status === 'success'
                                  ? 'bg-emerald-500'
                                  : 'bg-cyan-500'
                              }`}
                              style={{ width: `${p}%` }}
                            />
                          </div>
                          {hr.error && <div className="mt-1.5 font-mono text-[11px] text-rose-400">{hr.error}</div>}
                          {hr.postOutput && (
                            <pre className="mt-1.5 max-h-20 overflow-auto rounded bg-slate-950 p-2 font-mono text-[10px] text-slate-300">
                              {hr.postOutput}
                            </pre>
                          )}
                        </div>
                      );
                    })}
                  </div>
                </div>
              )}
            </div>

            {/* Transfer History */}
            <div className="flex-1 rounded-xl border border-slate-800 bg-[#101725] p-4">
              <h2 className="mb-3 text-sm font-bold text-white">{L('后台任务与历史分发记录', 'Background Jobs & Transfer History')}</h2>
              {jobHistory.length === 0 ? (
                <div className="py-6 text-center text-xs text-slate-500">{L('暂无分发历史', 'No transfer history yet')}</div>
              ) : (
                <div className="space-y-1.5">
                  {jobHistory.map((j) => (
                    <div
                      key={j.id}
                      onClick={() => setActiveJobId(j.id)}
                      className={`group flex cursor-pointer items-center justify-between gap-2 rounded-lg px-3 py-2 text-xs transition-colors ${
                        activeJob?.id === j.id
                          ? 'bg-cyan-500/15 ring-1 ring-cyan-500/40'
                          : 'bg-slate-900/60 hover:bg-slate-800/70'
                      }`}
                    >
                      <div className="min-w-0">
                        <div className="truncate font-medium text-slate-200">
                          {j.files.map((f) => f.name).join(', ')} →{' '}
                          <span className="font-mono text-cyan-300">{j.targetDir}</span>
                        </div>
                        <div className="text-[11px] text-slate-500">
                          {L(`${j.hostResults?.length || 0} 台主机`, `${j.hostResults?.length || 0} host(s)`)}
                          {j.relayMode === 'relay' && j.relayHostName
                            ? ` · ${L(`中转:${j.relayHostName}`, `relay:${j.relayHostName}`)}`
                            : ''}{' '}
                          · {formatBytes(j.totalBytes)} · {formatTime(j.createdAt)}
                        </div>
                      </div>
                      <div className="flex shrink-0 items-center gap-1">
                        {(j.status === 'uploading_client' || j.status === 'running') && (
                          <button
                            type="button"
                            onClick={(e) => {
                              e.stopPropagation();
                              void handlePauseJob(j);
                            }}
                            title={L('暂停', 'Pause')}
                            className="rounded p-1 text-amber-300 hover:bg-amber-500/20"
                          >
                            <Pause className="h-3.5 w-3.5" />
                          </button>
                        )}
                        {(j.status === 'paused' || j.status === 'stopped' || j.status === 'partial_failed') && (
                          <button
                            type="button"
                            onClick={(e) => {
                              e.stopPropagation();
                              void handleResumeJob(j);
                            }}
                            title={L('断点恢复', 'Resume')}
                            className="rounded p-1 text-emerald-400 hover:bg-emerald-500/20"
                          >
                            <Play className="h-3.5 w-3.5" />
                          </button>
                        )}
                        {(j.status === 'uploading_client' || j.status === 'running' || j.status === 'paused') && (
                          <button
                            type="button"
                            onClick={(e) => {
                              e.stopPropagation();
                              void handleStopJob(j);
                            }}
                            title={L('停止', 'Stop')}
                            className="rounded p-1 text-rose-400 hover:bg-rose-500/20"
                          >
                            <Square className="h-3 w-3 fill-current" />
                          </button>
                        )}
                        <span className="rounded bg-slate-800 px-2 py-0.5 font-mono text-[10px] text-slate-300">
                          {formatJobStatus(j.status)}
                        </span>
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            void handleDeleteJob(j);
                          }}
                          title={L('删除记录', 'Delete')}
                          className="hidden rounded p-1 text-slate-500 hover:bg-rose-500/15 hover:text-rose-400 group-hover:block"
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </button>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* TAB 3: Multi-Host Batch Download */}
      {activeTab === 'download' && (
        <div className="flex min-h-0 flex-1 overflow-y-auto">
          <form
            onSubmit={handleStartMultiDownload}
            className="mx-auto flex w-full max-w-3xl flex-col space-y-4 self-start rounded-xl border border-slate-800 bg-[#101725] p-5"
          >
            <div>
              <h2 className="flex items-center gap-2 text-sm font-bold text-white">
                <FolderDown className="h-4 w-4 text-emerald-400" />
                {L('多机批量文件/目录下载（自动打包为 .zip）', 'Multi-Host Batch File / Directory Download (.zip)')}
              </h2>
              <p className="mt-1 text-xs text-slate-400">
                {L(
                  '从多台服务器同时拉取指定文件或整个目录（如日志、配置文件、巡检产出），自动按主机名分目录打包下载，并附带 _summary.txt 拉取结果报告。',
                  'Collect a file or entire directory (logs, configs, artifacts) from multiple hosts into one .zip organized by host name, including a _summary.txt report.'
                )}
              </p>
            </div>

            <div>
              <div className="mb-1.5 text-xs font-medium text-slate-300">
                {L('1. 选择要拉取文件的主机 / 集群', '1. Select Source Hosts / Clusters')}
              </div>
              <HostMultiSelect
                clusters={clusters}
                hosts={hosts}
                selectedIds={dlHostIds}
                onChange={setDlHostIds}
                maxHeightClass="max-h-56"
              />
            </div>

            <div className="text-xs">
              <label className="mb-1 block font-medium text-slate-300">
                {L('2. 远端文件或目录路径（支持 ~ 主目录路径）', '2. Remote File or Directory Path (supports ~)')}
              </label>
              <input
                value={dlRemotePath}
                onChange={(e) => setDlRemotePath(e.target.value)}
                required
                placeholder={L('例如：/var/log/nginx 或 /etc/hosts 或 ~/app/config.yaml', 'e.g. /var/log/nginx or /etc/hosts or ~/app/config.yaml')}
                className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 font-mono text-white focus:border-cyan-500 focus:outline-none"
              />
            </div>

            {dlFeedback && (
              <div
                className={`rounded-lg border px-3 py-2 text-xs ${
                  dlFeedback.ok
                    ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300'
                    : 'border-rose-500/40 bg-rose-500/10 text-rose-300'
                }`}
              >
                {dlFeedback.msg}
              </div>
            )}

            <button
              type="submit"
              disabled={dlRunning || dlHostIds.length === 0 || !dlRemotePath.trim()}
              className="flex w-full items-center justify-center gap-2 rounded-xl bg-gradient-to-r from-emerald-600 to-cyan-600 py-2.5 text-xs font-semibold text-white shadow-lg shadow-emerald-600/20 hover:from-emerald-500 hover:to-cyan-500 disabled:opacity-40"
            >
              {dlRunning ? <RefreshCw className="h-4 w-4 animate-spin" /> : <Download className="h-4 w-4" />}
              {dlRunning
                ? L('正在从各主机拉取并打包 .zip...', 'Collecting from hosts & building .zip...')
                : L(
                    `从 ${dlHostIds.length} 台主机打包下载 (.zip)`,
                    `Download from ${dlHostIds.length} Host(s) (.zip)`
                  )}
            </button>
          </form>
        </div>
      )}

      {/* Inline File Editor Modal */}
      {editingFile && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4">
          <div className="flex h-[80vh] w-full max-w-4xl flex-col rounded-2xl border border-slate-700 bg-[#0e1420] shadow-2xl">
            <div className="flex items-center justify-between border-b border-slate-800 px-4 py-3">
              <span className="font-mono text-xs font-semibold text-cyan-300">{editingFile.path}</span>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => {
                    const name = editingFile.path.split('/').pop() || 'file';
                    void api
                      .download(`/api/files/${sftpHostId}/download?path=${encodeURIComponent(editingFile.path)}`, {
                        fallbackFilename: name,
                      })
                      .catch((err: any) => toast.error(err.message));
                  }}
                  className="flex items-center gap-1.5 rounded-lg border border-emerald-500/40 bg-emerald-500/15 px-3 py-1.5 text-xs font-medium text-emerald-300 hover:bg-emerald-500/25"
                >
                  <Download className="h-3.5 w-3.5" />
                  {L('下载', 'Download')}
                </button>
                <button
                  onClick={handleSaveEditor}
                  disabled={savingFile}
                  className="flex items-center gap-1.5 rounded-lg bg-cyan-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-cyan-500"
                >
                  <Save className="h-3.5 w-3.5" />
                  {savingFile ? L('保存中...', 'Saving...') : L('保存回远端', 'Save to Host')}
                </button>
                <button onClick={() => setEditingFile(null)} className="text-slate-400 hover:text-white">
                  <X className="h-4 w-4" />
                </button>
              </div>
            </div>
            <textarea
              value={editingFile.content}
              onChange={(e) => setEditingFile({ ...editingFile, content: e.target.value })}
              spellCheck={false}
              className="flex-1 resize-none bg-[#090d14] p-4 font-mono text-xs leading-relaxed text-slate-100 focus:outline-none"
            />
          </div>
        </div>
      )}
    </div>
  );
};
