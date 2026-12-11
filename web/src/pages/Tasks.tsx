import React, { useEffect, useState } from 'react';
import {
  BookOpen,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Circle,
  ListChecks,
  MinusCircle,
  Play,
  Plus,
  RefreshCw,
  Save,
  Shield,
  Terminal as TerminalIcon,
  Trash2,
  XCircle,
} from 'lucide-react';
import { api, buildWsUrl } from '../api/client';
import { HostMultiSelect } from '../components/HostMultiSelect';
import { useI18n } from '../i18n';
import { useAppStore } from '../stores/appStore';
import { confirmDialog, toast } from '../stores/feedbackStore';
import type { Playbook, TaskHostResult, TaskRun } from '../types';
import { formatTime } from '../utils/format';

export const TasksPage: React.FC = () => {
  const {
    hosts,
    clusters,
    preselectedHostIds,
    setPreselectedHostIds,
    pendingPlaybook,
    setPendingPlaybook,
  } = useAppStore();
  const { locale, L } = useI18n();

  const [playbooks, setPlaybooks] = useState<Playbook[]>([]);
  const [selectedPlaybook, setSelectedPlaybook] = useState<Playbook | null>(null);
  const [tasks, setTasks] = useState<TaskRun[]>([]);
  const [activeTask, setActiveTask] = useState<TaskRun | null>(null);
  const [selectedOutputHostId, setSelectedOutputHostId] = useState<string>('');

  const [selectedHostIds, setSelectedHostIds] = useState<string[]>([]);
  const [taskName, setTaskName] = useState('');
  const [command, setCommand] = useState('hostname && uname -a && uptime');
  const [concurrency, setConcurrency] = useState(10);
  const [useSudo, setUseSudo] = useState(false);
  const [running, setRunning] = useState(false);
  const [viewMode, setViewMode] = useState<'todo' | 'terminal'>('todo');
  const [expandedSteps, setExpandedSteps] = useState<Record<string, boolean>>({});

  // New playbook modal
  const [showSavePb, setShowSavePb] = useState(false);
  const [pbForm, setPbForm] = useState({ name: '', category: 'custom', description: '' });

  const loadData = async () => {
    const [pbs, tks] = await Promise.all([
      api.get<Playbook[]>('/api/playbooks'),
      api.get<TaskRun[]>('/api/tasks'),
    ]);
    const list = pbs || [];
    setPlaybooks(list);
    setSelectedPlaybook((prev) =>
      prev ? list.find((p) => p.id === prev.id) || prev : null
    );
    setTasks(tks || []);
  };

  useEffect(() => {
    void loadData();
  }, [locale]);

  useEffect(() => {
    if (preselectedHostIds.length > 0) {
      setSelectedHostIds(preselectedHostIds);
      setPreselectedHostIds([]);
    }
  }, [preselectedHostIds, setPreselectedHostIds]);

  useEffect(() => {
    if (pendingPlaybook) {
      setSelectedPlaybook(pendingPlaybook);
      setTaskName(pendingPlaybook.name);
      setCommand(pendingPlaybook.script);
      setPendingPlaybook(null);
    }
  }, [pendingPlaybook, setPendingPlaybook]);

  // Live stream active task over WebSocket
  useEffect(() => {
    if (!activeTask || activeTask.status !== 'running') return;
    let disposed = false;
    let ws: WebSocket | null = null;
    void buildWsUrl(`/api/ws/tasks/${activeTask.id}`)
      .then((wsUrl) => {
        if (disposed) return;
        ws = new WebSocket(wsUrl);
        ws.onmessage = (ev) => {
          try {
            const msg = JSON.parse(ev.data);
            if (msg.type === 'snapshot' && msg.task) {
              setActiveTask(msg.task);
            } else if (msg.type === 'host_start' && msg.hostResult) {
              updateHostRes(msg.hostResult);
            } else if (msg.type === 'host_output') {
              setActiveTask((prev) => {
                if (!prev || prev.id !== msg.taskId) return prev;
                return {
                  ...prev,
                  hostResults: (prev.hostResults || []).map((hr) =>
                    hr.hostId === msg.hostId ? { ...hr, output: (hr.output || '') + msg.chunk } : hr
                  ),
                };
              });
            } else if (msg.type === 'host_steps' && Array.isArray(msg.steps)) {
              setActiveTask((prev) => {
                if (!prev || prev.id !== msg.taskId) return prev;
                return {
                  ...prev,
                  hostResults: (prev.hostResults || []).map((hr) =>
                    hr.hostId === msg.hostId ? { ...hr, steps: msg.steps } : hr
                  ),
                };
              });
            } else if (msg.type === 'host_done' && msg.hostResult) {
              updateHostRes(msg.hostResult);
            } else if (msg.type === 'task_done') {
              setActiveTask((prev) =>
                prev
                  ? {
                      ...prev,
                      status: msg.taskStatus,
                      successNum: msg.successNum,
                      failedNum: msg.failedNum,
                    }
                  : prev
              );
              void loadData();
            }
          } catch {
            // ignore
          }
        };
      })
      .catch(() => {
        // ignore
      });
    return () => {
      disposed = true;
      ws?.close();
    };
  }, [activeTask?.id, activeTask?.status]);

  const updateHostRes = (hr: TaskHostResult) => {
    setActiveTask((prev) => {
      if (!prev) return prev;
      const list = [...(prev.hostResults || [])];
      const idx = list.findIndex((x) => x.hostId === hr.hostId);
      if (idx >= 0) list[idx] = { ...list[idx], ...hr };
      else list.push(hr);
      return { ...prev, hostResults: list };
    });
  };

  const handleExec = async () => {
    if (selectedHostIds.length === 0) {
      toast.warning(L('请至少选择一台目标主机', 'Please select at least one target host'));
      return;
    }
    if (!command.trim()) return;
    setRunning(true);
    try {
      const task = await api.post<TaskRun>('/api/tasks/exec', {
        name: taskName,
        command,
        playbookId: selectedPlaybook?.id || '',
        hostIds: selectedHostIds,
        concurrency,
        timeoutSec: 300,
        useSudo,
      });
      setActiveTask(task);
      setSelectedOutputHostId(task.hostResults?.[0]?.hostId || '');
      setExpandedSteps({});
      void loadData();
    } catch (err: any) {
      toast.error(err.message);
    } finally {
      setRunning(false);
    }
  };

  const handleOpenHistoryTask = async (id: string) => {
    const t = await api.get<TaskRun>(`/api/tasks/${id}`);
    setActiveTask(t);
    setSelectedOutputHostId(t.hostResults?.[0]?.hostId || '');
    setExpandedSteps({});
  };

  const handleSavePlaybook = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      const created = await api.post<Playbook>('/api/playbooks', { ...pbForm, script: command });
      setShowSavePb(false);
      setPbForm({ name: '', category: 'custom', description: '' });
      setSelectedPlaybook(created);
      await loadData();
      toast.success(L(`剧本「${created.name}」已保存`, `Playbook "${created.name}" saved`));
    } catch (err: any) {
      toast.error(err.message);
    }
  };

  const handleUpdateSelectedPlaybook = async () => {
    if (!selectedPlaybook || selectedPlaybook.isBuiltin) return;
    try {
      const updated = await api.put<Playbook>(`/api/playbooks/${selectedPlaybook.id}`, {
        name: taskName.trim() || selectedPlaybook.name,
        category: selectedPlaybook.category,
        description: selectedPlaybook.description,
        script: command,
      });
      setSelectedPlaybook(updated);
      await loadData();
      toast.success(L(`剧本「${updated.name}」已更新`, `Playbook "${updated.name}" updated`));
    } catch (err: any) {
      toast.error(err.message);
    }
  };

  const handleDeletePlaybook = async (id: string) => {
    const ok = await confirmDialog({
      title: L('删除剧本', 'Delete Playbook'),
      message: L('确定删除该自定义剧本？', 'Delete this custom playbook?'),
      confirmText: L('删除', 'Delete'),
      cancelText: L('取消', 'Cancel'),
      danger: true,
    });
    if (!ok) return;
    await api.del(`/api/playbooks/${id}`);
    if (selectedPlaybook?.id === id) setSelectedPlaybook(null);
    await loadData();
    toast.success(L('自定义剧本已删除', 'Playbook deleted'));
  };

  const handleDeleteTask = async (id: string, name: string) => {
    const ok = await confirmDialog({
      title: L('删除执行记录', 'Delete Task Run'),
      message: L(`确定删除执行记录「${name}」？`, `Delete task run "${name}"?`),
      confirmText: L('删除', 'Delete'),
      cancelText: L('取消', 'Cancel'),
      danger: true,
    });
    if (!ok) return;
    try {
      await api.del(`/api/tasks/${id}`);
      setTasks((prev) => prev.filter((t) => t.id !== id));
      if (activeTask?.id === id) {
        setActiveTask(null);
        setSelectedOutputHostId('');
      }
      toast.success(L('执行记录已删除', 'Task run deleted'));
    } catch (err: any) {
      toast.error(err.message);
    }
  };

  const handleClearTasks = async () => {
    const ok = await confirmDialog({
      title: L('清空执行记录', 'Clear Task Runs'),
      message: L(
        `确定清空全部 ${tasks.length} 条最近执行记录吗？`,
        `Clear all ${tasks.length} recent task run records?`
      ),
      confirmText: L('全部清空', 'Clear All'),
      cancelText: L('取消', 'Cancel'),
      danger: true,
    });
    if (!ok) return;
    try {
      await api.del('/api/tasks');
      setTasks([]);
      setActiveTask(null);
      setSelectedOutputHostId('');
      toast.success(L('已清空所有执行记录', 'Cleared all task runs'));
    } catch (err: any) {
      toast.error(err.message);
    }
  };

  const activeHostOut = activeTask?.hostResults?.find((h) => h.hostId === selectedOutputHostId) || activeTask?.hostResults?.[0];

  return (
    <div className="flex h-full overflow-hidden">
      {/* Left: Playbooks & History */}
      <div className="flex w-64 shrink-0 flex-col border-r border-slate-800/80 bg-[#0d1320] p-3">
        <div className="mb-2 flex items-center gap-1.5 text-xs font-semibold text-slate-300">
          <BookOpen className="h-3.5 w-3.5 text-cyan-400" />
          {L('部署剧本模板库', 'Playbook Library')}
        </div>
        <div className="mb-4 max-h-72 space-y-1.5 overflow-y-auto pr-1">
          {playbooks.map((pb) => (
            <div
              key={pb.id}
              onClick={() => {
                setSelectedPlaybook(pb);
                setTaskName(pb.name);
                setCommand(pb.script);
              }}
              className={`group cursor-pointer rounded-lg border p-2.5 text-xs ${
                selectedPlaybook?.id === pb.id
                  ? 'border-cyan-500/60 bg-cyan-500/10'
                  : 'border-slate-800/80 bg-slate-900/70 hover:border-cyan-500/40'
              }`}
            >
              <div className="flex items-center justify-between gap-1">
                <span className="truncate font-medium text-slate-200">{pb.name}</span>
                {!pb.isBuiltin && (
                  <button
                    onClick={(e) => {
                      e.stopPropagation();
                      void handleDeletePlaybook(pb.id);
                    }}
                    className="hidden text-slate-500 hover:text-rose-400 group-hover:block"
                  >
                    <Trash2 className="h-3 w-3" />
                  </button>
                )}
              </div>
              <div className="mt-0.5 line-clamp-2 text-[10px] text-slate-500">{pb.description}</div>
            </div>
          ))}
        </div>

        <div className="mb-2 flex items-center justify-between">
          <span className="text-xs font-semibold text-slate-300">{L('最近执行记录', 'Recent Runs')}</span>
          {tasks.length > 0 && (
            <button
              onClick={handleClearTasks}
              title={L('清空全部执行记录', 'Clear all runs')}
              className="rounded px-1.5 py-0.5 text-[11px] text-slate-400 hover:bg-rose-500/15 hover:text-rose-400"
            >
              {L('清空', 'Clear')}
            </button>
          )}
        </div>
        <div className="flex-1 space-y-1 overflow-y-auto pr-1">
          {tasks.length === 0 ? (
            <div className="py-6 text-center text-[11px] text-slate-500">
              {L('暂无执行记录', 'No execution records')}
            </div>
          ) : (
            tasks.map((t) => (
              <div
                key={t.id}
                onClick={() => handleOpenHistoryTask(t.id)}
                className={`group cursor-pointer rounded-lg px-2.5 py-2 text-xs ${
                  activeTask?.id === t.id
                    ? 'bg-cyan-500/15 ring-1 ring-cyan-500/40'
                    : 'bg-slate-900/50 hover:bg-slate-800/60'
                }`}
              >
                <div className="flex items-center justify-between gap-1">
                  <span className="truncate font-medium text-slate-200">{t.name}</span>
                  <button
                    onClick={(e) => {
                      e.stopPropagation();
                      void handleDeleteTask(t.id, t.name);
                    }}
                    title={L('删除该条记录', 'Delete record')}
                    className="hidden shrink-0 rounded p-0.5 text-slate-500 hover:bg-rose-500/15 hover:text-rose-400 group-hover:block"
                  >
                    <Trash2 className="h-3 w-3" />
                  </button>
                </div>
                <div className="mt-0.5 flex items-center justify-between font-mono text-[10px] text-slate-500">
                  <span>
                    {t.successNum}/{t.totalHosts} {L('成功', 'OK')}
                  </span>
                  <span>{formatTime(t.startedAt).slice(0, 11)}</span>
                </div>
              </div>
            ))
          )}
        </div>
      </div>

      {/* Right: Editor & Streaming Console */}
      <div className="flex min-w-0 flex-1 flex-col overflow-hidden p-5">
        <div className="mb-4 grid grid-cols-1 gap-4 lg:grid-cols-12">
          <div className="lg:col-span-5">
            <div className="mb-1.5 text-xs font-semibold text-slate-300">
              {L('目标主机 / 集群', 'Target Hosts / Clusters')}
            </div>
            <HostMultiSelect
              clusters={clusters}
              hosts={hosts}
              selectedIds={selectedHostIds}
              onChange={setSelectedHostIds}
              maxHeightClass="max-h-44"
            />
          </div>

          <div className="flex flex-col space-y-2.5 lg:col-span-7">
            <div className="flex flex-wrap items-center gap-2">
              <input
                value={taskName}
                onChange={(e) => setTaskName(e.target.value)}
                placeholder={L('任务名称（可选）', 'Task name (optional)')}
                className="min-w-[140px] flex-1 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs text-white"
              />
              <button
                type="button"
                onClick={() => setUseSudo(!useSudo)}
                title={L(
                  '开启后整段脚本以 sudo root 权限运行；已保存 SSH 密码的主机将自动安全填入密码（未开启时，脚本内直接写 sudo 也会自动填入密码）',
                  'Run the entire script as root via sudo; hosts with saved SSH passwords auto-fill sudo password securely'
                )}
                className={`flex items-center gap-1.5 rounded-lg px-2.5 py-1.5 text-xs font-medium transition-colors ${
                  useSudo
                    ? 'bg-amber-500/20 text-amber-300 ring-1 ring-amber-500/60'
                    : 'border border-slate-700 bg-slate-800/80 text-slate-400 hover:text-slate-200'
                }`}
              >
                <Shield className="h-3.5 w-3.5" />
                sudo: {useSudo ? L('开启', 'ON') : L('关闭', 'OFF')}
              </button>
              <div className="flex items-center gap-1.5 text-xs text-slate-400">
                <span>{L('并发', 'Conc.')}</span>
                <input
                  type="number"
                  min={1}
                  max={50}
                  value={concurrency}
                  onChange={(e) => setConcurrency(Number(e.target.value))}
                  className="w-16 rounded-lg border border-slate-700 bg-slate-900 px-2 py-1.5 font-mono text-white"
                />
              </div>
              {selectedPlaybook && !selectedPlaybook.isBuiltin && (
                <button
                  onClick={handleUpdateSelectedPlaybook}
                  title={L('将当前修改保存回该剧本模板', 'Update this playbook with current edits')}
                  className="flex items-center gap-1 rounded-lg border border-cyan-500/40 bg-cyan-500/10 px-2.5 py-1.5 text-xs text-cyan-300 hover:bg-cyan-500/20"
                >
                  <Save className="h-3.5 w-3.5" />
                  {L('更新剧本', 'Update')}
                </button>
              )}
              <button
                onClick={() => setShowSavePb(true)}
                className="flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-800 px-2.5 py-1.5 text-xs text-slate-200 hover:bg-slate-700"
              >
                <Plus className="h-3.5 w-3.5" />
                {L('另存剧本', 'Save As')}
              </button>
              <button
                onClick={handleExec}
                disabled={running || selectedHostIds.length === 0}
                className="flex items-center gap-1.5 rounded-lg bg-cyan-600 px-4 py-1.5 text-xs font-semibold text-white hover:bg-cyan-500 disabled:opacity-40"
              >
                <Play className="h-3.5 w-3.5" />
                {L(`并发执行 (${selectedHostIds.length})`, `Execute (${selectedHostIds.length})`)}
              </button>
            </div>

            <textarea
              rows={7}
              value={command}
              onChange={(e) => setCommand(e.target.value)}
              spellCheck={false}
              placeholder={L(
                '输入要在所选多台服务器上并发执行的 Shell 命令或部署脚本...',
                'Enter shell commands or deployment script to execute concurrently on selected hosts...'
              )}
              className="flex-1 rounded-xl border border-slate-700 bg-[#090d14] p-3 font-mono text-xs text-emerald-200 focus:border-cyan-500 focus:outline-none"
            />
          </div>
        </div>

        {/* Live Output Console */}
        <div className="flex min-h-0 flex-1 flex-col overflow-hidden rounded-xl border border-slate-800 bg-[#090d14]">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 bg-[#101725] px-4 py-2 text-xs">
            <div className="flex items-center gap-2 font-semibold text-white">
              <span>{L('实时执行控制台', 'Live Execution Console')}</span>
              {activeTask && (
                <span className="rounded bg-slate-800 px-2 py-0.5 font-mono text-[10px] text-cyan-300">
                  {activeTask.name} · {activeTask.status}
                </span>
              )}
            </div>

            <div className="flex items-center gap-3">
              {/* View Mode Switcher */}
              <div className="flex items-center rounded-lg border border-slate-800 bg-slate-900 p-0.5 text-[11px]">
                <button
                  type="button"
                  onClick={() => setViewMode('todo')}
                  className={`flex items-center gap-1 rounded-md px-2.5 py-1 font-medium transition-colors ${
                    viewMode === 'todo' ? 'bg-cyan-600 text-white' : 'text-slate-400 hover:text-white'
                  }`}
                >
                  <ListChecks className="h-3.5 w-3.5" />
                  {L('Todo 步骤视图', 'Todo Checklist')}
                </button>
                <button
                  type="button"
                  onClick={() => setViewMode('terminal')}
                  className={`flex items-center gap-1 rounded-md px-2.5 py-1 font-medium transition-colors ${
                    viewMode === 'terminal' ? 'bg-cyan-600 text-white' : 'text-slate-400 hover:text-white'
                  }`}
                >
                  <TerminalIcon className="h-3.5 w-3.5" />
                  {L('命令行视图', 'Console Output')}
                </button>
              </div>

              {activeTask && (
                <div className="font-mono text-[11px]">
                  <span className="text-emerald-400">
                    {activeTask.successNum} {L('成功', 'OK')}
                  </span>
                  <span className="mx-1.5 text-slate-600">/</span>
                  <span className="text-rose-400">
                    {activeTask.failedNum} {L('失败', 'Failed')}
                  </span>
                </div>
              )}
            </div>
          </div>

          {!activeTask ? (
            <div className="flex flex-1 items-center justify-center text-xs text-slate-500">
              {L(
                '选择左侧剧本或输入命令后点击「并发执行」，支持在「Todo 步骤视图」与「命令行视图」间实时切换',
                'Pick a playbook on the left or write a script and click "Execute". Switch live between Todo Checklist and Console Output views.'
              )}
            </div>
          ) : (
            <div className="flex min-h-0 flex-1 overflow-hidden">
              {/* Host Status List */}
              <div className="w-56 shrink-0 space-y-1 overflow-y-auto border-r border-slate-800 bg-[#0d1320] p-2 text-xs">
                {(activeTask.hostResults || []).map((hr) => {
                  const totalSteps = hr.steps?.length || 0;
                  const doneSteps = hr.steps?.filter((s) => s.status === 'success').length || 0;
                  return (
                    <button
                      key={hr.hostId}
                      onClick={() => setSelectedOutputHostId(hr.hostId)}
                      className={`flex w-full items-center justify-between rounded-lg px-2.5 py-2 text-left ${
                        activeHostOut?.hostId === hr.hostId
                          ? 'bg-cyan-500/15 text-white ring-1 ring-cyan-500/40'
                          : 'text-slate-300 hover:bg-slate-800/60'
                      }`}
                    >
                      <div className="flex min-w-0 items-center gap-2">
                        {hr.status === 'success' ? (
                          <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-emerald-400" />
                        ) : hr.status === 'failed' ? (
                          <XCircle className="h-3.5 w-3.5 shrink-0 text-rose-400" />
                        ) : (
                          <RefreshCw className="h-3.5 w-3.5 shrink-0 animate-spin text-cyan-400" />
                        )}
                        <span className="truncate">{hr.hostName}</span>
                      </div>
                      <span className="ml-1 shrink-0 font-mono text-[10px] text-slate-400">
                        {totalSteps > 0 ? `${doneSteps}/${totalSteps}` : hr.durationMs ? `${hr.durationMs}ms` : hr.status}
                      </span>
                    </button>
                  );
                })}
              </div>

              {/* Output Pane */}
              <div className="flex min-w-0 flex-1 flex-col overflow-hidden p-3">
                {activeHostOut && (
                  <>
                    <div className="mb-2 flex flex-wrap items-center justify-between gap-2 font-mono text-[11px] text-slate-400">
                      <span>
                        {activeHostOut.hostName} ({activeHostOut.hostAddr})
                        {activeHostOut.durationMs ? ` · ${activeHostOut.durationMs}ms` : ''}
                      </span>
                      <div className="flex items-center gap-3">
                        {viewMode === 'todo' && activeHostOut.steps && activeHostOut.steps.length > 0 && (
                          <div className="flex items-center gap-1.5 font-sans">
                            <button
                              type="button"
                              onClick={() => {
                                const next: Record<string, boolean> = {};
                                activeHostOut.steps?.forEach((s) => {
                                  next[`${activeHostOut.hostId}-${s.index}`] = true;
                                });
                                setExpandedSteps((prev) => ({ ...prev, ...next }));
                              }}
                              className="rounded border border-slate-800 px-1.5 py-0.5 text-[10px] text-slate-400 hover:bg-slate-800 hover:text-white"
                            >
                              {L('全部展开', 'Expand All')}
                            </button>
                            <button
                              type="button"
                              onClick={() => {
                                const next: Record<string, boolean> = {};
                                activeHostOut.steps?.forEach((s) => {
                                  next[`${activeHostOut.hostId}-${s.index}`] = false;
                                });
                                setExpandedSteps((prev) => ({ ...prev, ...next }));
                              }}
                              className="rounded border border-slate-800 px-1.5 py-0.5 text-[10px] text-slate-400 hover:bg-slate-800 hover:text-white"
                            >
                              {L('全部收起', 'Collapse All')}
                            </button>
                          </div>
                        )}
                        <span>
                          Exit Code:{' '}
                          <strong className={activeHostOut.exitCode === 0 ? 'text-emerald-400' : 'text-rose-400'}>
                            {activeHostOut.exitCode}
                          </strong>
                        </span>
                      </div>
                    </div>

                    {viewMode === 'terminal' ? (
                      <pre className="flex-1 overflow-auto whitespace-pre-wrap break-all font-mono text-xs leading-relaxed text-slate-200">
                        {activeHostOut.output ||
                          (activeHostOut.error ? `Error: ${activeHostOut.error}` : L('等待输出...', 'Waiting for output...'))}
                      </pre>
                    ) : (
                      <div className="flex-1 space-y-2 overflow-y-auto pr-1">
                        {!activeHostOut.steps || activeHostOut.steps.length === 0 ? (
                          <div className="rounded-lg border border-slate-800 bg-[#0d1421] p-4 text-xs text-slate-400">
                            {L(
                              '该历史记录无步骤拆分信息，请切换到「命令行视图」查看原始输出。',
                              'No step breakdown available for this historical run. Switch to "Console Output" to view raw output.'
                            )}
                          </div>
                        ) : (
                          <>
                            {/* Step Progress Bar */}
                            {(() => {
                              const total = activeHostOut.steps.length;
                              const done = activeHostOut.steps.filter((s) => s.status === 'success').length;
                              const failed = activeHostOut.steps.filter((s) => s.status === 'failed').length;
                              const pct = Math.round(((done + failed) / total) * 100);
                              return (
                                <div className="mb-2 rounded-lg border border-slate-800/80 bg-[#0e1523] px-3 py-2">
                                  <div className="mb-1.5 flex items-center justify-between text-[11px]">
                                    <span className="text-slate-300">
                                      {L('执行进度：已完成', 'Progress: completed')}{' '}
                                      <strong className="font-mono text-emerald-400">{done}</strong> /{' '}
                                      <span className="font-mono">{total}</span> {L('项', 'steps')}
                                      {failed > 0 && (
                                        <span className="ml-2 text-rose-400">
                                          ({failed} {L('项失败', 'failed')})
                                        </span>
                                      )}
                                    </span>
                                    <span className="font-mono text-slate-400">{pct}%</span>
                                  </div>
                                  <div className="h-1.5 overflow-hidden rounded-full bg-slate-800">
                                    <div
                                      className={`h-full transition-all duration-300 ${
                                        failed > 0 ? 'bg-rose-500' : 'bg-emerald-500'
                                      }`}
                                      style={{ width: `${pct}%` }}
                                    />
                                  </div>
                                </div>
                              );
                            })()}

                            {activeHostOut.error && (
                              <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 font-mono text-[11px] text-rose-300">
                                {activeHostOut.error}
                              </div>
                            )}

                            {/* Todo Checklist Items */}
                            {activeHostOut.steps.map((step) => {
                              const stepKey = `${activeHostOut.hostId}-${step.index}`;
                              const isExpanded = !!expandedSteps[stepKey];
                              return (
                                <div
                                  key={stepKey}
                                  className={`overflow-hidden rounded-xl border transition-colors ${
                                    step.status === 'failed'
                                      ? 'border-rose-500/40 bg-rose-500/5'
                                      : step.status === 'running'
                                      ? 'border-cyan-500/50 bg-cyan-500/5'
                                      : step.status === 'success'
                                      ? 'border-emerald-500/25 bg-[#0e1624]'
                                      : 'border-slate-800 bg-[#0d1320]'
                                  }`}
                                >
                                  <button
                                    type="button"
                                    onClick={() =>
                                      setExpandedSteps((prev) => ({
                                        ...prev,
                                        [stepKey]: !prev[stepKey],
                                      }))
                                    }
                                    className="flex w-full items-center justify-between gap-2 px-3 py-2.5 text-left text-xs hover:bg-slate-800/30"
                                  >
                                    <div className="flex min-w-0 items-center gap-2.5">
                                      {step.status === 'success' ? (
                                        <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-400" />
                                      ) : step.status === 'failed' ? (
                                        <XCircle className="h-4 w-4 shrink-0 text-rose-400" />
                                      ) : step.status === 'running' ? (
                                        <RefreshCw className="h-4 w-4 shrink-0 animate-spin text-cyan-400" />
                                      ) : step.status === 'skipped' ? (
                                        <MinusCircle className="h-4 w-4 shrink-0 text-slate-500" />
                                      ) : (
                                        <Circle className="h-4 w-4 shrink-0 text-slate-600" />
                                      )}
                                      <span className="shrink-0 rounded bg-slate-800/90 px-1.5 py-0.5 font-mono text-[10px] text-slate-400">
                                        #{step.index + 1}
                                      </span>
                                      <span
                                        className={`truncate font-mono ${
                                          step.status === 'success'
                                            ? 'text-slate-200'
                                            : step.status === 'running'
                                            ? 'font-medium text-cyan-200'
                                            : step.status === 'failed'
                                            ? 'font-medium text-rose-200'
                                            : 'text-slate-400'
                                        }`}
                                      >
                                        {step.title}
                                      </span>
                                    </div>

                                    <div className="flex shrink-0 items-center gap-2 font-mono text-[10px]">
                                      {step.status === 'failed' && (
                                        <span className="rounded bg-rose-500/20 px-1.5 py-0.5 text-rose-300">
                                          exit {step.exitCode}
                                        </span>
                                      )}
                                      {step.durationMs > 0 && (
                                        <span className="text-slate-500">
                                          {step.durationMs >= 1000
                                            ? `${(step.durationMs / 1000).toFixed(1)}s`
                                            : `${step.durationMs}ms`}
                                        </span>
                                      )}
                                      {isExpanded ? (
                                        <ChevronDown className="h-3.5 w-3.5 text-slate-400" />
                                      ) : (
                                        <ChevronRight className="h-3.5 w-3.5 text-slate-500" />
                                      )}
                                    </div>
                                  </button>

                                  {isExpanded && (
                                    <div className="space-y-2 border-t border-slate-800/80 bg-[#080c13] p-3">
                                      <div>
                                        <div className="mb-1 text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                                          {L('执行命令', 'Command')}
                                        </div>
                                        <pre className="overflow-x-auto whitespace-pre-wrap break-all rounded-lg border border-slate-800/80 bg-slate-950 p-2.5 font-mono text-[11px] text-cyan-200">
                                          $ {step.command}
                                        </pre>
                                      </div>
                                      <div>
                                        <div className="mb-1 text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                                          {L('执行结果', 'Output')}
                                        </div>
                                        <pre className="max-h-64 overflow-auto whitespace-pre-wrap break-all rounded-lg border border-slate-800/80 bg-slate-950 p-2.5 font-mono text-[11px] leading-relaxed text-slate-200">
                                          {step.output ||
                                            (step.status === 'pending'
                                              ? L('等待执行...', 'Pending...')
                                              : step.status === 'running'
                                              ? L('正在执行中...', 'Running...')
                                              : step.status === 'skipped'
                                              ? L('已跳过', 'Skipped')
                                              : L('(无输出)', '(no output)'))}
                                        </pre>
                                      </div>
                                    </div>
                                  )}
                                </div>
                              );
                            })}
                          </>
                        )}
                      </div>
                    )}
                  </>
                )}
              </div>
            </div>
          )}
        </div>
      </div>

      {/* Save Playbook Modal */}
      {showSavePb && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4">
          <div className="w-full max-w-md rounded-2xl border border-slate-700 bg-[#101725] p-5 shadow-2xl">
            <h2 className="mb-3 text-sm font-bold text-white">
              {L('保存当前脚本为部署剧本', 'Save Current Script as Playbook')}
            </h2>
            <form onSubmit={handleSavePlaybook} className="space-y-3 text-xs">
              <div>
                <label className="mb-1 block text-slate-300">{L('剧本名称', 'Playbook Name')}</label>
                <input
                  value={pbForm.name}
                  onChange={(e) => setPbForm({ ...pbForm, name: e.target.value })}
                  required
                  className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-white"
                />
              </div>
              <div>
                <label className="mb-1 block text-slate-300">{L('描述', 'Description')}</label>
                <input
                  value={pbForm.description}
                  onChange={(e) => setPbForm({ ...pbForm, description: e.target.value })}
                  className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-white"
                />
              </div>
              <div className="flex justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => setShowSavePb(false)}
                  className="rounded-lg border border-slate-700 px-3 py-1.5 text-slate-300"
                >
                  {L('取消', 'Cancel')}
                </button>
                <button type="submit" className="rounded-lg bg-cyan-600 px-4 py-1.5 text-white">
                  {L('保存', 'Save')}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
};
