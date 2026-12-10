import React, { useEffect, useState } from 'react';
import { Key, ScrollText, Shield, UserPlus } from 'lucide-react';
import { api } from '../api/client';
import { useI18n } from '../i18n';
import { useAppStore } from '../stores/appStore';
import { toast } from '../stores/feedbackStore';
import type { AuditLog, User } from '../types';
import { formatTime } from '../utils/format';

export const AuditLogsPage: React.FC = () => {
  const currentUser = useAppStore((s) => s.user);
  const { L } = useI18n();
  const [logs, setLogs] = useState<AuditLog[]>([]);
  const [users, setUsers] = useState<User[]>([]);
  const [actionFilter, setActionFilter] = useState('');

  const [pwForm, setPwForm] = useState({ oldPassword: '', newPassword: '' });
  const [newUserForm, setNewUserForm] = useState({ username: '', password: '', role: 'operator' });
  const [msg, setMsg] = useState('');

  const load = async () => {
    const [a, u] = await Promise.all([
      api.get<AuditLog[]>(`/api/audit-logs?limit=150&action=${encodeURIComponent(actionFilter)}`),
      api.get<User[]>('/api/users'),
    ]);
    setLogs(a || []);
    setUsers(u || []);
  };

  useEffect(() => {
    void load();
  }, [actionFilter]);

  const handleChangePw = async (e: React.FormEvent) => {
    e.preventDefault();
    setMsg('');
    try {
      await api.post('/api/auth/password', pwForm);
      setPwForm({ oldPassword: '', newPassword: '' });
      setMsg(L('密码修改成功', 'Password updated successfully'));
      toast.success(L('密码修改成功', 'Password updated successfully'));
    } catch (err: any) {
      toast.error(err.message);
    }
  };

  const handleCreateUser = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await api.post('/api/users', newUserForm);
      setNewUserForm({ username: '', password: '', role: 'operator' });
      toast.success(L('账号已创建', 'User created'));
      await load();
    } catch (err: any) {
      toast.error(err.message);
    }
  };

  return (
    <div className="flex-1 overflow-y-auto p-6">
      <div className="mb-6">
        <h1 className="text-xl font-bold text-white">
          {L('操作审计日志与系统安全', 'Audit Logs & System Security')}
        </h1>
        <p className="text-xs text-slate-400">
          {L(
            '全量记录 SSH 终端会话、密钥下发、多机上传、批量命令与资产变更轨迹',
            'Full audit trail of SSH sessions, key distribution, multi-host uploads, batch commands, and inventory changes'
          )}
        </p>
      </div>

      <div className="mb-6 grid grid-cols-1 gap-4 lg:grid-cols-2">
        {/* Change Password */}
        <form onSubmit={handleChangePw} className="rounded-xl border border-slate-800 bg-[#101725] p-4 text-xs">
          <div className="mb-3 flex items-center gap-2 font-semibold text-white">
            <Key className="h-4 w-4 text-cyan-400" />
            {L('修改当前账号密码', 'Change Password')} ({currentUser?.username})
          </div>
          {msg && <div className="mb-2 text-emerald-400">{msg}</div>}
          <div className="grid grid-cols-2 gap-2.5">
            <input
              type="password"
              required
              value={pwForm.oldPassword}
              onChange={(e) => setPwForm({ ...pwForm, oldPassword: e.target.value })}
              placeholder={L('当前密码', 'Current password')}
              className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-white"
            />
            <input
              type="password"
              required
              value={pwForm.newPassword}
              onChange={(e) => setPwForm({ ...pwForm, newPassword: e.target.value })}
              placeholder={L('新密码（至少 6 位）', 'New password (min 6 chars)')}
              className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-white"
            />
          </div>
          <button type="submit" className="mt-3 rounded-lg bg-cyan-600 px-4 py-1.5 font-medium text-white hover:bg-cyan-500">
            {L('更新密码', 'Update Password')}
          </button>
        </form>

        {/* Users Management */}
        <div className="rounded-xl border border-slate-800 bg-[#101725] p-4 text-xs">
          <div className="mb-3 flex items-center gap-2 font-semibold text-white">
            <Shield className="h-4 w-4 text-emerald-400" />
            {L('用户列表', 'Users')} ({users.length})
          </div>
          <div className="mb-3 flex flex-wrap gap-1.5">
            {users.map((u) => (
              <span key={u.id} className="rounded-lg bg-slate-900 px-2.5 py-1 font-mono text-slate-300">
                {u.username} <span className="text-cyan-400">({u.role})</span>
              </span>
            ))}
          </div>
          {currentUser?.role === 'admin' && (
            <form onSubmit={handleCreateUser} className="flex flex-wrap gap-2">
              <input
                value={newUserForm.username}
                onChange={(e) => setNewUserForm({ ...newUserForm, username: e.target.value })}
                required
                placeholder={L('新用户名', 'Username')}
                className="w-28 rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-white"
              />
              <input
                type="password"
                value={newUserForm.password}
                onChange={(e) => setNewUserForm({ ...newUserForm, password: e.target.value })}
                required
                placeholder={L('初始密码', 'Password')}
                className="w-32 rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-white"
              />
              <select
                value={newUserForm.role}
                onChange={(e) => setNewUserForm({ ...newUserForm, role: e.target.value })}
                className="rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-white"
              >
                <option value="operator">operator</option>
                <option value="admin">admin</option>
                <option value="viewer">viewer</option>
              </select>
              <button
                type="submit"
                className="flex items-center gap-1 rounded-lg bg-emerald-600 px-3 py-1.5 text-white hover:bg-emerald-500"
              >
                <UserPlus className="h-3.5 w-3.5" />
                {L('新增', 'Add')}
              </button>
            </form>
          )}
        </div>
      </div>

      {/* Audit Table */}
      <div className="rounded-xl border border-slate-800 bg-[#101725]">
        <div className="flex items-center justify-between border-b border-slate-800 px-4 py-3">
          <div className="flex items-center gap-2 text-sm font-semibold text-white">
            <ScrollText className="h-4 w-4 text-cyan-400" />
            {L('审计日志', 'Audit Trail')}
          </div>
          <input
            value={actionFilter}
            onChange={(e) => setActionFilter(e.target.value)}
            placeholder={L('按动作过滤 (如 sshkey / terminal / transfer)...', 'Filter by action (e.g. sshkey / terminal / transfer)...')}
            className="w-64 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs text-white"
          />
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 bg-[#0d1320] text-[11px] text-slate-400">
              <tr>
                <th className="px-4 py-2">{L('时间', 'Time')}</th>
                <th className="px-3 py-2">{L('操作人', 'User')}</th>
                <th className="px-3 py-2">{L('动作', 'Action')}</th>
                <th className="px-3 py-2">{L('目标', 'Target')}</th>
                <th className="px-3 py-2">{L('来源 IP', 'Client IP')}</th>
                <th className="px-3 py-2">{L('结果', 'Status')}</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {logs.map((l) => (
                <tr key={l.id} className="hover:bg-slate-800/30">
                  <td className="px-4 py-2 font-mono text-[11px] text-slate-400">{formatTime(l.createdAt)}</td>
                  <td className="px-3 py-2 font-medium text-slate-200">{l.username || '-'}</td>
                  <td className="px-3 py-2 font-mono text-cyan-300">{l.action}</td>
                  <td className="px-3 py-2 text-slate-300">{l.targetSummary}</td>
                  <td className="px-3 py-2 font-mono text-slate-400">{l.clientIp}</td>
                  <td className="px-3 py-2">
                    <span
                      className={`rounded px-1.5 py-0.5 text-[10px] ${
                        l.status === 'success'
                          ? 'bg-emerald-500/15 text-emerald-300'
                          : 'bg-rose-500/15 text-rose-300'
                      }`}
                    >
                      {l.status}
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
