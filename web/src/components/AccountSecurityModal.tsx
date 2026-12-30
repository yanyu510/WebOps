import React, { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  Check,
  Copy,
  Download,
  Fingerprint,
  KeyRound,
  Loader2,
  LogOut,
  Plus,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Smartphone,
  Trash2,
  X,
} from 'lucide-react';
import { api } from '../api/client';
import { useI18n } from '../i18n';
import { useAppStore } from '../stores/appStore';
import { confirmDialog, toast } from '../stores/feedbackStore';
import { Passkey, User } from '../types';
import { formatTime } from '../utils/format';
import {
  algLabel,
  checkPasskeyEnvironment,
  formatPasskeyError,
  registerPasskey,
  suggestPasskeyName,
} from '../utils/webauthn';
import { evaluatePassword, PasswordStrengthBar } from './PasswordStrengthBar';

interface Props {
  open: boolean;
  onClose: () => void;
}

type TabKey = '2fa' | 'passkeys' | 'password' | 'sessions';

interface TwoFASetupPayload {
  secret: string;
  otpauthUri: string;
  qrSvg: string;
}

export const AccountSecurityModal: React.FC<Props> = ({ open, onClose }) => {
  const { L } = useI18n();
  const navigate = useNavigate();
  const user = useAppStore((s) => s.user);
  const setAuth = useAppStore((s) => s.setAuth);
  const logout = useAppStore((s) => s.logout);

  const [tab, setTab] = useState<TabKey>('2fa');

  // 2FA setup / enable / disable / recovery state
  const [setupData, setSetupData] = useState<TwoFASetupPayload | null>(null);
  const [loadingSetup, setLoadingSetup] = useState(false);
  const [mfaPassword, setMfaPassword] = useState('');
  const [mfaCode, setMfaCode] = useState('');
  const [mfaSubmitting, setMfaSubmitting] = useState(false);
  const [mfaActionMode, setMfaActionMode] = useState<'none' | 'disable' | 'regen'>('none');
  const [recoveryCodes, setRecoveryCodes] = useState<string[] | null>(null);
  const [copiedSecret, setCopiedSecret] = useState(false);
  const [copiedCodes, setCopiedCodes] = useState(false);

  // Change password state
  const [oldPassword, setOldPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [pwSubmitting, setPwSubmitting] = useState(false);

  // Passkeys state
  const [passkeys, setPasskeys] = useState<Passkey[]>([]);
  const [loadingPasskeys, setLoadingPasskeys] = useState(false);
  const [newPasskeyName, setNewPasskeyName] = useState(() => suggestPasskeyName());
  const [registeringPasskey, setRegisteringPasskey] = useState(false);
  const [deletingPasskeyId, setDeletingPasskeyId] = useState<string | null>(null);
  const [updatingPasskeyPolicy, setUpdatingPasskeyPolicy] = useState(false);
  const [passkeyStepUp, setPasskeyStepUp] = useState<
    { kind: 'policy'; next: boolean } | { kind: 'delete'; pk: Passkey } | null
  >(null);
  const [passkeyConfirmPassword, setPasskeyConfirmPassword] = useState('');
  const passkeyEnv = checkPasskeyEnvironment();

  // Sessions state
  const [revokingSessions, setRevokingSessions] = useState(false);

  const loadPasskeys = async () => {
    setLoadingPasskeys(true);
    try {
      const list = await api.get<Passkey[]>('/api/auth/passkeys');
      setPasskeys(Array.isArray(list) ? list : []);
    } catch {
      // ignore
    } finally {
      setLoadingPasskeys(false);
    }
  };

  useEffect(() => {
    if (open) {
      void loadPasskeys();
    } else {
      setSetupData(null);
      setMfaPassword('');
      setMfaCode('');
      setMfaActionMode('none');
      setRecoveryCodes(null);
      setOldPassword('');
      setNewPassword('');
      setConfirmPassword('');
      setCopiedSecret(false);
      setCopiedCodes(false);
      setNewPasskeyName(suggestPasskeyName());
      setPasskeyStepUp(null);
      setPasskeyConfirmPassword('');
    }
  }, [open]);

  if (!open || !user) return null;

  const refreshMe = async (freshToken?: string, updatedUser?: User) => {
    if (freshToken && updatedUser) {
      setAuth(freshToken, updatedUser);
      return;
    }
    try {
      const me = await api.get<User>('/api/auth/me');
      if (freshToken) {
        setAuth(freshToken, me);
      } else {
        useAppStore.setState({ user: me });
      }
    } catch {
      // ignore
    }
  };

  const handleStart2FASetup = async () => {
    setLoadingSetup(true);
    try {
      const res = await api.post<TwoFASetupPayload>('/api/auth/2fa/setup');
      setSetupData(res);
      setRecoveryCodes(null);
      setMfaPassword('');
      setMfaCode('');
    } catch (err: any) {
      toast.error(err.message);
    } finally {
      setLoadingSetup(false);
    }
  };

  const handleEnable2FA = async (e: React.FormEvent) => {
    e.preventDefault();
    setMfaSubmitting(true);
    try {
      const res = await api.post<{ ok: boolean; token: string; user: User; recoveryCodes: string[] }>(
        '/api/auth/2fa/enable',
        { password: mfaPassword, code: mfaCode.trim() }
      );
      await refreshMe(res.token, res.user);
      setSetupData(null);
      setMfaPassword('');
      setMfaCode('');
      setRecoveryCodes(res.recoveryCodes || []);
      toast.success(
        L(
          '双因素认证已开启，其他设备的旧会话已自动失效，请妥善保存恢复码',
          '2FA enabled. Older sessions on other devices have been revoked. Save your recovery codes!'
        )
      );
    } catch (err: any) {
      toast.error(err.message);
    } finally {
      setMfaSubmitting(false);
    }
  };

  const handleDisable2FA = async (e: React.FormEvent) => {
    e.preventDefault();
    setMfaSubmitting(true);
    try {
      const res = await api.post<{ ok: boolean; token: string; user: User }>('/api/auth/2fa/disable', {
        password: mfaPassword,
        code: mfaCode.trim(),
      });
      await refreshMe(res.token, res.user);
      setMfaActionMode('none');
      setMfaPassword('');
      setMfaCode('');
      setRecoveryCodes(null);
      toast.success(L('双因素认证已关闭', '2FA has been disabled'));
    } catch (err: any) {
      toast.error(err.message);
    } finally {
      setMfaSubmitting(false);
    }
  };

  const handleRegenRecovery = async (e: React.FormEvent) => {
    e.preventDefault();
    setMfaSubmitting(true);
    try {
      const res = await api.post<{ ok: boolean; recoveryCodes: string[]; recoveryCodesRemaining: number }>(
        '/api/auth/2fa/regenerate-recovery',
        { password: mfaPassword, code: mfaCode.trim() }
      );
      setRecoveryCodes(res.recoveryCodes || []);
      setMfaActionMode('none');
      setMfaPassword('');
      setMfaCode('');
      await refreshMe();
      toast.success(L('已重新生成 8 个一次性恢复码，旧恢复码已失效', 'Generated 8 new recovery codes; previous ones are invalidated'));
    } catch (err: any) {
      toast.error(err.message);
    } finally {
      setMfaSubmitting(false);
    }
  };

  const handleCopyText = async (text: string, kind: 'secret' | 'codes') => {
    try {
      await navigator.clipboard.writeText(text);
      if (kind === 'secret') {
        setCopiedSecret(true);
        window.setTimeout(() => setCopiedSecret(false), 1800);
      } else {
        setCopiedCodes(true);
        window.setTimeout(() => setCopiedCodes(false), 1800);
      }
    } catch {
      toast.error(L('复制失败，请手动选中复制', 'Copy failed, please copy manually'));
    }
  };

  const handleDownloadRecoveryCodes = (codes: string[]) => {
    const content = [
      `WebOps 2FA Recovery Codes (${user.username})`,
      `Generated: ${new Date().toISOString()}`,
      `Each code can be used ONCE if you lose access to your authenticator app.`,
      '',
      ...codes,
      '',
    ].join('\n');
    const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `webops-recovery-codes-${user.username}.txt`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  };

  const handleChangePassword = async (e: React.FormEvent) => {
    e.preventDefault();
    const ev = evaluatePassword(newPassword, user.username);
    if (!ev.valid) {
      toast.warning(
        L(
          '新密码需至少 10 位，包含大小写字母、数字、特殊字符中至少 3 类，且不含用户名',
          'New password must be 10+ chars with 3 character classes and not contain username'
        )
      );
      return;
    }
    if (newPassword !== confirmPassword) {
      toast.warning(L('两次输入的新密码不一致', 'New passwords do not match'));
      return;
    }
    setPwSubmitting(true);
    try {
      const res = await api.post<{ ok: boolean; token: string }>('/api/auth/password', {
        oldPassword,
        newPassword,
      });
      await refreshMe(res.token, user);
      setOldPassword('');
      setNewPassword('');
      setConfirmPassword('');
      toast.success(
        L(
          '密码已修改，其他设备上的所有旧会话已立即失效',
          'Password updated. All older sessions on other devices have been revoked'
        )
      );
    } catch (err: any) {
      toast.error(err.message);
    } finally {
      setPwSubmitting(false);
    }
  };

  const handleAddPasskey = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!passkeyEnv.supported) {
      toast.warning(
        passkeyEnv.reason === 'raw_ip'
          ? L(
              `Passkey 不支持纯 IP（${passkeyEnv.hostname}），请通过 localhost 或域名（HTTPS）访问`,
              `Passkeys do not support raw IPs (${passkeyEnv.hostname}); use localhost or an HTTPS domain`
            )
          : L('当前浏览器环境不支持 Passkey', 'Passkeys are not supported in this browser context')
      );
      return;
    }
    setRegisteringPasskey(true);
    try {
      const created = await registerPasskey(newPasskeyName);
      setPasskeys((prev) => [created, ...prev]);
      setNewPasskeyName(suggestPasskeyName());
      toast.success(L(`已添加通行密钥「${created.name}」`, `Registered Passkey "${created.name}"`));
    } catch (err: any) {
      toast.error(formatPasskeyError(err, L));
    } finally {
      setRegisteringPasskey(false);
    }
  };

  const handleDeletePasskey = (pk: Passkey) => {
    setPasskeyStepUp({ kind: 'delete', pk });
    setPasskeyConfirmPassword('');
  };

  const handleTogglePasskeyOnly = (next: boolean) => {
    if (next && passkeys.length === 0) {
      toast.warning(L('请先至少绑定 1 个 Passkey 后再开启仅 Passkey 登录', 'Register at least one Passkey first'));
      return;
    }
    setPasskeyStepUp({ kind: 'policy', next });
    setPasskeyConfirmPassword('');
  };

  const handleConfirmPasskeyStepUp = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!passkeyStepUp || !passkeyConfirmPassword) return;
    if (passkeyStepUp.kind === 'delete') {
      const pk = passkeyStepUp.pk;
      setDeletingPasskeyId(pk.id);
      try {
        await api.delete(`/api/auth/passkeys/${pk.id}`, { password: passkeyConfirmPassword });
        setPasskeys((prev) => prev.filter((item) => item.id !== pk.id));
        setPasskeyStepUp(null);
        setPasskeyConfirmPassword('');
        toast.success(L('通行密钥已移除', 'Passkey removed'));
      } catch (err: any) {
        toast.error(err.message);
      } finally {
        setDeletingPasskeyId(null);
      }
    } else {
      const next = passkeyStepUp.next;
      setUpdatingPasskeyPolicy(true);
      try {
        const res = await api.put<{ ok: boolean; token: string; user: User }>('/api/auth/passkeys/policy', {
          passkeyOnly: next,
          password: passkeyConfirmPassword,
        });
        await refreshMe(res.token, res.user);
        setPasskeyStepUp(null);
        setPasskeyConfirmPassword('');
        toast.success(
          next
            ? L('已开启「仅支持 Passkey 登录」，密码登录已禁用', 'Passkey-only sign-in enabled; password login is now disabled')
            : L('已关闭「仅支持 Passkey 登录」，密码登录已重新启用', 'Passkey-only sign-in disabled; password login re-enabled')
        );
      } catch (err: any) {
        toast.error(err.message);
      } finally {
        setUpdatingPasskeyPolicy(false);
      }
    }
  };

  const handleLogoutAll = async () => {
    const ok = await confirmDialog({
      title: L('注销全部设备会话？', 'Sign out all devices?'),
      message: L(
        '将立即吊销当前账号在所有浏览器和终端上签发的令牌（包含当前窗口），所有会话需要重新登录。',
        'This immediately revokes all active tokens for this account across every browser and tab (including this one).'
      ),
      confirmText: L('立即全部注销', 'Revoke All Sessions'),
      danger: true,
    });
    if (!ok) return;
    setRevokingSessions(true);
    try {
      await api.post('/api/auth/logout-all');
      toast.success(L('所有设备会话已吊销，请重新登录', 'All sessions revoked, please sign in again'));
      onClose();
      logout();
      navigate('/login', { replace: true });
    } catch (err: any) {
      toast.error(err.message);
    } finally {
      setRevokingSessions(false);
    }
  };

  const qrDataUri = setupData?.qrSvg
    ? `data:image/svg+xml;charset=utf-8,${encodeURIComponent(setupData.qrSvg)}`
    : '';

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4 backdrop-blur-[2px]"
      onClick={onClose}
    >
      <div
        className="ops-card flex max-h-[88vh] w-full max-w-xl flex-col overflow-hidden rounded-2xl shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Header */}
        <div className="flex items-center justify-between border-b border-[var(--border-subtle)] px-5 py-4">
          <div className="flex items-center gap-2.5">
            <div className="flex h-9 w-9 items-center justify-center rounded-xl border border-[var(--accent-border)] bg-[var(--accent-soft)] text-[var(--accent-text)]">
              <ShieldCheck className="h-4.5 w-4.5" />
            </div>
            <div>
              <h2 className="text-[15.5px] font-bold text-[var(--text-primary)]">
                {L('账号与会话安全', 'Account & Session Security')}
              </h2>
              <p className="text-[12px] text-[var(--text-muted)]">
                {user.username} · {user.role}
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg p-1.5 text-[var(--text-muted)] hover:bg-[var(--bg-elevated)] hover:text-[var(--text-primary)]"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Tabs */}
        <div className="flex gap-1 overflow-x-auto border-b border-[var(--border-subtle)] bg-[var(--bg-surface-2)] px-5 pt-2.5">
          {[
            { id: '2fa' as TabKey, icon: Smartphone, label: L('双因素认证', '2FA') },
            {
              id: 'passkeys' as TabKey,
              icon: Fingerprint,
              label: L(`通行密钥${passkeys.length ? ` (${passkeys.length})` : ''}`, `Passkeys${passkeys.length ? ` (${passkeys.length})` : ''}`),
            },
            { id: 'password' as TabKey, icon: KeyRound, label: L('修改密码', 'Password') },
            { id: 'sessions' as TabKey, icon: LogOut, label: L('会话与令牌', 'Sessions') },
          ].map((item) => {
            const Icon = item.icon;
            const active = tab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setTab(item.id)}
                className={`flex items-center gap-1.5 border-b-2 px-3 py-2 text-[13px] font-medium transition-colors ${
                  active
                    ? 'border-[var(--accent)] text-[var(--accent-text)]'
                    : 'border-transparent text-[var(--text-muted)] hover:text-[var(--text-primary)]'
                }`}
              >
                <Icon className="h-3.5 w-3.5" />
                {item.label}
              </button>
            );
          })}
        </div>

        {/* Body */}
        <div className="flex-1 space-y-4 overflow-y-auto p-5 text-[13px]">
          {tab === '2fa' && (
            <>
              {/* Status banner */}
              <div
                className={`flex items-center justify-between rounded-xl border p-3.5 ${
                  user.totpEnabled
                    ? 'border-emerald-500/35 bg-[var(--status-ok-soft)]'
                    : 'border-amber-500/35 bg-[var(--status-warn-soft)]'
                }`}
              >
                <div className="flex items-center gap-2.5">
                  {user.totpEnabled ? (
                    <ShieldCheck className="h-5 w-5 shrink-0 text-emerald-500" />
                  ) : (
                    <ShieldAlert className="h-5 w-5 shrink-0 text-amber-500" />
                  )}
                  <div>
                    <div className="font-semibold text-[var(--text-primary)]">
                      {user.totpEnabled
                        ? L('双因素认证已启用 (TOTP)', 'Two-Factor Authentication Enabled')
                        : L('尚未启用双因素认证', 'Two-Factor Authentication Disabled')}
                    </div>
                    <div className="text-[12px] text-[var(--text-muted)]">
                      {user.totpEnabled
                        ? L(
                            `剩余一次性恢复码：${user.recoveryCodesRemaining ?? 0} 个`,
                            `Remaining recovery codes: ${user.recoveryCodesRemaining ?? 0}`
                          )
                        : L(
                            '兼容 Google Authenticator、Apple 密码、1Password、Microsoft Authenticator，纯内网离线可用',
                            'Works offline with Google Authenticator, Apple Passwords, 1Password, Microsoft Authenticator'
                          )}
                    </div>
                  </div>
                </div>
                {!user.totpEnabled && !setupData && (
                  <button
                    type="button"
                    onClick={handleStart2FASetup}
                    disabled={loadingSetup}
                    className="ops-btn-primary keep-white flex shrink-0 items-center gap-1.5 rounded-lg px-3 py-1.5 text-[12.5px] font-semibold disabled:opacity-50"
                  >
                    {loadingSetup ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Smartphone className="h-3.5 w-3.5" />}
                    {L('开启 2FA', 'Enable 2FA')}
                  </button>
                )}
              </div>

              {/* Newly generated recovery codes panel (shown once) */}
              {recoveryCodes && recoveryCodes.length > 0 && (
                <div className="rounded-xl border border-amber-500/40 bg-[var(--bg-surface-2)] p-4">
                  <div className="mb-2 flex items-center justify-between gap-2">
                    <span className="font-semibold text-amber-500">
                      {L('请立即保存一次性恢复码（仅展示这一次）', 'Save Your Recovery Codes Now (Shown Once)')}
                    </span>
                    <div className="flex items-center gap-1.5">
                      <button
                        type="button"
                        onClick={() => handleCopyText(recoveryCodes.join('\n'), 'codes')}
                        className="flex items-center gap-1 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2 py-1 text-[11.5px] text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                      >
                        {copiedCodes ? <Check className="h-3 w-3 text-emerald-500" /> : <Copy className="h-3 w-3" />}
                        {L('复制', 'Copy')}
                      </button>
                      <button
                        type="button"
                        onClick={() => handleDownloadRecoveryCodes(recoveryCodes)}
                        className="flex items-center gap-1 rounded-md border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2 py-1 text-[11.5px] text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                      >
                        <Download className="h-3 w-3" />
                        {L('下载 .txt', 'Download')}
                      </button>
                    </div>
                  </div>
                  <p className="mb-3 text-[12px] text-[var(--text-muted)]">
                    {L(
                      '如手机丢失，可使用任一恢复码登录（每个仅可用一次）。也可在控制节点本机执行 ./webops --reset-mfa ' + user.username + ' 应急重置。',
                      'Use any code once if you lose your authenticator device, or run ./webops --reset-mfa ' + user.username + ' on the control node.'
                    )}
                  </p>
                  <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
                    {recoveryCodes.map((code) => (
                      <div
                        key={code}
                        className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2.5 py-1.5 text-center font-mono text-[12.5px] font-semibold tracking-wider text-[var(--text-primary)]"
                      >
                        {code}
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {/* Setup QR + confirm form */}
              {!user.totpEnabled && setupData && (
                <form onSubmit={handleEnable2FA} className="space-y-4 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface-2)] p-4">
                  <div className="flex flex-col items-center gap-4 sm:flex-row sm:items-start">
                    <div className="shrink-0 rounded-xl border border-[var(--border-subtle)] bg-white p-2 shadow-sm">
                      <img src={qrDataUri} alt="2FA QR Code" className="h-40 w-40" />
                    </div>
                    <div className="min-w-0 flex-1 space-y-2.5">
                      <div className="font-semibold text-[var(--text-primary)]">
                        {L('步骤 1：使用验证器 App 扫描左侧二维码', 'Step 1: Scan QR Code in Authenticator App')}
                      </div>
                      <p className="text-[12px] leading-relaxed text-[var(--text-muted)]">
                        {L(
                          '无法扫码时，可在验证器中选择“手动输入设置密钥”（时间基准 TOTP / 6 位 / 30 秒）：',
                          'Or manually enter this Base32 secret (Time-based TOTP, 6 digits, 30s):'
                        )}
                      </p>
                      <div className="flex items-center gap-1.5">
                        <code className="flex-1 break-all rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2.5 py-1.5 font-mono text-[12px] tracking-wider text-[var(--accent-text)]">
                          {setupData.secret}
                        </code>
                        <button
                          type="button"
                          onClick={() => handleCopyText(setupData.secret, 'secret')}
                          className="shrink-0 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-2 text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                          title={L('复制密钥', 'Copy secret')}
                        >
                          {copiedSecret ? <Check className="h-3.5 w-3.5 text-emerald-500" /> : <Copy className="h-3.5 w-3.5" />}
                        </button>
                      </div>
                    </div>
                  </div>

                  <div className="border-t border-[var(--border-subtle)] pt-3">
                    <div className="mb-2.5 font-semibold text-[var(--text-primary)]">
                      {L('步骤 2：输入登录密码与 6 位动态验证码完成激活', 'Step 2: Verify Password & 6-Digit Code')}
                    </div>
                    <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                      <div>
                        <label className="mb-1 block text-[12px] text-[var(--text-secondary)]">
                          {L('当前登录密码', 'Current Password')}
                        </label>
                        <input
                          type="password"
                          value={mfaPassword}
                          onChange={(e) => setMfaPassword(e.target.value)}
                          required
                          className="ops-input w-full rounded-lg px-3 py-2 text-[13px]"
                        />
                      </div>
                      <div>
                        <label className="mb-1 block text-[12px] text-[var(--text-secondary)]">
                          {L('6 位动态验证码', '6-Digit TOTP Code')}
                        </label>
                        <input
                          value={mfaCode}
                          onChange={(e) => setMfaCode(e.target.value)}
                          required
                          inputMode="numeric"
                          placeholder="000000"
                          className="ops-input w-full rounded-lg px-3 py-2 font-mono text-[14px] tracking-[0.25em]"
                        />
                      </div>
                    </div>
                    <div className="mt-3 flex justify-end gap-2">
                      <button
                        type="button"
                        onClick={() => setSetupData(null)}
                        className="rounded-lg border border-[var(--border-subtle)] px-3 py-1.5 text-[12.5px] text-[var(--text-secondary)] hover:bg-[var(--bg-elevated)]"
                      >
                        {L('取消', 'Cancel')}
                      </button>
                      <button
                        type="submit"
                        disabled={mfaSubmitting}
                        className="ops-btn-primary keep-white flex items-center gap-1.5 rounded-lg px-3.5 py-1.5 text-[12.5px] font-semibold disabled:opacity-50"
                      >
                        {mfaSubmitting && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                        {L('验证并开启 2FA', 'Verify & Enable')}
                      </button>
                    </div>
                  </div>
                </form>
              )}

              {/* Actions when 2FA is already enabled */}
              {user.totpEnabled && (
                <div className="space-y-3">
                  <div className="flex flex-wrap gap-2">
                    <button
                      type="button"
                      onClick={() => {
                        setMfaActionMode(mfaActionMode === 'regen' ? 'none' : 'regen');
                        setMfaPassword('');
                        setMfaCode('');
                      }}
                      className="flex items-center gap-1.5 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface-2)] px-3 py-2 text-[12.5px] font-medium text-[var(--text-primary)] hover:border-[var(--accent-border)]"
                    >
                      <RefreshCw className="h-3.5 w-3.5 text-[var(--accent-text)]" />
                      {L('重新生成恢复码', 'Regenerate Recovery Codes')}
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        setMfaActionMode(mfaActionMode === 'disable' ? 'none' : 'disable');
                        setMfaPassword('');
                        setMfaCode('');
                      }}
                      className="flex items-center gap-1.5 rounded-lg border border-rose-500/35 bg-[var(--status-danger-soft)] px-3 py-2 text-[12.5px] font-medium text-[var(--status-danger-text)] hover:opacity-90"
                    >
                      <ShieldAlert className="h-3.5 w-3.5" />
                      {L('关闭双因素认证', 'Disable 2FA')}
                    </button>
                  </div>

                  {mfaActionMode !== 'none' && (
                    <form
                      onSubmit={mfaActionMode === 'disable' ? handleDisable2FA : handleRegenRecovery}
                      className="space-y-3 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface-2)] p-4"
                    >
                      <div className="font-semibold text-[var(--text-primary)]">
                        {mfaActionMode === 'disable'
                          ? L('确认关闭双因素认证', 'Confirm Disabling 2FA')
                          : L('确认重新生成 8 个恢复码（旧恢复码将立即失效）', 'Confirm Regenerating 8 Recovery Codes')}
                      </div>
                      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                        <div>
                          <label className="mb-1 block text-[12px] text-[var(--text-secondary)]">
                            {L('当前登录密码', 'Current Password')}
                          </label>
                          <input
                            type="password"
                            value={mfaPassword}
                            onChange={(e) => setMfaPassword(e.target.value)}
                            required
                            className="ops-input w-full rounded-lg px-3 py-2 text-[13px]"
                          />
                        </div>
                        <div>
                          <label className="mb-1 block text-[12px] text-[var(--text-secondary)]">
                            {mfaActionMode === 'disable'
                              ? L('6 位动态码或恢复码', '6-Digit Code or Recovery Code')
                              : L('当前 6 位动态验证码', 'Current 6-Digit TOTP Code')}
                          </label>
                          <input
                            value={mfaCode}
                            onChange={(e) => setMfaCode(e.target.value)}
                            required
                            placeholder={mfaActionMode === 'disable' ? '000000 / XXXX-XXXX' : '000000'}
                            className="ops-input w-full rounded-lg px-3 py-2 font-mono text-[13.5px]"
                          />
                        </div>
                      </div>
                      <div className="flex justify-end gap-2">
                        <button
                          type="button"
                          onClick={() => setMfaActionMode('none')}
                          className="rounded-lg border border-[var(--border-subtle)] px-3 py-1.5 text-[12.5px] text-[var(--text-secondary)]"
                        >
                          {L('取消', 'Cancel')}
                        </button>
                        <button
                          type="submit"
                          disabled={mfaSubmitting}
                          className={`keep-white flex items-center gap-1.5 rounded-lg px-3.5 py-1.5 text-[12.5px] font-semibold disabled:opacity-50 ${
                            mfaActionMode === 'disable' ? 'bg-rose-600 hover:bg-rose-500' : 'ops-btn-primary'
                          }`}
                        >
                          {mfaSubmitting && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                          {mfaActionMode === 'disable' ? L('确认关闭', 'Confirm Disable') : L('重新生成', 'Regenerate')}
                        </button>
                      </div>
                    </form>
                  )}
                </div>
              )}
            </>
          )}

          {tab === 'passkeys' && (
            <div className="space-y-4">
              {!passkeyEnv.supported && (
                <div className="rounded-xl border border-amber-500/35 bg-[var(--status-warn-soft)] p-3.5 text-[12.5px]">
                  <div className="font-semibold text-[var(--text-primary)]">
                    {passkeyEnv.reason === 'raw_ip'
                      ? L(
                          `当前通过纯 IP（${passkeyEnv.hostname}）访问，浏览器会拦截 Passkey`,
                          `Accessing via raw IP (${passkeyEnv.hostname}) blocks browser Passkeys`
                        )
                      : L('当前页面不支持 Passkey（需 HTTPS 安全上下文）', 'Passkeys unavailable (requires HTTPS secure context)')}
                  </div>
                  <p className="mt-1 leading-relaxed text-[var(--text-muted)]">
                    {L(
                      'WebAuthn 规范要求使用 localhost 或域名（如在内网 DNS 或本机 /etc/hosts 配置 webops.local 指向服务器，并通过 HTTPS 访问）。',
                      'WebAuthn requires localhost or a domain name (e.g. map webops.local in internal DNS or /etc/hosts and open over HTTPS).'
                    )}
                  </p>
                </div>
              )}

              {/* Register new passkey */}
              <form
                onSubmit={handleAddPasskey}
                className="space-y-3 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface-2)] p-4"
              >
                <div className="flex items-center gap-2 font-semibold text-[var(--text-primary)]">
                  <Fingerprint className="h-4 w-4 text-[var(--accent-text)]" />
                  <span>{L('添加新的通行密钥 (Passkey)', 'Register a New Passkey')}</span>
                </div>
                <p className="text-[12px] text-[var(--text-muted)]">
                  {L(
                    '支持 Mac Touch ID、Windows Hello、iPhone/Android 生物识别、iCloud 钥匙串、1Password 及 YubiKey 硬件安全密钥，登录后可一键免密验证。',
                    'Works with Touch ID, Windows Hello, iCloud Keychain, 1Password, Face ID, and hardware security keys (YubiKey) for one-tap phishing-resistant sign-in.'
                  )}
                </p>
                <div className="flex flex-col gap-2 sm:flex-row">
                  <input
                    value={newPasskeyName}
                    onChange={(e) => setNewPasskeyName(e.target.value)}
                    placeholder={L('设备名称，例如：MacBook Touch ID', 'Device label, e.g. MacBook Touch ID')}
                    maxLength={80}
                    className="ops-input flex-1 rounded-lg px-3 py-2 text-[13px]"
                  />
                  <button
                    type="submit"
                    disabled={registeringPasskey || !passkeyEnv.supported}
                    className="ops-btn-primary keep-white flex shrink-0 items-center justify-center gap-1.5 rounded-lg px-4 py-2 text-[12.5px] font-semibold disabled:opacity-50"
                  >
                    {registeringPasskey ? (
                      <Loader2 className="h-3.5 w-3.5 animate-spin" />
                    ) : (
                      <Plus className="h-3.5 w-3.5" />
                    )}
                    {registeringPasskey ? L('请在设备上验证...', 'Follow device prompt...') : L('添加 Passkey', 'Add Passkey')}
                  </button>
                </div>
              </form>

              {/* Passkey-only login toggle */}
              <label
                className={`flex items-start gap-3 rounded-xl border p-3.5 transition-colors ${
                  passkeys.length === 0
                    ? 'cursor-not-allowed border-[var(--border-subtle)] bg-[var(--bg-surface-2)] opacity-60'
                    : user.passkeyOnly
                    ? 'cursor-pointer border-emerald-500/40 bg-[var(--status-ok-soft)]'
                    : 'cursor-pointer border-[var(--border-subtle)] bg-[var(--bg-surface-2)] hover:border-[var(--accent-border)]'
                }`}
              >
                <input
                  type="checkbox"
                  checked={!!user.passkeyOnly}
                  disabled={updatingPasskeyPolicy || (passkeys.length === 0 && !user.passkeyOnly)}
                  onChange={(e) => void handleTogglePasskeyOnly(e.target.checked)}
                  className="mt-0.5 h-4 w-4 rounded accent-sky-600"
                />
                <div className="min-w-0 flex-1">
                  <div className="flex items-center gap-2 font-semibold text-[var(--text-primary)]">
                    <span>{L('仅支持 Passkey 登录（禁用密码登录）', 'Require Passkey only (disable password login)')}</span>
                    {updatingPasskeyPolicy && <Loader2 className="h-3.5 w-3.5 animate-spin text-[var(--accent-text)]" />}
                  </div>
                  <p className="mt-1 text-[12px] leading-relaxed text-[var(--text-muted)]">
                    {passkeys.length === 0
                      ? L('请先在上方绑定至少 1 个 Passkey 后即可勾选此项。', 'Register at least one Passkey above to enable this option.')
                      : L(
                          `勾选后本账号仅允许通过 Passkey 登录，彻底防范密码撞库与爆破。建议绑定 2 台设备以防丢失；应急可在控制节点执行 ./webops --reset-mfa ${user.username} 恢复密码登录。`,
                          `Blocks password sign-in for this account to eliminate password brute-force/phishing. Registering 2 devices is recommended; recover locally via ./webops --reset-mfa ${user.username}.`
                        )}
                  </p>
                </div>
              </label>

              {/* Step-up password verification for Passkey policy change / deletion */}
              {passkeyStepUp && (
                <form
                  onSubmit={handleConfirmPasskeyStepUp}
                  className="space-y-3 rounded-xl border border-amber-500/40 bg-[var(--status-warn-soft)] p-4"
                >
                  <div className="text-[13px] font-semibold text-[var(--text-primary)]">
                    {passkeyStepUp.kind === 'delete'
                      ? L(`安全确认：移除通行密钥「${passkeyStepUp.pk.name}」`, `Confirm Removal: "${passkeyStepUp.pk.name}"`)
                      : passkeyStepUp.next
                      ? L('安全确认：开启「仅支持 Passkey 登录」', 'Confirm: Enable Passkey-Only Sign-In')
                      : L('安全确认：关闭「仅支持 Passkey 登录」', 'Confirm: Disable Passkey-Only Sign-In')}
                  </div>
                  <p className="text-[12px] text-[var(--text-secondary)]">
                    {L('为防止会话劫持篡改认证策略，请输入当前账号密码以完成二次身份校验。', 'Enter your current account password to verify this security change.')}
                  </p>
                  <div className="flex flex-col gap-2 sm:flex-row">
                    <input
                      type="password"
                      autoFocus
                      required
                      value={passkeyConfirmPassword}
                      onChange={(e) => setPasskeyConfirmPassword(e.target.value)}
                      placeholder={L('请输入当前登录密码', 'Current password')}
                      className="ops-input flex-1 rounded-lg px-3 py-1.5 text-[13px]"
                    />
                    <div className="flex items-center gap-1.5">
                      <button
                        type="button"
                        onClick={() => {
                          setPasskeyStepUp(null);
                          setPasskeyConfirmPassword('');
                        }}
                        className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-3 py-1.5 text-[12px] text-[var(--text-secondary)]"
                      >
                        {L('取消', 'Cancel')}
                      </button>
                      <button
                        type="submit"
                        disabled={updatingPasskeyPolicy || deletingPasskeyId !== null}
                        className={`keep-white rounded-lg px-3.5 py-1.5 text-[12px] font-semibold disabled:opacity-50 ${
                          passkeyStepUp.kind === 'delete' ? 'bg-rose-600 hover:bg-rose-500' : 'ops-btn-primary'
                        }`}
                      >
                        {L('确认', 'Confirm')}
                      </button>
                    </div>
                  </div>
                </form>
              )}

              {/* Registered passkeys list */}
              <div className="space-y-2">
                <div className="flex items-center justify-between text-[12px] font-medium text-[var(--text-muted)]">
                  <span>{L('已绑定的通行密钥', 'Registered Passkeys')}</span>
                  <span>{passkeys.length}</span>
                </div>

                {loadingPasskeys ? (
                  <div className="flex items-center justify-center gap-2 rounded-xl border border-[var(--border-subtle)] py-6 text-[12.5px] text-[var(--text-muted)]">
                    <Loader2 className="h-4 w-4 animate-spin" />
                    {L('加载中...', 'Loading...')}
                  </div>
                ) : passkeys.length === 0 ? (
                  <div className="rounded-xl border border-dashed border-[var(--border-subtle)] py-6 text-center text-[12.5px] text-[var(--text-muted)]">
                    {L('尚未绑定任何 Passkey，点击上方按钮即可使用当前设备指纹/面容快速绑定。', 'No Passkeys registered yet. Add one above to sign in with Touch ID, Windows Hello, or a security key.')}
                  </div>
                ) : (
                  <div className="space-y-2">
                    {passkeys.map((pk) => (
                      <div
                        key={pk.id}
                        className="flex items-center justify-between gap-3 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface-2)] px-3.5 py-2.5"
                      >
                        <div className="min-w-0 flex-1">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <Fingerprint className="h-3.5 w-3.5 shrink-0 text-[var(--accent-text)]" />
                            <span className="truncate font-semibold text-[var(--text-primary)]">{pk.name}</span>
                            <span className="rounded border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-1.5 py-0.5 font-mono text-[10px] text-[var(--text-muted)]">
                              {algLabel(pk.alg)}
                            </span>
                            {pk.backupState && (
                              <span className="rounded bg-[var(--status-ok-soft)] px-1.5 py-0.5 text-[10px] font-medium text-[var(--status-ok-text)]">
                                {L('云同步', 'Synced')}
                              </span>
                            )}
                          </div>
                          <div className="mt-1 text-[11.5px] text-[var(--text-muted)]">
                            {L('创建于', 'Added')} {formatTime(pk.createdAt)}
                            {pk.lastUsedAt && (
                              <>
                                {' · '}
                                {L('最近使用', 'Last used')} {formatTime(pk.lastUsedAt)}
                              </>
                            )}
                          </div>
                        </div>
                        <button
                          type="button"
                          onClick={() => handleDeletePasskey(pk)}
                          disabled={deletingPasskeyId === pk.id || (!!user.passkeyOnly && passkeys.length <= 1)}
                          title={
                            user.passkeyOnly && passkeys.length <= 1
                              ? L('已开启「仅支持 Passkey 登录」，不能删除最后一个通行密钥', 'Cannot remove the last Passkey while Passkey-only is enabled')
                              : L('移除此通行密钥', 'Remove Passkey')
                          }
                          className="rounded-lg p-1.5 text-[var(--text-muted)] hover:bg-[var(--status-danger-soft)] hover:text-[var(--status-danger-text)] disabled:cursor-not-allowed disabled:opacity-40"
                        >
                          {deletingPasskeyId === pk.id ? (
                            <Loader2 className="h-4 w-4 animate-spin" />
                          ) : (
                            <Trash2 className="h-4 w-4" />
                          )}
                        </button>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          )}

          {tab === 'password' && (
            <form onSubmit={handleChangePassword} className="space-y-3.5">
              <div>
                <label className="mb-1 block text-[12.5px] font-medium text-[var(--text-secondary)]">
                  {L('当前密码', 'Current Password')}
                </label>
                <input
                  type="password"
                  value={oldPassword}
                  onChange={(e) => setOldPassword(e.target.value)}
                  required
                  className="ops-input w-full rounded-lg px-3 py-2 text-[13.5px]"
                />
              </div>
              <div>
                <label className="mb-1 block text-[12.5px] font-medium text-[var(--text-secondary)]">
                  {L('新密码', 'New Password')}
                </label>
                <input
                  type="password"
                  value={newPassword}
                  onChange={(e) => setNewPassword(e.target.value)}
                  required
                  className="ops-input w-full rounded-lg px-3 py-2 text-[13.5px]"
                />
                <PasswordStrengthBar password={newPassword} username={user.username} />
              </div>
              <div>
                <label className="mb-1 block text-[12.5px] font-medium text-[var(--text-secondary)]">
                  {L('确认新密码', 'Confirm New Password')}
                </label>
                <input
                  type="password"
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  required
                  className="ops-input w-full rounded-lg px-3 py-2 text-[13.5px]"
                />
              </div>
              <div className="flex items-center justify-between pt-1">
                <span className="text-[11.5px] text-[var(--text-muted)]">
                  {L('修改密码后，其他设备上的旧会话会立即失效', 'Older sessions on other devices will be revoked immediately')}
                </span>
                <button
                  type="submit"
                  disabled={pwSubmitting}
                  className="ops-btn-primary keep-white flex items-center gap-1.5 rounded-lg px-4 py-2 text-[13px] font-semibold disabled:opacity-50"
                >
                  {pwSubmitting && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                  {L('保存新密码', 'Update Password')}
                </button>
              </div>
            </form>
          )}

          {tab === 'sessions' && (
            <div className="space-y-4">
              <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface-2)] p-4">
                <div className="mb-2 font-semibold text-[var(--text-primary)]">
                  {L('当前会话加固策略', 'Active Session Security Controls')}
                </div>
                <ul className="space-y-1.5 text-[12.5px] text-[var(--text-muted)]">
                  <li>
                    • {L('短效 Access JWT（默认 15 分钟）+ 7 天轮换 Refresh Token，均以 HttpOnly + SameSite=Strict Cookie 承载，前端 JS 与 XSS 无法读取令牌', 'Short-lived Access JWT (15m default) + 7-day rotating Refresh Token stored strictly in HttpOnly SameSite=Strict cookies (unreadable by JS/XSS)')}
                  </li>
                  <li>
                    • {L('Refresh Token 具备盗用重放检测：一旦检测到旧刷新令牌被重复使用，立即吊销整条会话链并递增 token_version', 'Automatic Refresh Token reuse detection: replaying any rotated token immediately revokes the entire session family and bumps token_version')}
                  </li>
                  <li>
                    • {L('普通退出登录即在服务端拉黑当前 Access JTI 并吊销刷新链；WebSocket 与下载仅使用 30 秒一次性票据', 'Single-device logout immediately blacklists the Access JTI and revokes the refresh family; WebSockets and downloads use 30s single-use tickets')}
                  </li>
                  <li>
                    • {L('修改密码、开关 2FA、切换仅 Passkey 或点击下方「全部下线」会立即吊销所有设备会话', 'Password changes, 2FA/Passkey-only toggles, or Revoke All immediately terminate sessions across every device')}
                  </li>
                </ul>
              </div>

              <div className="flex items-center justify-between rounded-xl border border-rose-500/35 bg-[var(--status-danger-soft)] p-4">
                <div>
                  <div className="font-semibold text-[var(--status-danger-text)]">
                    {L('注销所有设备会话', 'Sign Out All Devices')}
                  </div>
                  <p className="mt-0.5 text-[12px] text-[var(--text-muted)]">
                    {L('如怀疑令牌泄露或在其他电脑忘记退出，可立即吊销全部登录态。', 'Immediately revoke every active session if a device was left signed in or compromised.')}
                  </p>
                </div>
                <button
                  type="button"
                  onClick={handleLogoutAll}
                  disabled={revokingSessions}
                  className="keep-white flex shrink-0 items-center gap-1.5 rounded-lg bg-rose-600 px-3.5 py-2 text-[12.5px] font-semibold hover:bg-rose-500 disabled:opacity-50"
                >
                  {revokingSessions ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <LogOut className="h-3.5 w-3.5" />}
                  {L('全部下线', 'Revoke All')}
                </button>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
