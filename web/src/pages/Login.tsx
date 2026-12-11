import React, { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { ArrowLeft, Cpu, Fingerprint, Globe, Loader2, Lock, Moon, ShieldCheck, Sun } from 'lucide-react';
import { api } from '../api/client';
import { useI18n } from '../i18n';
import { useAppStore } from '../stores/appStore';
import { toast } from '../stores/feedbackStore';
import { useTheme } from '../stores/themeStore';
import { authenticateWithPasskey, checkPasskeyEnvironment, formatPasskeyError } from '../utils/webauthn';

export const Login: React.FC = () => {
  const { locale, toggleLocale, t, L } = useI18n();
  const { isDark, toggleTheme } = useTheme();
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [mfaToken, setMfaToken] = useState('');
  const [mfaUsername, setMfaUsername] = useState('');
  const [mfaCode, setMfaCode] = useState('');
  const [error, setError] = useState('');
  const [passkeyOnlyHint, setPasskeyOnlyHint] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [passkeyLoading, setPasskeyLoading] = useState(false);

  const setAuth = useAppStore((s) => s.setAuth);
  const navigate = useNavigate();
  const passkeyEnv = checkPasskeyEnvironment();

  const handlePasskeyLogin = async () => {
    setError('');
    if (!passkeyEnv.supported) {
      if (passkeyEnv.reason === 'raw_ip') {
        setError(
          L(
            `浏览器 Passkey 不支持纯 IP（${passkeyEnv.hostname}），请改用 localhost 或通过域名（HTTPS）访问`,
            `Browser Passkeys do not support raw IPs (${passkeyEnv.hostname}); access via localhost or an HTTPS domain`
          )
        );
      } else {
        setError(
          L(
            '当前浏览器环境不支持 Passkey（需要 HTTPS 安全上下文）',
            'Passkeys are unavailable in this browser context (HTTPS required)'
          )
        );
      }
      return;
    }
    setPasskeyLoading(true);
    try {
      const res = await authenticateWithPasskey(username);
      setAuth(res.token, res.user);
      navigate('/', { replace: true });
    } catch (err: any) {
      setError(formatPasskeyError(err, L));
    } finally {
      setPasskeyLoading(false);
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setPasskeyOnlyHint(false);
    setSubmitting(true);
    try {
      const res = await api.post('/api/auth/login', { username, password });
      if (res.mfaRequired && res.mfaToken) {
        setMfaToken(res.mfaToken);
        setMfaUsername(res.username || username);
        setMfaCode('');
        return;
      }
      setAuth(res.token, res.user);
      navigate('/', { replace: true });
    } catch (err: any) {
      if (err?.data?.passkeyOnly) {
        setPasskeyOnlyHint(true);
      }
      setError(err.message || 'Login failed');
    } finally {
      setSubmitting(false);
    }
  };

  const handleSubmit2FA = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setSubmitting(true);
    try {
      const res = await api.post('/api/auth/login/2fa', {
        mfaToken,
        code: mfaCode.trim(),
      });
      setAuth(res.token, res.user);
      if (res.usedRecoveryCode) {
        toast.warning(
          L(
            `本次使用了恢复码登录，剩余恢复码：${res.recoveryCodesRemaining ?? 0} 个`,
            `Signed in with a recovery code. Remaining recovery codes: ${res.recoveryCodesRemaining ?? 0}`
          ),
          7000
        );
      }
      navigate('/', { replace: true });
    } catch (err: any) {
      setError(err.message || L('验证码错误', 'Verification failed'));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="ops-auth-grid relative flex min-h-screen items-center justify-center p-6">
      <div className="absolute right-5 top-5 flex items-center gap-2">
        <button
          type="button"
          onClick={toggleTheme}
          title={t('nav.switchTheme')}
          className="flex items-center gap-1.5 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-3 py-1.5 text-[13px] font-medium text-[var(--text-secondary)] shadow-sm hover:border-[var(--accent-border)] hover:text-[var(--accent-text)]"
        >
          {isDark ? <Sun className="h-3.5 w-3.5 text-amber-400" /> : <Moon className="h-3.5 w-3.5 text-sky-600" />}
          {isDark ? t('nav.themeLight') : t('nav.themeDark')}
        </button>
        <button
          type="button"
          onClick={toggleLocale}
          className="flex items-center gap-1.5 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-3 py-1.5 text-[13px] font-medium text-[var(--text-secondary)] shadow-sm hover:border-[var(--accent-border)] hover:text-[var(--accent-text)]"
        >
          <Globe className="h-3.5 w-3.5 text-[var(--accent-text)]" />
          {locale === 'en' ? '简体中文' : 'English'}
        </button>
      </div>

      <div className="ops-card w-full max-w-[400px] rounded-2xl p-8">
        <div className="mb-7 flex flex-col items-center text-center">
          <div className="mb-3.5 flex h-12 w-12 items-center justify-center rounded-xl border border-[var(--accent-border)] bg-[var(--accent-soft)] text-[var(--accent-text)]">
            {mfaToken ? <ShieldCheck className="h-6 w-6" /> : <Cpu className="h-6 w-6" />}
          </div>
          <h1 className="text-[22px] font-bold tracking-tight text-[var(--text-primary)]">
            {mfaToken ? L('双因素认证', 'Two-Factor Verification') : 'WebOps'}
          </h1>
          <p className="mt-1 text-[13.5px] text-[var(--text-muted)]">
            {mfaToken
              ? L(`请输入 ${mfaUsername} 的 6 位动态验证码或恢复码`, `Enter 6-digit TOTP or recovery code for ${mfaUsername}`)
              : t('login.subtitle')}
          </p>
        </div>

        {error && (
          <div className="mb-5 rounded-lg border border-rose-500/35 bg-[var(--status-danger-soft)] px-3.5 py-2.5 text-[13px] text-[var(--status-danger-text)]">
            {error}
          </div>
        )}

        {!mfaToken ? (
          <form onSubmit={handleSubmit} className="space-y-4">
            <div>
              <label className="mb-1.5 block text-[13px] font-medium text-[var(--text-secondary)]">
                {t('login.username')}
              </label>
              <input
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                required
                autoFocus
                autoComplete="username"
                placeholder={L('请输入用户名', 'Enter username')}
                className="ops-input w-full rounded-lg px-3.5 py-2.5 text-[14px]"
              />
            </div>
            <div>
              <label className="mb-1.5 block text-[13px] font-medium text-[var(--text-secondary)]">
                {t('login.password')}
              </label>
              <input
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                required
                className="ops-input w-full rounded-lg px-3.5 py-2.5 text-[14px]"
              />
            </div>
            <button
              type="submit"
              disabled={submitting || passkeyLoading}
              className="ops-btn-primary keep-white mt-2 flex w-full items-center justify-center gap-2 rounded-lg py-2.5 text-[14px] font-semibold disabled:opacity-50"
            >
              <Lock className="h-4 w-4" />
              {submitting ? t('login.submitting') : t('login.submit')}
            </button>

            <div className="relative py-1">
              <div className="absolute inset-0 flex items-center">
                <div className="w-full border-t border-[var(--border-subtle)]" />
              </div>
              <div className="relative flex justify-center text-[11.5px]">
                <span className="bg-[var(--bg-surface)] px-2.5 text-[var(--text-muted)]">
                  {L('或使用通行密钥', 'or sign in with')}
                </span>
              </div>
            </div>

            <button
              type="button"
              onClick={handlePasskeyLogin}
              disabled={submitting || passkeyLoading}
              className={`flex w-full items-center justify-center gap-2 rounded-lg py-2.5 text-[13.5px] font-semibold transition-colors disabled:opacity-50 ${
                passkeyOnlyHint
                  ? 'ops-btn-primary keep-white ring-2 ring-[var(--accent)]/40'
                  : 'border border-[var(--border-subtle)] bg-[var(--bg-surface-2)] text-[var(--text-primary)] hover:border-[var(--accent-border)] hover:bg-[var(--accent-soft)] hover:text-[var(--accent-text)]'
              }`}
            >
              {passkeyLoading ? (
                <Loader2 className="h-4 w-4 animate-spin" />
              ) : (
                <Fingerprint className={`h-4 w-4 ${passkeyOnlyHint ? 'text-white' : 'text-[var(--accent-text)]'}`} />
              )}
              {passkeyLoading ? L('等待设备验证...', 'Waiting for Passkey...') : L('使用 Passkey 登录', 'Sign in with Passkey')}
            </button>
          </form>
        ) : (
          <form onSubmit={handleSubmit2FA} className="space-y-4">
            <div>
              <label className="mb-1.5 block text-[13px] font-medium text-[var(--text-secondary)]">
                {L('6 位动态验证码 / 恢复码', '6-Digit TOTP / Recovery Code')}
              </label>
              <input
                value={mfaCode}
                onChange={(e) => setMfaCode(e.target.value)}
                required
                autoFocus
                placeholder="000000"
                className="ops-input w-full rounded-lg px-3.5 py-2.5 text-center font-mono text-[18px] tracking-[0.28em]"
              />
              <p className="mt-1.5 text-[12px] text-[var(--text-muted)]">
                {L(
                  '打开手机验证器读取 6 位数字；如手机丢失，可输入 XXXX-XXXX 格式恢复码。',
                  'Enter the 6-digit code from your authenticator app, or an XXXX-XXXX recovery code.'
                )}
              </p>
            </div>
            <button
              type="submit"
              disabled={submitting}
              className="ops-btn-primary keep-white flex w-full items-center justify-center gap-2 rounded-lg py-2.5 text-[14px] font-semibold disabled:opacity-50"
            >
              <ShieldCheck className="h-4 w-4" />
              {submitting ? L('验证中...', 'Verifying...') : L('验证并登录', 'Verify & Sign In')}
            </button>
            <button
              type="button"
              onClick={() => {
                setMfaToken('');
                setMfaCode('');
                setError('');
              }}
              className="flex w-full items-center justify-center gap-1.5 rounded-lg border border-[var(--border-subtle)] py-2 text-[13px] text-[var(--text-secondary)] hover:bg-[var(--bg-elevated)] hover:text-[var(--text-primary)]"
            >
              <ArrowLeft className="h-3.5 w-3.5" />
              {L('返回账号密码登录', 'Back to Password Sign-In')}
            </button>
          </form>
        )}
      </div>
    </div>
  );
};
