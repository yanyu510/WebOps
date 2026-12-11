import React, { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Cpu, Globe, KeyRound, Moon, Server, ShieldCheck, Sun } from 'lucide-react';
import { api } from '../api/client';
import { useI18n } from '../i18n';
import { useAppStore } from '../stores/appStore';
import { toast } from '../stores/feedbackStore';
import { useTheme } from '../stores/themeStore';
import { evaluatePassword, PasswordStrengthBar } from '../components/PasswordStrengthBar';

export const SetupWizard: React.FC = () => {
  const { locale, toggleLocale, t, L } = useI18n();
  const { isDark, toggleTheme } = useTheme();
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [defaultClusterName, setDefaultClusterName] = useState(() => t('setup.defaultClusterValue'));
  const [generateDefaultKey, setGenerateDefaultKey] = useState(true);
  const [enrollLocalHost, setEnrollLocalHost] = useState(true);
  const [error, setError] = useState('');
  const [submitting, setSubmitting] = useState(false);

  const setAuth = useAppStore((s) => s.setAuth);
  const navigate = useNavigate();

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    const pwEval = evaluatePassword(password, username);
    if (!pwEval.valid) {
      setError(
        L(
          '密码至少需要 10 位，包含大小写字母、数字、特殊字符中至少 3 类，且不能包含用户名',
          'Password must be at least 10 characters with 3 of uppercase/lowercase/digits/symbols, and must not contain the username'
        )
      );
      return;
    }
    if (password !== confirmPassword) {
      setError(t('setup.errMismatch'));
      return;
    }
    setSubmitting(true);
    try {
      const res = await api.post('/api/setup/init', {
        username,
        password,
        defaultClusterName,
        generateDefaultKey,
        enrollLocalHost,
      });
      setAuth(res.token, res.user);
      if (res.localHostWarning) {
        toast.warning(res.localHostWarning, 7000);
      }
      navigate('/', { replace: true });
    } catch (err: any) {
      setError(err.message || 'Initialization failed');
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

      <div className="ops-card w-full max-w-lg rounded-2xl p-8">
        <div className="mb-6 flex items-center gap-3.5">
          <div className="flex h-11 w-11 shrink-0 items-center justify-center rounded-xl border border-[var(--accent-border)] bg-[var(--accent-soft)] text-[var(--accent-text)]">
            <Cpu className="h-6 w-6" />
          </div>
          <div>
            <h1 className="text-[20px] font-bold tracking-tight text-[var(--text-primary)]">{t('setup.title')}</h1>
            <p className="mt-0.5 text-[13px] text-[var(--text-muted)]">{t('setup.desc')}</p>
          </div>
        </div>

        {error && (
          <div className="mb-4 rounded-lg border border-rose-500/35 bg-[var(--status-danger-soft)] px-3.5 py-2.5 text-[13px] text-[var(--status-danger-text)]">
            {error}
          </div>
        )}

        <form onSubmit={handleSubmit} className="space-y-4">
          <div>
            <label className="mb-1.5 block text-[13px] font-medium text-[var(--text-secondary)]">
              {t('setup.username')}
            </label>
            <input
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              required
              autoComplete="username"
              placeholder={L('请输入管理员用户名', 'Enter administrator username')}
              className="ops-input w-full rounded-lg px-3.5 py-2.5 text-[14px]"
            />
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div>
              <label className="mb-1.5 block text-[13px] font-medium text-[var(--text-secondary)]">
                {t('setup.password')}
              </label>
              <input
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                required
                placeholder={L('至少 10 位强密码', '10+ chars strong password')}
                className="ops-input w-full rounded-lg px-3.5 py-2.5 text-[14px]"
              />
            </div>
            <div>
              <label className="mb-1.5 block text-[13px] font-medium text-[var(--text-secondary)]">
                {t('setup.confirmPassword')}
              </label>
              <input
                type="password"
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                required
                placeholder={t('setup.confirmPlaceholder')}
                className="ops-input w-full rounded-lg px-3.5 py-2.5 text-[14px]"
              />
            </div>
          </div>
          <PasswordStrengthBar password={password} username={username} />

          <div>
            <label className="mb-1.5 block text-[13px] font-medium text-[var(--text-secondary)]">
              {t('setup.defaultCluster')}
            </label>
            <input
              value={defaultClusterName}
              onChange={(e) => setDefaultClusterName(e.target.value)}
              className="ops-input w-full rounded-lg px-3.5 py-2.5 text-[14px]"
            />
          </div>

          <label className="flex cursor-pointer items-start gap-3 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface-2)] p-3.5 hover:border-[var(--border-strong)]">
            <input
              type="checkbox"
              checked={generateDefaultKey}
              onChange={(e) => {
                setGenerateDefaultKey(e.target.checked);
                if (!e.target.checked) setEnrollLocalHost(false);
              }}
              className="mt-1 h-4 w-4 rounded accent-sky-600"
            />
            <div className="text-[13px]">
              <div className="flex items-center gap-1.5 font-semibold text-[var(--text-primary)]">
                <KeyRound className="h-3.5 w-3.5 text-[var(--accent-text)]" />
                {t('setup.genKeyTitle')}
              </div>
              <p className="mt-1 leading-relaxed text-[var(--text-muted)]">{t('setup.genKeyDesc')}</p>
            </div>
          </label>

          <label className="flex cursor-pointer items-start gap-3 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface-2)] p-3.5 hover:border-[var(--border-strong)]">
            <input
              type="checkbox"
              checked={enrollLocalHost}
              onChange={(e) => {
                setEnrollLocalHost(e.target.checked);
                if (e.target.checked) setGenerateDefaultKey(true);
              }}
              className="mt-1 h-4 w-4 rounded accent-sky-600"
            />
            <div className="text-[13px]">
              <div className="flex items-center gap-1.5 font-semibold text-[var(--text-primary)]">
                <Server className="h-3.5 w-3.5 text-[var(--accent-text)]" />
                {t('setup.enrollLocalTitle')}
              </div>
              <p className="mt-1 leading-relaxed text-[var(--text-muted)]">{t('setup.enrollLocalDesc')}</p>
            </div>
          </label>

          <button
            type="submit"
            disabled={submitting}
            className="ops-btn-primary keep-white flex w-full items-center justify-center gap-2 rounded-lg py-2.5 text-[14px] font-semibold disabled:opacity-50"
          >
            <ShieldCheck className="h-4 w-4" />
            {submitting ? t('setup.submitting') : t('setup.submit')}
          </button>
        </form>
      </div>
    </div>
  );
};
