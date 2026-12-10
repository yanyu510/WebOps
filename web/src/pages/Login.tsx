import React, { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Cpu, Globe, Lock, Moon, Sun } from 'lucide-react';
import { api } from '../api/client';
import { useI18n } from '../i18n';
import { useAppStore } from '../stores/appStore';
import { useTheme } from '../stores/themeStore';

export const Login: React.FC = () => {
  const { locale, toggleLocale, t } = useI18n();
  const { isDark, toggleTheme } = useTheme();
  const [username, setUsername] = useState('admin');
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  const [submitting, setSubmitting] = useState(false);

  const setAuth = useAppStore((s) => s.setAuth);
  const navigate = useNavigate();

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setSubmitting(true);
    try {
      const res = await api.post('/api/auth/login', { username, password });
      setAuth(res.token, res.user);
      navigate('/', { replace: true });
    } catch (err: any) {
      setError(err.message || 'Login failed');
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
            <Cpu className="h-6 w-6" />
          </div>
          <h1 className="text-[22px] font-bold tracking-tight text-[var(--text-primary)]">WebOps</h1>
          <p className="mt-1 text-[13.5px] text-[var(--text-muted)]">{t('login.subtitle')}</p>
        </div>

        {error && (
          <div className="mb-5 rounded-lg border border-rose-500/35 bg-[var(--status-danger-soft)] px-3.5 py-2.5 text-[13px] text-[var(--status-danger-text)]">
            {error}
          </div>
        )}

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
            disabled={submitting}
            className="ops-btn-primary keep-white mt-2 flex w-full items-center justify-center gap-2 rounded-lg py-2.5 text-[14px] font-semibold disabled:opacity-50"
          >
            <Lock className="h-4 w-4" />
            {submitting ? t('login.submitting') : t('login.submit')}
          </button>
        </form>
      </div>
    </div>
  );
};
