import React, { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Cpu, Globe, KeyRound, ShieldCheck } from 'lucide-react';
import { api } from '../api/client';
import { useI18n } from '../i18n';
import { useAppStore } from '../stores/appStore';

export const SetupWizard: React.FC = () => {
  const { locale, toggleLocale, t } = useI18n();
  const [username, setUsername] = useState('admin');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [defaultClusterName, setDefaultClusterName] = useState(() => t('setup.defaultClusterValue'));
  const [generateDefaultKey, setGenerateDefaultKey] = useState(true);
  const [error, setError] = useState('');
  const [submitting, setSubmitting] = useState(false);

  const setAuth = useAppStore((s) => s.setAuth);
  const navigate = useNavigate();

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    if (password.length < 6) {
      setError(t('setup.errShortPw'));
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
      });
      setAuth(res.token, res.user);
      navigate('/', { replace: true });
    } catch (err: any) {
      setError(err.message || 'Initialization failed');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="relative flex min-h-screen items-center justify-center bg-[#0b0f17] p-6">
      <button
        onClick={toggleLocale}
        className="absolute right-5 top-5 flex items-center gap-1.5 rounded-lg border border-slate-800 bg-slate-900/80 px-3 py-1.5 text-xs text-slate-300 hover:border-cyan-500/40 hover:text-cyan-300"
      >
        <Globe className="h-3.5 w-3.5 text-cyan-400" />
        {locale === 'en' ? '简体中文' : 'English'}
      </button>

      <div className="w-full max-w-lg rounded-2xl border border-slate-800 bg-[#101725] p-8 shadow-2xl shadow-black/50">
        <div className="mb-6 flex items-center gap-3">
          <div className="flex h-11 w-11 items-center justify-center rounded-xl bg-gradient-to-br from-cyan-500 to-blue-600 shadow-lg shadow-cyan-500/25">
            <Cpu className="h-6 w-6 text-white" />
          </div>
          <div>
            <h1 className="text-xl font-bold text-white">{t('setup.title')}</h1>
            <p className="text-xs text-slate-400">{t('setup.desc')}</p>
          </div>
        </div>

        {error && (
          <div className="mb-4 rounded-lg border border-rose-500/40 bg-rose-500/10 px-3.5 py-2.5 text-xs text-rose-300">
            {error}
          </div>
        )}

        <form onSubmit={handleSubmit} className="space-y-4">
          <div>
            <label className="mb-1.5 block text-xs font-medium text-slate-300">{t('setup.username')}</label>
            <input
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              required
              className="w-full rounded-lg border border-slate-700 bg-slate-900/90 px-3.5 py-2 text-sm text-white focus:border-cyan-500 focus:outline-none"
            />
          </div>

          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className="mb-1.5 block text-xs font-medium text-slate-300">{t('setup.password')}</label>
              <input
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                required
                placeholder={t('setup.passwordPlaceholder')}
                className="w-full rounded-lg border border-slate-700 bg-slate-900/90 px-3.5 py-2 text-sm text-white focus:border-cyan-500 focus:outline-none"
              />
            </div>
            <div>
              <label className="mb-1.5 block text-xs font-medium text-slate-300">{t('setup.confirmPassword')}</label>
              <input
                type="password"
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                required
                placeholder={t('setup.confirmPlaceholder')}
                className="w-full rounded-lg border border-slate-700 bg-slate-900/90 px-3.5 py-2 text-sm text-white focus:border-cyan-500 focus:outline-none"
              />
            </div>
          </div>

          <div>
            <label className="mb-1.5 block text-xs font-medium text-slate-300">{t('setup.defaultCluster')}</label>
            <input
              value={defaultClusterName}
              onChange={(e) => setDefaultClusterName(e.target.value)}
              className="w-full rounded-lg border border-slate-700 bg-slate-900/90 px-3.5 py-2 text-sm text-white focus:border-cyan-500 focus:outline-none"
            />
          </div>

          <label className="flex cursor-pointer items-start gap-3 rounded-xl border border-slate-800 bg-slate-900/50 p-3.5">
            <input
              type="checkbox"
              checked={generateDefaultKey}
              onChange={(e) => setGenerateDefaultKey(e.target.checked)}
              className="mt-0.5 h-4 w-4 rounded border-slate-600 accent-cyan-500"
            />
            <div className="text-xs">
              <div className="flex items-center gap-1.5 font-medium text-slate-200">
                <KeyRound className="h-3.5 w-3.5 text-cyan-400" />
                {t('setup.genKeyTitle')}
              </div>
              <p className="mt-0.5 text-slate-400">{t('setup.genKeyDesc')}</p>
            </div>
          </label>

          <button
            type="submit"
            disabled={submitting}
            className="flex w-full items-center justify-center gap-2 rounded-lg bg-gradient-to-r from-cyan-500 to-blue-600 py-2.5 text-sm font-semibold text-white shadow-lg shadow-cyan-500/20 hover:from-cyan-400 hover:to-blue-500 disabled:opacity-50"
          >
            <ShieldCheck className="h-4 w-4" />
            {submitting ? t('setup.submitting') : t('setup.submit')}
          </button>
        </form>
      </div>
    </div>
  );
};
