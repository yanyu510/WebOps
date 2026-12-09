import { useCallback } from 'react';
import { create } from 'zustand';
import { enUS } from './en';
import { zhCN, type TranslationKey } from './zh';

export type Locale = 'zh-CN' | 'en';

const STORAGE_KEY = 'webops_lang';

function detectInitialLocale(): Locale {
  try {
    const saved = localStorage.getItem(STORAGE_KEY);
    if (saved === 'en' || saved === 'zh-CN') return saved;
    if (typeof navigator !== 'undefined' && navigator.language) {
      return navigator.language.toLowerCase().startsWith('zh') ? 'zh-CN' : 'en';
    }
  } catch {
    // ignore
  }
  return 'zh-CN';
}

function applyDocumentMeta(locale: Locale) {
  if (typeof document !== 'undefined') {
    document.documentElement.lang = locale;
    document.title = locale === 'en' ? enUS.appTitle : zhCN.appTitle;
  }
}

interface I18nState {
  locale: Locale;
  setLocale: (locale: Locale) => void;
  toggleLocale: () => void;
}

const initialLocale = detectInitialLocale();
applyDocumentMeta(initialLocale);

export const useI18nStore = create<I18nState>((set, get) => ({
  locale: initialLocale,
  setLocale: (locale) => {
    try {
      localStorage.setItem(STORAGE_KEY, locale);
    } catch {
      // ignore
    }
    applyDocumentMeta(locale);
    set({ locale });
  },
  toggleLocale: () => {
    const next: Locale = get().locale === 'zh-CN' ? 'en' : 'zh-CN';
    get().setLocale(next);
  },
}));

export function getLocale(): Locale {
  return useI18nStore.getState().locale;
}

export function translate(
  locale: Locale,
  key: TranslationKey,
  vars?: Record<string, string | number>
): string {
  const dict = locale === 'en' ? enUS : zhCN;
  let str: string = dict[key] ?? zhCN[key] ?? key;
  if (vars) {
    for (const [k, v] of Object.entries(vars)) {
      str = str.replaceAll(`{${k}}`, String(v));
    }
  }
  return str;
}

export function useI18n() {
  const locale = useI18nStore((s) => s.locale);
  const setLocale = useI18nStore((s) => s.setLocale);
  const toggleLocale = useI18nStore((s) => s.toggleLocale);

  const isEn = locale === 'en';
  const t = useCallback(
    (key: TranslationKey, vars?: Record<string, string | number>) =>
      translate(locale, key, vars),
    [locale]
  );
  const L = useCallback((zh: string, en: string) => (isEn ? en : zh), [isEn]);

  return { locale, isEn, setLocale, toggleLocale, t, L };
}
