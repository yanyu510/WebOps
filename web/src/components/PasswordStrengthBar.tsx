import React from 'react';
import { Check, X } from 'lucide-react';
import { useI18n } from '../i18n';

export interface PasswordEval {
  lengthOk: boolean;
  hasUpper: boolean;
  hasLower: boolean;
  hasDigit: boolean;
  hasSymbol: boolean;
  classCount: number;
  classesOk: boolean;
  notContainsUser: boolean;
  valid: boolean;
  score: 0 | 1 | 2 | 3 | 4;
}

export function evaluatePassword(password: string, username?: string): PasswordEval {
  const utf8Bytes = new TextEncoder().encode(password).length;
  const lengthOk = password.length >= 10 && utf8Bytes <= 72;
  const hasUpper = /[A-Z]/.test(password);
  const hasLower = /[a-z]/.test(password);
  const hasDigit = /[0-9]/.test(password);
  const hasSymbol = /[^A-Za-z0-9]/.test(password);
  const classCount = [hasUpper, hasLower, hasDigit, hasSymbol].filter(Boolean).length;
  const classesOk = classCount >= 3;
  const cleanUser = (username || '').trim().toLowerCase();
  const notContainsUser = cleanUser.length < 3 || !password.toLowerCase().includes(cleanUser);
  const valid = lengthOk && classesOk && notContainsUser;

  let score: 0 | 1 | 2 | 3 | 4 = 0;
  if (password.length > 0) {
    let pts = 0;
    if (password.length >= 10) pts++;
    if (password.length >= 14) pts++;
    if (classCount >= 3) pts++;
    if (classCount === 4) pts++;
    if (!notContainsUser) pts = Math.min(pts, 1);
    score = Math.max(1, Math.min(4, pts)) as 1 | 2 | 3 | 4;
  }

  return {
    lengthOk,
    hasUpper,
    hasLower,
    hasDigit,
    hasSymbol,
    classCount,
    classesOk,
    notContainsUser,
    valid,
    score,
  };
}

interface Props {
  password: string;
  username?: string;
}

export const PasswordStrengthBar: React.FC<Props> = ({ password, username }) => {
  const { L } = useI18n();
  const ev = evaluatePassword(password, username);

  if (!password) {
    return (
      <p className="mt-1.5 text-[11.5px] text-[var(--text-muted)]">
        {L(
          '至少 10 位，包含大小写字母、数字、特殊字符中至少 3 类，且不含用户名',
          'At least 10 chars with 3 of: uppercase, lowercase, digits, symbols; no username'
        )}
      </p>
    );
  }

  const barColors = [
    'bg-transparent',
    'bg-rose-500',
    'bg-amber-500',
    'bg-sky-500',
    'bg-emerald-500',
  ];
  const labels = [
    '',
    L('弱', 'Weak'),
    L('一般', 'Fair'),
    L('良好', 'Good'),
    L('强', 'Strong'),
  ];
  const labelColors = [
    '',
    'text-rose-500',
    'text-amber-500',
    'text-sky-500',
    'text-emerald-500',
  ];

  const items = [
    { ok: ev.lengthOk, text: L('至少 10 位字符', '10+ characters') },
    { ok: ev.classesOk, text: L(`字符类型 ${ev.classCount}/3+（大小写/数字/符号）`, `Char classes ${ev.classCount}/3+ (upper/lower/digit/symbol)`) },
    { ok: ev.notContainsUser, text: L('不包含用户名', 'Does not contain username') },
  ];

  return (
    <div className="mt-2 space-y-1.5 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface-2)] px-3 py-2">
      <div className="flex items-center gap-2">
        <div className="grid flex-1 grid-cols-4 gap-1">
          {[1, 2, 3, 4].map((idx) => (
            <span
              key={idx}
              className={`h-1.5 rounded-full transition-colors ${
                ev.score >= idx ? barColors[ev.score] : 'bg-[var(--border-subtle)]'
              }`}
            />
          ))}
        </div>
        <span className={`text-[11.5px] font-semibold ${labelColors[ev.score]}`}>{labels[ev.score]}</span>
      </div>
      <div className="flex flex-wrap gap-x-3 gap-y-1 text-[11.5px]">
        {items.map((it) => (
          <span
            key={it.text}
            className={`inline-flex items-center gap-1 ${
              it.ok ? 'text-emerald-500' : 'text-[var(--text-muted)]'
            }`}
          >
            {it.ok ? <Check className="h-3 w-3 shrink-0" /> : <X className="h-3 w-3 shrink-0 text-rose-400" />}
            {it.text}
          </span>
        ))}
      </div>
    </div>
  );
};
