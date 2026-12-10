import React, { useEffect } from 'react';
import { AlertTriangle, CheckCircle2, Info, X, XCircle } from 'lucide-react';
import { useI18n } from '../i18n';
import { useFeedbackStore } from '../stores/feedbackStore';

export const GlobalFeedback: React.FC = () => {
  const { toasts, dismissToast, confirmState, resolveConfirm } = useFeedbackStore();
  const { L } = useI18n();

  useEffect(() => {
    if (!confirmState) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') resolveConfirm(false);
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [confirmState, resolveConfirm]);

  return (
    <>
      {/* Floating Toast Stack */}
      {toasts.length > 0 && (
        <div
          aria-live="polite"
          className="pointer-events-none fixed bottom-16 right-5 z-[100] flex max-w-md flex-col gap-2"
        >
          {toasts.map((t) => {
            const borderTone =
              t.tone === 'success'
                ? 'border-emerald-500/40'
                : t.tone === 'error'
                ? 'border-rose-500/45'
                : t.tone === 'warning'
                ? 'border-amber-500/45'
                : 'border-sky-500/40';

            const Icon =
              t.tone === 'success'
                ? CheckCircle2
                : t.tone === 'error'
                ? XCircle
                : t.tone === 'warning'
                ? AlertTriangle
                : Info;

            const iconColor =
              t.tone === 'success'
                ? 'text-emerald-500'
                : t.tone === 'error'
                ? 'text-rose-500'
                : t.tone === 'warning'
                ? 'text-amber-500'
                : 'text-sky-500';

            return (
              <div
                key={t.id}
                style={{
                  backgroundColor: 'var(--bg-surface)',
                  color: 'var(--text-primary)',
                  boxShadow: 'var(--shadow-elevated)',
                }}
                className={`pointer-events-auto flex items-start gap-2.5 rounded-xl border px-3.5 py-2.5 text-[13.5px] ${borderTone}`}
              >
                <Icon className={`mt-0.5 h-4 w-4 shrink-0 ${iconColor}`} />
                <div className="min-w-0 flex-1 break-words leading-snug">{t.message}</div>
                <button
                  type="button"
                  onClick={() => dismissToast(t.id)}
                  style={{ color: 'var(--text-muted)' }}
                  className="shrink-0 rounded p-0.5 hover:opacity-80"
                >
                  <X className="h-3.5 w-3.5" />
                </button>
              </div>
            );
          })}
        </div>
      )}

      {/* Global Confirm Dialog */}
      {confirmState && (
        <div
          role="dialog"
          aria-modal="true"
          className="fixed inset-0 z-[110] flex items-center justify-center bg-black/55 p-4 backdrop-blur-[2px]"
          onClick={() => resolveConfirm(false)}
        >
          <div
            style={{
              backgroundColor: 'var(--bg-surface)',
              borderColor: 'var(--border-strong)',
              color: 'var(--text-primary)',
              boxShadow: 'var(--shadow-elevated)',
            }}
            className="w-full max-w-md rounded-xl border p-5"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-start gap-3">
              <div
                className={`mt-0.5 flex h-9 w-9 shrink-0 items-center justify-center rounded-lg ${
                  confirmState.options.danger
                    ? 'bg-rose-500/15 text-rose-500'
                    : 'bg-sky-500/15 text-sky-500'
                }`}
              >
                <AlertTriangle className="h-4 w-4" />
              </div>
              <div className="min-w-0 flex-1">
                <h3 className="text-[15px] font-semibold">
                  {confirmState.options.title ||
                    (confirmState.options.danger
                      ? L('确认高风险操作', 'Confirm Action')
                      : L('请确认', 'Confirm'))}
                </h3>
                <p
                  style={{ color: 'var(--text-secondary)' }}
                  className="mt-1.5 whitespace-pre-wrap text-[13.5px] leading-relaxed"
                >
                  {confirmState.options.message}
                </p>
              </div>
            </div>

            <div className="mt-5 flex items-center justify-end gap-2">
              <button
                type="button"
                onClick={() => resolveConfirm(false)}
                style={{
                  backgroundColor: 'var(--bg-surface-subtle)',
                  borderColor: 'var(--border-strong)',
                  color: 'var(--text-secondary)',
                }}
                className="rounded-lg border px-3.5 py-1.5 text-[13px] font-medium hover:opacity-90"
              >
                {confirmState.options.cancelText || L('取消', 'Cancel')}
              </button>
              <button
                type="button"
                autoFocus
                onClick={() => resolveConfirm(true)}
                className={`rounded-lg px-3.5 py-1.5 text-[13px] font-semibold text-white ${
                  confirmState.options.danger
                    ? 'bg-rose-600 hover:bg-rose-500'
                    : 'ops-btn-primary'
                }`}
              >
                {confirmState.options.confirmText || L('确认', 'Confirm')}
              </button>
            </div>
          </div>
        </div>
      )}
    </>
  );
};
