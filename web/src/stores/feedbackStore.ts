import { create } from 'zustand';

export type ToastTone = 'success' | 'error' | 'warning' | 'info';

export interface ToastItem {
  id: string;
  tone: ToastTone;
  message: string;
}

export interface ConfirmOptions {
  title?: string;
  message: string;
  confirmText?: string;
  cancelText?: string;
  danger?: boolean;
}

interface PendingConfirm {
  options: ConfirmOptions;
  resolve: (accepted: boolean) => void;
}

interface FeedbackState {
  toasts: ToastItem[];
  confirmState: PendingConfirm | null;
  pushToast: (tone: ToastTone, message: string, durationMs?: number) => void;
  dismissToast: (id: string) => void;
  openConfirm: (options: ConfirmOptions) => Promise<boolean>;
  resolveConfirm: (accepted: boolean) => void;
}

let seq = 1;

export const useFeedbackStore = create<FeedbackState>((set, get) => ({
  toasts: [],
  confirmState: null,

  pushToast: (tone, message, durationMs = 4000) => {
    const id = `t_${Date.now()}_${seq++}`;
    set((s) => ({ toasts: [...s.toasts.slice(-4), { id, tone, message }] }));
    if (durationMs > 0) {
      window.setTimeout(() => {
        get().dismissToast(id);
      }, durationMs);
    }
  },

  dismissToast: (id) => {
    set((s) => ({ toasts: s.toasts.filter((t) => t.id !== id) }));
  },

  openConfirm: (options) => {
    // If another confirm is open, cancel the previous one gracefully
    const prev = get().confirmState;
    if (prev) prev.resolve(false);
    return new Promise<boolean>((resolve) => {
      set({ confirmState: { options, resolve } });
    });
  },

  resolveConfirm: (accepted) => {
    const cur = get().confirmState;
    set({ confirmState: null });
    cur?.resolve(accepted);
  },
}));

export const toast = {
  success: (msg: string, ms?: number) => useFeedbackStore.getState().pushToast('success', msg, ms),
  error: (msg: string, ms?: number) => useFeedbackStore.getState().pushToast('error', msg, ms ?? 5200),
  warning: (msg: string, ms?: number) => useFeedbackStore.getState().pushToast('warning', msg, ms ?? 4600),
  info: (msg: string, ms?: number) => useFeedbackStore.getState().pushToast('info', msg, ms),
};

export function confirmDialog(options: ConfirmOptions | string): Promise<boolean> {
  const opts: ConfirmOptions = typeof options === 'string' ? { message: options } : options;
  return useFeedbackStore.getState().openConfirm(opts);
}
