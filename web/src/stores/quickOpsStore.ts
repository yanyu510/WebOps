import { create } from 'zustand';

export type QuickOpsMode = 'closed' | 'minimized' | 'open';
export type QuickOpsTab = 'terminal' | 'files' | 'ai';

interface QuickOpsState {
  mode: QuickOpsMode;
  activeTab: QuickOpsTab;
  sessionActive: boolean;
  openDock: (tab?: QuickOpsTab) => void;
  toggleDock: () => void;
  minimizeDock: () => void;
  closeDock: () => void;
  setActiveTab: (tab: QuickOpsTab) => void;
  setSessionActive: (active: boolean) => void;
}

export const useQuickOpsStore = create<QuickOpsState>((set) => ({
  mode: 'closed',
  activeTab: 'terminal',
  sessionActive: false,

  openDock: (tab) =>
    set((s) => ({
      mode: 'open',
      activeTab: tab ?? s.activeTab,
    })),

  toggleDock: () =>
    set((s) => ({
      mode: s.mode === 'open' ? 'closed' : 'open',
    })),

  minimizeDock: () => set({ mode: 'minimized' }),

  closeDock: () => set({ mode: 'closed' }),

  setActiveTab: (tab) => set({ activeTab: tab }),

  setSessionActive: (active) => set({ sessionActive: active }),
}));
