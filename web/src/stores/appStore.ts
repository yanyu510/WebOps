import { create } from 'zustand';
import { api } from '../api/client';
import type { Cluster, Host, OverviewPayload, Playbook, SSHKey, User } from '../types';
import { configureSessionTimeouts, resetUserActivity } from '../utils/sessionActivity';

export interface TerminalPaneConfig {
  paneId: string;
  hostId: string;
  hostName: string;
  hostAddr: string;
  syncEnabled: boolean;
  mwConnId?: string;
  dockerContainer?: string;
  dockerShell?: string;
  dockerUser?: string;
  dockerUseSudo?: boolean;
}

export type TerminalLayout = '1x1' | '1x2' | '2x1' | '2x2' | '2x3' | '3x3';

interface AppState {
  initialized: boolean | null;
  user: User | null;
  clusters: Cluster[];
  hosts: Host[];
  sshKeys: SSHKey[];
  overview: OverviewPayload | null;
  loadingAuth: boolean;

  // Terminal workspace state (persisted across route switches!)
  terminalPanes: TerminalPaneConfig[];
  terminalLayout: TerminalLayout;
  syncMode: boolean;

  // Pre-selected hosts / playbook for quick handoff between pages
  preselectedHostIds: string[];
  pendingPlaybook: Playbook | null;

  checkAuth: () => Promise<void>;
  setAuth: (token: string, user: User) => void;
  logout: () => void;
  refreshInventory: () => Promise<void>;
  setOverview: (overview: OverviewPayload) => void;

  // Terminal actions
  openTerminalHosts: (hosts: Host[], enableSync?: boolean) => void;
  openMiddlewareTerminal: (host: Host, mwConnId: string, label: string) => void;
  openDockerTerminal: (
    host: Host,
    containerId: string,
    containerName: string,
    opts?: { shell?: string; user?: string; useSudo?: boolean }
  ) => void;
  addTerminalPane: (host: Host) => void;
  removeTerminalPane: (paneId: string) => void;
  togglePaneSync: (paneId: string) => void;
  setAllPanesSync: (enabled: boolean) => void;
  setSyncMode: (enabled: boolean) => void;
  setTerminalLayout: (layout: TerminalLayout) => void;
  setPreselectedHostIds: (ids: string[]) => void;
  setPendingPlaybook: (pb: Playbook | null) => void;
}

export const useAppStore = create<AppState>((set, get) => ({
  initialized: null,
  user: null,
  clusters: [],
  hosts: [],
  sshKeys: [],
  overview: null,
  loadingAuth: true,

  terminalPanes: [],
  terminalLayout: '1x1',
  syncMode: false,
  preselectedHostIds: [],
  pendingPlaybook: null,

  checkAuth: async () => {
    set({ loadingAuth: true });
    try {
      const status = await api.get<{ initialized: boolean }>('/api/setup/status');
      if (!status.initialized) {
        set({ initialized: false, user: null, loadingAuth: false });
        return;
      }
      set({ initialized: true });
      const user = await api.get<User>('/api/auth/me', { redirectOnUnauthorized: false });
      configureSessionTimeouts({
        idleTimeoutSec: user.idleTimeoutSec,
        accessTokenTtlSec: user.accessTokenTtlSec,
      });
      resetUserActivity();
      set({ user, loadingAuth: false });
      await get().refreshInventory();
    } catch {
      set({ user: null, loadingAuth: false });
    }
  },

  setAuth: (_token, user) => {
    configureSessionTimeouts({
      idleTimeoutSec: user.idleTimeoutSec,
      accessTokenTtlSec: user.accessTokenTtlSec,
    });
    resetUserActivity();
    set({ initialized: true, user, loadingAuth: false });
    void get().refreshInventory();
    if (!user.idleTimeoutSec) {
      void api
        .get<User>('/api/auth/me', { redirectOnUnauthorized: false })
        .then((me) => {
          configureSessionTimeouts({
            idleTimeoutSec: me.idleTimeoutSec,
            accessTokenTtlSec: me.accessTokenTtlSec,
          });
        })
        .catch(() => {});
    }
  },

  logout: () => {
    void api.post('/api/auth/logout').catch(() => {
      // ignore network error during logout
    });
    set({ user: null, clusters: [], hosts: [], sshKeys: [], overview: null, terminalPanes: [], terminalLayout: '1x1' });
  },

  refreshInventory: async () => {
    try {
      const [clusters, hosts, sshKeys] = await Promise.all([
        api.get<Cluster[]>('/api/clusters'),
        api.get<Host[]>('/api/hosts'),
        api.get<SSHKey[]>('/api/ssh-keys'),
      ]);
      set({ clusters: clusters || [], hosts: hosts || [], sshKeys: sshKeys || [] });
    } catch {
      // ignore transient errors
    }
  },

  setOverview: (overview) => set({ overview }),

  openTerminalHosts: (hosts, enableSync = false) => {
    const newPanes: TerminalPaneConfig[] = hosts.map((h) => ({
      paneId: `${h.id}-${Math.random().toString(36).slice(2, 8)}`,
      hostId: h.id,
      hostName: h.name,
      hostAddr: `${h.host}:${h.port}`,
      syncEnabled: true,
    }));
    let layout: TerminalLayout = '2x2';
    if (newPanes.length <= 1) layout = '1x1';
    else if (newPanes.length === 2) layout = '1x2';
    else if (newPanes.length <= 4) layout = '2x2';
    else if (newPanes.length <= 6) layout = '2x3';
    else layout = '3x3';

    set({
      terminalPanes: newPanes,
      terminalLayout: layout,
      syncMode: enableSync || newPanes.length > 1,
    });
  },

  openMiddlewareTerminal: (host, mwConnId, label) => {
    const pane: TerminalPaneConfig = {
      paneId: `mw-${mwConnId}-${Math.random().toString(36).slice(2, 7)}`,
      hostId: host.id,
      hostName: label,
      hostAddr: `${host.host}:${host.port}`,
      syncEnabled: false,
      mwConnId,
    };
    const cur = get().terminalPanes;
    const next = [...cur, pane];
    let layout = get().terminalLayout;
    if (next.length === 1) layout = '1x1';
    else if (next.length === 2 && layout === '1x1') layout = '1x2';
    else if (next.length > 2 && (layout === '1x1' || layout === '1x2' || layout === '2x1')) layout = '2x2';
    else if (next.length > 4 && layout === '2x2') layout = '2x3';
    else if (next.length > 6) layout = '3x3';
    set({ terminalPanes: next, terminalLayout: layout, syncMode: false });
  },

  openDockerTerminal: (host, containerId, containerName, opts) => {
    const pane: TerminalPaneConfig = {
      paneId: `dk-${containerId.slice(0, 12)}-${Math.random().toString(36).slice(2, 7)}`,
      hostId: host.id,
      hostName: `${containerName} @ ${host.name}`,
      hostAddr: `${host.host}:${host.port}`,
      syncEnabled: false,
      dockerContainer: containerId,
      dockerShell: opts?.shell || 'auto',
      dockerUser: opts?.user || '',
      dockerUseSudo: !!opts?.useSudo,
    };
    const cur = get().terminalPanes;
    const next = [...cur, pane];
    let layout = get().terminalLayout;
    if (next.length === 1) layout = '1x1';
    else if (next.length === 2 && layout === '1x1') layout = '1x2';
    else if (next.length > 2 && (layout === '1x1' || layout === '1x2' || layout === '2x1')) layout = '2x2';
    else if (next.length > 4 && layout === '2x2') layout = '2x3';
    else if (next.length > 6) layout = '3x3';
    set({ terminalPanes: next, terminalLayout: layout, syncMode: false });
  },

  addTerminalPane: (host) => {
    const cur = get().terminalPanes;
    const pane: TerminalPaneConfig = {
      paneId: `${host.id}-${Math.random().toString(36).slice(2, 8)}`,
      hostId: host.id,
      hostName: host.name,
      hostAddr: `${host.host}:${host.port}`,
      syncEnabled: true,
    };
    const next = [...cur, pane];
    let layout = get().terminalLayout;
    if (next.length === 1) layout = '1x1';
    else if (next.length === 2 && layout === '1x1') layout = '1x2';
    else if (next.length > 2 && (layout === '1x1' || layout === '1x2' || layout === '2x1')) layout = '2x2';
    else if (next.length > 4 && layout === '2x2') layout = '2x3';
    else if (next.length > 6) layout = '3x3';
    set({ terminalPanes: next, terminalLayout: layout });
  },

  removeTerminalPane: (paneId) => {
    set((s) => {
      const next = s.terminalPanes.filter((p) => p.paneId !== paneId);
      return {
        terminalPanes: next,
        terminalLayout: next.length <= 1 ? '1x1' : s.terminalLayout,
      };
    });
  },

  togglePaneSync: (paneId) => {
    set((s) => ({
      terminalPanes: s.terminalPanes.map((p) =>
        p.paneId === paneId ? { ...p, syncEnabled: !p.syncEnabled } : p
      ),
    }));
  },

  setAllPanesSync: (enabled) => {
    set((s) => ({
      terminalPanes: s.terminalPanes.map((p) => ({ ...p, syncEnabled: enabled })),
    }));
  },

  setSyncMode: (enabled) => set({ syncMode: enabled }),
  setTerminalLayout: (layout) => set({ terminalLayout: layout }),
  setPreselectedHostIds: (ids) => set({ preselectedHostIds: ids }),
  setPendingPlaybook: (pb) => set({ pendingPlaybook: pb }),
}));
