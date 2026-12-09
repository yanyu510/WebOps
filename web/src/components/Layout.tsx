import React, { useEffect, useState } from 'react';
import { NavLink, Outlet, useNavigate } from 'react-router-dom';
import {
  Activity,
  Cpu,
  FolderUp,
  Globe,
  KeyRound,
  LayoutDashboard,
  LogOut,
  PanelLeftClose,
  PanelLeftOpen,
  PlaySquare,
  ScrollText,
  Server,
  Shield,
  Terminal as TerminalIcon,
} from 'lucide-react';
import { useI18n } from '../i18n';
import type { TranslationKey } from '../i18n/zh';
import { useAppStore } from '../stores/appStore';
import { useTransferStore } from '../stores/transferStore';

const navItems: { to: string; key: TranslationKey; icon: React.ComponentType<any>; end?: boolean }[] = [
  { to: '/', key: 'nav.dashboard', icon: LayoutDashboard, end: true },
  { to: '/hosts', key: 'nav.hosts', icon: Server },
  { to: '/ssh-keys', key: 'nav.sshKeys', icon: KeyRound },
  { to: '/terminal', key: 'nav.terminal', icon: TerminalIcon },
  { to: '/files', key: 'nav.files', icon: FolderUp },
  { to: '/monitor', key: 'nav.monitor', icon: Activity },
  { to: '/network', key: 'nav.network', icon: Shield },
  { to: '/tasks', key: 'nav.tasks', icon: PlaySquare },
  { to: '/audit', key: 'nav.audit', icon: ScrollText },
];

const SIDEBAR_STORAGE_KEY = 'webops_sidebar_collapsed';

export const Layout: React.FC = () => {
  const { user, logout, hosts, overview, terminalPanes } = useAppStore();
  const transferJobs = useTransferStore((s) => s.jobs);
  const fetchTransfers = useTransferStore((s) => s.fetchJobs);
  const { locale, toggleLocale, t } = useI18n();

  useEffect(() => {
    void fetchTransfers();
  }, [fetchTransfers]);

  const activeTransfers = transferJobs.filter(
    (j) => j.status === 'uploading_client' || j.status === 'running' || j.status === 'paused'
  );
  const runningTransferCount = activeTransfers.filter((j) => j.status !== 'paused').length;
  const navigate = useNavigate();
  const [collapsed, setCollapsed] = useState<boolean>(() => {
    try {
      return localStorage.getItem(SIDEBAR_STORAGE_KEY) === '1';
    } catch {
      return false;
    }
  });

  const toggleCollapsed = () => {
    setCollapsed((prev) => {
      const next = !prev;
      try {
        localStorage.setItem(SIDEBAR_STORAGE_KEY, next ? '1' : '0');
      } catch {
        // ignore
      }
      return next;
    });
  };

  const onlineCount = overview ? overview.onlineHosts : hosts.filter((h) => h.status === 'online').length;
  const totalCount = overview ? overview.totalHosts : hosts.length;

  return (
    <div className="flex h-screen w-screen overflow-hidden bg-[#0b0f17] text-slate-100">
      {/* Collapsible Sidebar */}
      <aside
        className={`flex shrink-0 flex-col border-r border-slate-800/80 bg-[#0e1420] transition-all duration-200 ${
          collapsed ? 'w-16' : 'w-60'
        }`}
      >
        <div
          className={`flex h-14 items-center border-b border-slate-800/80 ${
            collapsed ? 'justify-center px-2' : 'justify-between px-3.5'
          }`}
        >
          {!collapsed ? (
            <>
              <div className="flex min-w-0 items-center gap-2.5">
                <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-gradient-to-br from-cyan-500 to-blue-600 shadow-lg shadow-cyan-500/20">
                  <Cpu className="h-4 w-4 text-white" />
                </div>
                <div className="min-w-0 leading-tight">
                  <div className="truncate text-sm font-bold tracking-wide text-white">WebOps</div>
                  <div className="truncate text-[11px] text-slate-400">{t('appSubtitle')}</div>
                </div>
              </div>
              <button
                onClick={toggleCollapsed}
                title={t('nav.collapseSidebar')}
                className="shrink-0 rounded-md p-1.5 text-slate-400 hover:bg-slate-800 hover:text-cyan-300"
              >
                <PanelLeftClose className="h-4 w-4" />
              </button>
            </>
          ) : (
            <button
              onClick={toggleCollapsed}
              title={t('nav.expandSidebar')}
              className="group flex h-9 w-9 items-center justify-center rounded-lg bg-gradient-to-br from-cyan-500/20 to-blue-600/20 text-cyan-300 ring-1 ring-cyan-500/30 hover:from-cyan-500/30 hover:to-blue-600/30"
            >
              <PanelLeftOpen className="h-4 w-4" />
            </button>
          )}
        </div>

        <nav className={`flex-1 space-y-1 overflow-y-auto py-3 ${collapsed ? 'px-2' : 'px-2.5'}`}>
          {navItems.map((item) => {
            const Icon = item.icon;
            const label = t(item.key);
            return (
              <NavLink
                key={item.to}
                to={item.to}
                end={item.end}
                title={collapsed ? label : undefined}
                className={({ isActive }) =>
                  `group relative flex items-center rounded-lg py-2 text-[13px] font-medium transition-colors ${
                    collapsed ? 'justify-center px-2' : 'justify-between px-3'
                  } ${
                    isActive
                      ? 'bg-cyan-500/15 text-cyan-300 ring-1 ring-inset ring-cyan-500/30'
                      : 'text-slate-400 hover:bg-slate-800/60 hover:text-slate-100'
                  }`
                }
              >
                <span className="flex items-center gap-2.5">
                  <Icon className="h-4 w-4 shrink-0" />
                  {!collapsed && <span className="truncate">{label}</span>}
                </span>
                {item.to === '/terminal' && terminalPanes.length > 0 && (
                  collapsed ? (
                    <span className="absolute right-1 top-1 flex h-4 min-w-[16px] items-center justify-center rounded-full bg-cyan-500 px-1 font-mono text-[9px] font-bold text-slate-950">
                      {terminalPanes.length}
                    </span>
                  ) : (
                    <span className="rounded bg-cyan-500/20 px-1.5 py-0.5 font-mono text-[10px] text-cyan-300">
                      {terminalPanes.length}
                    </span>
                  )
                )}
                {item.to === '/files' && activeTransfers.length > 0 && (
                  collapsed ? (
                    <span
                      className={`absolute right-1 top-1 flex h-4 min-w-[16px] items-center justify-center rounded-full px-1 font-mono text-[9px] font-bold text-slate-950 ${
                        runningTransferCount > 0 ? 'animate-pulse bg-emerald-400' : 'bg-amber-400'
                      }`}
                    >
                      {activeTransfers.length}
                    </span>
                  ) : (
                    <span
                      className={`rounded px-1.5 py-0.5 font-mono text-[10px] ${
                        runningTransferCount > 0
                          ? 'animate-pulse bg-emerald-500/20 text-emerald-300'
                          : 'bg-amber-500/20 text-amber-300'
                      }`}
                    >
                      {runningTransferCount > 0 ? `${runningTransferCount}↑` : `${activeTransfers.length}⏸`}
                    </span>
                  )
                )}
              </NavLink>
            );
          })}
        </nav>

        {/* Bottom Language, Status & User */}
        <div className={`border-t border-slate-800/80 ${collapsed ? 'p-2' : 'p-3'}`}>
          {collapsed ? (
            <div className="flex flex-col items-center gap-2">
              <button
                onClick={toggleLocale}
                title={t('nav.switchLang')}
                className="flex h-7 w-9 items-center justify-center rounded-md border border-slate-800 bg-slate-900/70 font-mono text-[10px] font-semibold text-slate-300 hover:border-cyan-500/50 hover:text-cyan-300"
              >
                {locale === 'en' ? '中文' : 'EN'}
              </button>
              <div
                title={`${t('nav.nodesOnline')}: ${onlineCount} / ${totalCount}`}
                className="flex flex-col items-center rounded-lg bg-slate-900/70 px-1.5 py-1.5 font-mono text-[10px]"
              >
                <span className="mb-0.5 h-2 w-2 rounded-full bg-emerald-400 shadow-sm shadow-emerald-400/60" />
                <span className="text-emerald-300">
                  {onlineCount}/{totalCount}
                </span>
              </div>
              <button
                onClick={() => {
                  logout();
                  navigate('/login');
                }}
                title={`${t('nav.logout')} (${user?.username})`}
                className="rounded-md p-1.5 text-slate-400 hover:bg-slate-800 hover:text-rose-400"
              >
                <LogOut className="h-4 w-4" />
              </button>
            </div>
          ) : (
            <>
              <div className="mb-2 flex items-center justify-between rounded-lg bg-slate-900/70 px-3 py-2 text-xs">
                <span className="text-slate-400">{t('nav.nodesOnline')}</span>
                <span className="flex items-center gap-1.5 font-mono">
                  <span className="h-2 w-2 rounded-full bg-emerald-400 shadow-sm shadow-emerald-400/60" />
                  <span className="text-emerald-300">{onlineCount}</span>
                  <span className="text-slate-500">/ {totalCount}</span>
                </span>
              </div>
              <button
                onClick={toggleLocale}
                title={t('nav.switchLang')}
                className="mb-2.5 flex w-full items-center justify-between rounded-lg border border-slate-800 bg-slate-900/50 px-3 py-1.5 text-xs text-slate-300 hover:border-cyan-500/40 hover:text-cyan-300"
              >
                <span className="flex items-center gap-2">
                  <Globe className="h-3.5 w-3.5 text-cyan-400" />
                  <span>{locale === 'en' ? 'Language' : '界面语言'}</span>
                </span>
                <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-cyan-300">
                  {locale === 'en' ? 'EN → 中文' : '中文 → EN'}
                </span>
              </button>
              <div className="flex items-center justify-between px-1">
                <div className="min-w-0">
                  <div className="truncate text-xs font-medium text-slate-200">{user?.username}</div>
                  <div className="text-[11px] uppercase tracking-wider text-slate-500">{user?.role}</div>
                </div>
                <button
                  onClick={() => {
                    logout();
                    navigate('/login');
                  }}
                  title={t('nav.logout')}
                  className="rounded-md p-1.5 text-slate-400 hover:bg-slate-800 hover:text-rose-400"
                >
                  <LogOut className="h-4 w-4" />
                </button>
              </div>
            </>
          )}
        </div>
      </aside>

      {/* Main Content */}
      <main className="flex min-w-0 flex-1 flex-col overflow-hidden">
        <Outlet />
      </main>
    </div>
  );
};
