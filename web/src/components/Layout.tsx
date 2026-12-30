import React, { useEffect, useState } from 'react';
import { NavLink, Outlet, useLocation, useNavigate } from 'react-router-dom';
import {
  Activity,
  ChevronLeft,
  ChevronRight,
  Container,
  Cpu,
  Database,
  FolderUp,
  Globe,
  KeyRound,
  LayoutDashboard,
  LogOut,
  Menu,
  Moon,
  PlaySquare,
  Radar,
  ScrollText,
  Server,
  Shield,
  ShieldCheck,
  Sun,
  Terminal as TerminalIcon,
  X,
  Zap,
} from 'lucide-react';
import { useI18n } from '../i18n';
import type { TranslationKey } from '../i18n/zh';
import { useAppStore } from '../stores/appStore';
import { useQuickOpsStore } from '../stores/quickOpsStore';
import { useTheme } from '../stores/themeStore';
import { useTransferStore } from '../stores/transferStore';
import { DockerPage } from '../pages/Docker';
import { MiddlewarePage } from '../pages/Middleware';
import { NetDebugPage } from '../pages/NetDebug';
import { TerminalPage } from '../pages/Terminal';
import { AccountSecurityModal } from './AccountSecurityModal';
import { GlobalQuickOpsDock } from './GlobalQuickOpsDock';

const navItems: { to: string; key: TranslationKey; icon: React.ComponentType<any>; end?: boolean }[] = [
  { to: '/', key: 'nav.dashboard', icon: LayoutDashboard, end: true },
  { to: '/hosts', key: 'nav.hosts', icon: Server },
  { to: '/ssh-keys', key: 'nav.sshKeys', icon: KeyRound },
  { to: '/terminal', key: 'nav.terminal', icon: TerminalIcon },
  { to: '/files', key: 'nav.files', icon: FolderUp },
  { to: '/monitor', key: 'nav.monitor', icon: Activity },
  { to: '/docker', key: 'nav.docker', icon: Container },
  { to: '/network', key: 'nav.network', icon: Shield },
  { to: '/netdebug', key: 'nav.netdebug', icon: Radar },
  { to: '/middleware', key: 'nav.middleware', icon: Database },
  { to: '/tasks', key: 'nav.tasks', icon: PlaySquare },
  { to: '/audit', key: 'nav.audit', icon: ScrollText },
];

const SIDEBAR_STORAGE_KEY = 'webops_sidebar_collapsed';

export const Layout: React.FC = () => {
  const { user, logout, hosts, overview, terminalPanes } = useAppStore();
  const transferJobs = useTransferStore((s) => s.jobs);
  const fetchTransfers = useTransferStore((s) => s.fetchJobs);
  const { locale, toggleLocale, t, L } = useI18n();
  const { isDark, toggleTheme } = useTheme();
  const { mode: quickOpsMode, sessionActive: quickOpsAlive, toggleDock } = useQuickOpsStore();
  const isMac = typeof navigator !== 'undefined' && /Mac|iPhone|iPad/i.test(navigator.platform || navigator.userAgent);
  const quickShortcut = isMac ? '⌘J' : 'Ctrl+J';
  const location = useLocation();
  const navigate = useNavigate();
  const [securityModalOpen, setSecurityModalOpen] = useState(false);

  const [mobileOpen, setMobileOpen] = useState(false);
  const [collapsed, setCollapsed] = useState<boolean>(() => {
    try {
      return localStorage.getItem(SIDEBAR_STORAGE_KEY) === '1';
    } catch {
      return false;
    }
  });

  const isTerminalRoute =
    location.pathname === '/terminal' || location.pathname.startsWith('/terminal/');
  const isMiddlewareRoute =
    location.pathname === '/middleware' || location.pathname.startsWith('/middleware/');
  const isNetDebugRoute =
    location.pathname === '/netdebug' || location.pathname.startsWith('/netdebug/');
  const isDockerRoute =
    location.pathname === '/docker' || location.pathname.startsWith('/docker/');
  const [terminalMounted, setTerminalMounted] = useState<boolean>(
    isTerminalRoute || terminalPanes.length > 0
  );
  const [middlewareMounted, setMiddlewareMounted] = useState<boolean>(isMiddlewareRoute);
  const [netDebugMounted, setNetDebugMounted] = useState<boolean>(isNetDebugRoute);
  const [dockerMounted, setDockerMounted] = useState<boolean>(isDockerRoute);

  useEffect(() => {
    if (isTerminalRoute || terminalPanes.length > 0) {
      setTerminalMounted(true);
    }
  }, [isTerminalRoute, terminalPanes.length]);

  useEffect(() => {
    if (isMiddlewareRoute) {
      setMiddlewareMounted(true);
    }
  }, [isMiddlewareRoute]);

  useEffect(() => {
    if (isNetDebugRoute) {
      setNetDebugMounted(true);
    }
  }, [isNetDebugRoute]);

  useEffect(() => {
    if (isDockerRoute) {
      setDockerMounted(true);
    }
  }, [isDockerRoute]);

  useEffect(() => {
    void fetchTransfers();
  }, [fetchTransfers]);

  // Close mobile drawer on route change
  useEffect(() => {
    setMobileOpen(false);
  }, [location.pathname]);

  const activeTransfers = transferJobs.filter(
    (j) => j.status === 'uploading_client' || j.status === 'running' || j.status === 'paused'
  );
  const runningTransferCount = activeTransfers.filter((j) => j.status !== 'paused').length;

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

  const currentNav = navItems.find((n) => (n.end ? location.pathname === n.to : location.pathname.startsWith(n.to)));

  const sidebarContent = (isMobile: boolean) => {
    const isCompact = !isMobile && collapsed;
    return (
      <>
        {/* Brand Masthead */}
        <div
          className={`flex h-14 shrink-0 items-center border-b border-[var(--border-subtle)] ${
            isCompact ? 'justify-center px-2' : 'justify-between px-4'
          }`}
        >
          {!isCompact ? (
            <>
              <div className="flex min-w-0 items-center gap-2.5">
                <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-[var(--accent-border)] bg-[var(--accent-soft)] text-[var(--accent-text)]">
                  <Cpu className="h-4 w-4" />
                </div>
                <div className="min-w-0 leading-tight">
                  <div className="truncate text-[15px] font-bold tracking-tight text-[var(--text-primary)]">
                    WebOps
                  </div>
                  <div className="truncate text-[12px] text-[var(--text-muted)]">{t('appSubtitle')}</div>
                </div>
              </div>
              {isMobile && (
                <button
                  onClick={() => setMobileOpen(false)}
                  className="rounded-md p-1.5 text-[var(--text-muted)] hover:bg-[var(--bg-elevated)] hover:text-[var(--text-primary)]"
                >
                  <X className="h-4 w-4" />
                </button>
              )}
            </>
          ) : (
            <button
              onClick={() => navigate('/')}
              title="WebOps"
              className="flex h-8 w-8 items-center justify-center rounded-lg border border-[var(--accent-border)] bg-[var(--accent-soft)] text-[var(--accent-text)] hover:opacity-90"
            >
              <Cpu className="h-4 w-4" />
            </button>
          )}
        </div>

        {/* Navigation Links */}
        <nav className={`flex-1 space-y-0.5 overflow-y-auto py-3 ${isCompact ? 'px-2' : 'px-2.5'}`}>
          {navItems.map((item) => {
            const Icon = item.icon;
            const label = t(item.key);
            return (
              <NavLink
                key={item.to}
                to={item.to}
                end={item.end}
                title={isCompact ? label : undefined}
                className={({ isActive }) =>
                  `group relative flex items-center rounded-lg py-2 text-[13.5px] font-medium transition-colors ${
                    isCompact ? 'justify-center px-2' : 'justify-between px-3'
                  } ${
                    isActive
                      ? 'bg-[var(--accent-soft)] text-[var(--accent-text)]'
                      : 'text-[var(--text-muted)] hover:bg-[var(--bg-elevated)] hover:text-[var(--text-primary)]'
                  }`
                }
              >
                {({ isActive }) => (
                  <>
                    {isActive && !isCompact && (
                      <span
                        aria-hidden="true"
                        className="absolute bottom-1.5 left-0 top-1.5 w-[3px] rounded-r-full bg-[var(--accent)]"
                      />
                    )}
                    <span className="flex min-w-0 items-center gap-2.5">
                      <Icon className="h-4 w-4 shrink-0" />
                      {!isCompact && <span className="truncate">{label}</span>}
                    </span>

                    {item.to === '/terminal' && terminalPanes.length > 0 && (
                      isCompact ? (
                        <span className="keep-white absolute right-1 top-1 flex h-4 min-w-[16px] items-center justify-center rounded-full bg-sky-600 px-1 font-mono text-[10px] font-semibold text-white">
                          {terminalPanes.length}
                        </span>
                      ) : (
                        <span className="rounded-md bg-[var(--accent-soft)] px-1.5 py-0.5 font-mono text-[11px] font-medium text-[var(--accent-text)]">
                          {terminalPanes.length}
                        </span>
                      )
                    )}

                    {item.to === '/files' && activeTransfers.length > 0 && (
                      isCompact ? (
                        <span
                          className={`keep-white absolute right-1 top-1 flex h-4 min-w-[16px] items-center justify-center rounded-full px-1 font-mono text-[10px] font-semibold text-white ${
                            runningTransferCount > 0 ? 'bg-emerald-600' : 'bg-amber-600'
                          }`}
                        >
                          {activeTransfers.length}
                        </span>
                      ) : (
                        <span
                          className={`rounded-md px-1.5 py-0.5 font-mono text-[11px] font-medium ${
                            runningTransferCount > 0
                              ? 'bg-[var(--status-ok-soft)] text-[var(--status-ok-text)]'
                              : 'bg-[var(--status-warn-soft)] text-[var(--status-warn-text)]'
                          }`}
                        >
                          {runningTransferCount > 0 ? `${runningTransferCount}↑` : `${activeTransfers.length}⏸`}
                        </span>
                      )
                    )}
                  </>
                )}
              </NavLink>
            );
          })}
        </nav>

        {/* Bottom Controls: Cluster Status, Theme + Language Switcher, Account */}
        <div className={`border-t border-[var(--border-subtle)] ${isCompact ? 'p-2' : 'p-3'}`}>
          {isCompact ? (
            <div className="flex flex-col items-center gap-2">
              <button
                type="button"
                onClick={toggleDock}
                title={`${L('快捷悬浮窗（终端 / 文件 / AI）', 'Quick Ops Dock (Terminal / Files / AI)')} (${quickShortcut})`}
                className={`relative flex h-8 w-8 items-center justify-center rounded-lg border ${
                  quickOpsMode === 'open'
                    ? 'border-[var(--accent-border)] bg-[var(--accent-soft)] text-[var(--accent-text)]'
                    : 'border-[var(--border-subtle)] bg-[var(--bg-surface-2)] text-[var(--accent-text)] hover:border-[var(--accent-border)] hover:bg-[var(--accent-soft)]'
                }`}
              >
                <Zap className="h-4 w-4" />
                {quickOpsAlive && (
                  <span className="absolute -right-0.5 -top-0.5 h-2 w-2 rounded-full bg-emerald-500 ring-2 ring-[var(--bg-sidebar)]" />
                )}
              </button>
              <button
                onClick={toggleTheme}
                title={t('nav.switchTheme')}
                className="flex h-8 w-8 items-center justify-center rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface-2)] text-[var(--text-secondary)] hover:border-[var(--accent-border)] hover:text-[var(--accent-text)]"
              >
                {isDark ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
              </button>
              <button
                onClick={toggleLocale}
                title={t('nav.switchLang')}
                className="flex h-7 w-8 items-center justify-center rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface-2)] font-mono text-[11px] font-semibold text-[var(--text-secondary)] hover:border-[var(--accent-border)] hover:text-[var(--accent-text)]"
              >
                {locale === 'en' ? '中' : 'EN'}
              </button>
              <div
                title={`${t('nav.nodesOnline')}: ${onlineCount} / ${totalCount}`}
                className="flex flex-col items-center rounded-lg bg-[var(--bg-surface-2)] px-1.5 py-1.5 font-mono text-[11px]"
              >
                <span className="mb-0.5 h-2 w-2 rounded-full bg-[var(--status-ok)]" />
                <span className="text-[var(--status-ok-text)]">
                  {onlineCount}/{totalCount}
                </span>
              </div>
              <button
                type="button"
                onClick={() => setSecurityModalOpen(true)}
                title={L('账号与 2FA 安全设置', 'Account & 2FA Security')}
                className="relative flex h-8 w-8 items-center justify-center rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface-2)] text-[var(--text-secondary)] hover:border-[var(--accent-border)] hover:text-[var(--accent-text)]"
              >
                <ShieldCheck className="h-4 w-4" />
                {user?.totpEnabled && (
                  <span className="absolute -right-0.5 -top-0.5 h-2 w-2 rounded-full bg-emerald-500 ring-2 ring-[var(--bg-sidebar)]" />
                )}
              </button>
              <button
                onClick={() => {
                  logout();
                  navigate('/login');
                }}
                title={`${t('nav.logout')} (${user?.username})`}
                className="rounded-lg p-1.5 text-[var(--text-muted)] hover:bg-[var(--bg-elevated)] hover:text-[var(--status-danger-text)]"
              >
                <LogOut className="h-4 w-4" />
              </button>
            </div>
          ) : (
            <>
              <button
                type="button"
                onClick={() => {
                  toggleDock();
                  if (isMobile) setMobileOpen(false);
                }}
                title={`${L('唤起 / 收回全局快捷悬浮窗（终端 / 文件 / AI）', 'Toggle Quick Ops Dock (Terminal / Files / AI)')} (${quickShortcut})`}
                className={`mb-2.5 flex w-full items-center justify-between rounded-lg border px-3 py-2 text-[13px] font-medium ${
                  quickOpsMode === 'open'
                    ? 'border-[var(--accent-border)] bg-[var(--accent-soft)] text-[var(--accent-text)]'
                    : 'border-[var(--border-subtle)] bg-[var(--bg-surface-2)] text-[var(--text-primary)] hover:border-[var(--accent-border)] hover:bg-[var(--accent-soft)]'
                }`}
              >
                <span className="flex items-center gap-2">
                  <span className="relative flex items-center">
                    <Zap className="h-3.5 w-3.5 text-[var(--accent-text)]" />
                    {quickOpsAlive && (
                      <span className="absolute -right-1 -top-1 h-1.5 w-1.5 rounded-full bg-emerald-500" />
                    )}
                  </span>
                  <span>{L('快捷悬浮窗', 'Quick Ops')}</span>
                </span>
                <span className="rounded border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-1.5 py-0.5 font-mono text-[10.5px] text-[var(--text-muted)]">
                  {quickShortcut}
                </span>
              </button>

              <div className="mb-2.5 flex items-center justify-between rounded-lg bg-[var(--bg-surface-2)] px-3 py-2 text-[13px]">
                <span className="text-[var(--text-muted)]">{t('nav.nodesOnline')}</span>
                <span className="flex items-center gap-1.5 font-mono">
                  <span className="h-2 w-2 rounded-full bg-[var(--status-ok)]" />
                  <span className="font-semibold text-[var(--status-ok-text)]">{onlineCount}</span>
                  <span className="text-[var(--text-faint)]">/ {totalCount}</span>
                </span>
              </div>

              {/* Compact Theme + Language Dual Controls */}
              <div className="mb-3 grid grid-cols-2 gap-1.5">
                <button
                  onClick={toggleTheme}
                  title={t('nav.switchTheme')}
                  className="flex items-center justify-center gap-1.5 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface-2)] px-2.5 py-1.5 text-[12.5px] font-medium text-[var(--text-secondary)] hover:border-[var(--accent-border)] hover:text-[var(--accent-text)]"
                >
                  {isDark ? <Sun className="h-3.5 w-3.5 text-amber-400" /> : <Moon className="h-3.5 w-3.5 text-sky-600" />}
                  <span>{isDark ? t('nav.themeLight') : t('nav.themeDark')}</span>
                </button>
                <button
                  onClick={toggleLocale}
                  title={t('nav.switchLang')}
                  className="flex items-center justify-center gap-1.5 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface-2)] px-2.5 py-1.5 text-[12.5px] font-medium text-[var(--text-secondary)] hover:border-[var(--accent-border)] hover:text-[var(--accent-text)]"
                >
                  <Globe className="h-3.5 w-3.5 text-[var(--accent-text)]" />
                  <span>{locale === 'en' ? '中文' : 'EN'}</span>
                </button>
              </div>

              <div className="flex items-center justify-between px-1">
                <div className="min-w-0">
                  <div className="flex items-center gap-1.5 truncate text-[13px] font-semibold text-[var(--text-primary)]">
                    <span className="truncate">{user?.username}</span>
                    {user?.totpEnabled && (
                      <span
                        title={L('已开启 2FA 双因素认证', '2FA Enabled')}
                        className="inline-flex shrink-0 items-center rounded bg-[var(--status-ok-soft)] px-1 py-0.5 font-mono text-[9.5px] font-semibold text-[var(--status-ok-text)]"
                      >
                        2FA
                      </span>
                    )}
                  </div>
                  <div className="text-[12px] text-[var(--text-muted)]">{user?.role}</div>
                </div>
                <div className="flex items-center gap-0.5">
                  <button
                    type="button"
                    onClick={() => {
                      setSecurityModalOpen(true);
                      if (isMobile) setMobileOpen(false);
                    }}
                    title={L('账号与 2FA 安全设置', 'Account & 2FA Security')}
                    className="rounded-lg p-1.5 text-[var(--text-muted)] hover:bg-[var(--bg-elevated)] hover:text-[var(--accent-text)]"
                  >
                    <ShieldCheck className="h-4 w-4" />
                  </button>
                  <button
                    onClick={() => {
                      logout();
                      navigate('/login');
                    }}
                    title={t('nav.logout')}
                    className="rounded-lg p-1.5 text-[var(--text-muted)] hover:bg-[var(--bg-elevated)] hover:text-[var(--status-danger-text)]"
                  >
                    <LogOut className="h-4 w-4" />
                  </button>
                </div>
              </div>
            </>
          )}
        </div>
      </>
    );
  };

  return (
    <div className="ops-canvas flex h-screen w-screen overflow-hidden">
      {/* Desktop Sidebar */}
      <aside
        className={`ops-sidebar relative hidden shrink-0 flex-col border-r transition-[width] duration-200 md:flex ${
          collapsed ? 'w-16' : 'w-60'
        }`}
      >
        <button
          type="button"
          onClick={toggleCollapsed}
          title={collapsed ? t('nav.expandSidebar') : t('nav.collapseSidebar')}
          aria-label={collapsed ? t('nav.expandSidebar') : t('nav.collapseSidebar')}
          className="group absolute left-full top-1/2 z-30 -ml-px flex h-14 w-4 -translate-y-1/2 items-center justify-center text-[var(--text-muted)] hover:text-[var(--accent-text)] focus:outline-none"
        >
          <svg
            viewBox="0 0 16 56"
            className="pointer-events-none absolute inset-0 h-full w-full drop-shadow-[1px_0_2px_rgba(0,0,0,0.08)]"
            aria-hidden="true"
          >
            <path
              d="M0 0 H0.5 C0.5 6 15.5 9 15.5 16 V40 C15.5 47 0.5 50 0.5 56 H0 Z"
              className="fill-[var(--bg-sidebar)] transition-colors group-hover:fill-[var(--bg-elevated)]"
            />
            <path
              d="M0.5 0 C0.5 6 15.5 9 15.5 16 V40 C15.5 47 0.5 50 0.5 56"
              fill="none"
              strokeWidth="1"
              className="stroke-[var(--border-subtle)] transition-colors group-hover:stroke-[var(--accent-border)]"
            />
          </svg>
          <span className="relative z-10 -ml-0.5 flex items-center justify-center">
            {collapsed ? <ChevronRight className="h-3.5 w-3.5" /> : <ChevronLeft className="h-3.5 w-3.5" />}
          </span>
        </button>
        {sidebarContent(false)}
      </aside>

      {/* Mobile Drawer */}
      {mobileOpen && (
        <div className="fixed inset-0 z-50 flex md:hidden">
          <div
            className="fixed inset-0 bg-black/50 backdrop-blur-[1px]"
            onClick={() => setMobileOpen(false)}
          />
          <aside className="ops-sidebar relative z-10 flex w-64 max-w-[82vw] flex-col border-r shadow-2xl">
            {sidebarContent(true)}
          </aside>
        </div>
      )}

      {/* Main Content */}
      <main className="flex min-w-0 flex-1 flex-col overflow-hidden">
        {/* Mobile Top Bar */}
        <div className="ops-sidebar flex h-12 shrink-0 items-center justify-between border-b px-4 md:hidden">
          <button
            onClick={() => setMobileOpen(true)}
            className="rounded-lg p-1.5 text-[var(--text-secondary)] hover:bg-[var(--bg-elevated)]"
          >
            <Menu className="h-5 w-5" />
          </button>
          <span className="text-[14px] font-semibold text-[var(--text-primary)]">
            {currentNav ? t(currentNav.key) : 'WebOps'}
          </span>
          <div className="flex items-center gap-1">
            <button
              type="button"
              onClick={toggleDock}
              title={L('快捷悬浮窗', 'Quick Ops')}
              className={`relative rounded-lg p-1.5 ${
                quickOpsMode === 'open'
                  ? 'bg-[var(--accent-soft)] text-[var(--accent-text)]'
                  : 'text-[var(--text-secondary)] hover:bg-[var(--bg-elevated)]'
              }`}
            >
              <Zap className="h-4 w-4" />
              {quickOpsAlive && (
                <span className="absolute right-1 top-1 h-1.5 w-1.5 rounded-full bg-emerald-500" />
              )}
            </button>
            <button
              onClick={toggleTheme}
              title={t('nav.switchTheme')}
              className="rounded-lg p-1.5 text-[var(--text-secondary)] hover:bg-[var(--bg-elevated)]"
            >
              {isDark ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
            </button>
          </div>
        </div>

        {/* Keep /terminal mounted across route switches to preserve live SSH sessions, scrollback, layout, and AI chat */}
        {terminalMounted && (
          <div className={isTerminalRoute ? 'flex min-h-0 flex-1 flex-col overflow-hidden' : 'hidden'}>
            <TerminalPage isActive={isTerminalRoute} />
          </div>
        )}
        {/* Keep /middleware mounted across route switches to preserve SQL tabs, results, Redis/Kafka state */}
        {middlewareMounted && (
          <div className={isMiddlewareRoute ? 'flex min-h-0 flex-1 flex-col overflow-hidden' : 'hidden'}>
            <MiddlewarePage />
          </div>
        )}
        {/* Keep /netdebug mounted across route switches to preserve live packet captures and probe results */}
        {netDebugMounted && (
          <div className={isNetDebugRoute ? 'flex min-h-0 flex-1 flex-col overflow-hidden' : 'hidden'}>
            <NetDebugPage />
          </div>
        )}
        {/* Keep /docker mounted across route switches to preserve container logs, files, and inline exec state */}
        {dockerMounted && (
          <div className={isDockerRoute ? 'flex min-h-0 flex-1 flex-col overflow-hidden' : 'hidden'}>
            <DockerPage />
          </div>
        )}
        {!isTerminalRoute && !isMiddlewareRoute && !isNetDebugRoute && !isDockerRoute && <Outlet />}
      </main>

      {/* Global Floating Quick-Ops Dock (Terminal / Files / AI) */}
      <GlobalQuickOpsDock />

      {/* Account Security, 2FA & Session Management Modal */}
      <AccountSecurityModal open={securityModalOpen} onClose={() => setSecurityModalOpen(false)} />
    </div>
  );
};
