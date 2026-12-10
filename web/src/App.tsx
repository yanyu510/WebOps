import React, { useEffect } from 'react';
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { buildWsUrl } from './api/client';
import { GlobalFeedback } from './components/GlobalFeedback';
import { Layout } from './components/Layout';
import { AuditLogsPage } from './pages/AuditLogs';
import { Dashboard } from './pages/Dashboard';
import { FilesPage } from './pages/Files';
import { Hosts } from './pages/Hosts';
import { Login } from './pages/Login';
import { MonitorPage } from './pages/Monitor';
import { NetworkPage } from './pages/Network';
import { SetupWizard } from './pages/SetupWizard';
import { SSHKeys } from './pages/SSHKeys';
import { TasksPage } from './pages/Tasks';
import { TerminalPage } from './pages/Terminal';
import { useAppStore } from './stores/appStore';
import { useI18n } from './i18n';

const MonitorStreamBridge: React.FC = () => {
  const user = useAppStore((s) => s.user);
  const setOverview = useAppStore((s) => s.setOverview);

  useEffect(() => {
    if (!user) return;
    let ws: WebSocket | null = null;
    let reconnectTimer: number | null = null;
    let stopped = false;

    const connect = () => {
      if (stopped) return;
      ws = new WebSocket(buildWsUrl('/api/ws/monitor'));
      ws.onmessage = (ev) => {
        try {
          const data = JSON.parse(ev.data);
          if (data && Array.isArray(data.hosts)) {
            setOverview(data);
          }
        } catch {
          // ignore
        }
      };
      ws.onclose = () => {
        if (!stopped) {
          reconnectTimer = window.setTimeout(connect, 4000);
        }
      };
    };

    connect();
    return () => {
      stopped = true;
      if (reconnectTimer) window.clearTimeout(reconnectTimer);
      ws?.close();
    };
  }, [user, setOverview]);

  return null;
};

export const App: React.FC = () => {
  const { initialized, user, loadingAuth, checkAuth } = useAppStore();
  const { t } = useI18n();

  useEffect(() => {
    void checkAuth();
  }, [checkAuth]);

  if (loadingAuth) {
    return (
      <div className="ops-canvas flex h-screen items-center justify-center text-sm" style={{ color: 'var(--text-muted)' }}>
        {t('loadingApp')}
      </div>
    );
  }

  return (
    <BrowserRouter>
      <GlobalFeedback />
      <MonitorStreamBridge />
      <Routes>
        <Route
          path="/setup"
          element={initialized === false ? <SetupWizard /> : <Navigate to="/" replace />}
        />
        <Route
          path="/login"
          element={
            initialized === false ? (
              <Navigate to="/setup" replace />
            ) : user ? (
              <Navigate to="/" replace />
            ) : (
              <Login />
            )
          }
        />
        <Route
          path="/"
          element={
            initialized === false ? (
              <Navigate to="/setup" replace />
            ) : !user ? (
              <Navigate to="/login" replace />
            ) : (
              <Layout />
            )
          }
        >
          <Route index element={<Dashboard />} />
          <Route path="hosts" element={<Hosts />} />
          <Route path="ssh-keys" element={<SSHKeys />} />
          <Route path="terminal" element={<TerminalPage />} />
          <Route path="files" element={<FilesPage />} />
          <Route path="monitor" element={<MonitorPage />} />
          <Route path="network" element={<NetworkPage />} />
          <Route path="tasks" element={<TasksPage />} />
          <Route path="audit" element={<AuditLogsPage />} />
        </Route>
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </BrowserRouter>
  );
};
export default App;
