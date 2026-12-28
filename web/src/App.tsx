import React, { useEffect } from 'react';
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { buildWsUrl } from './api/client';
import { getBasePath } from './utils/basePath';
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

    const connect = async () => {
      if (stopped) return;
      try {
        const wsUrl = await buildWsUrl('/api/ws/monitor');
        if (stopped) return;
        ws = new WebSocket(wsUrl);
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
            reconnectTimer = window.setTimeout(() => void connect(), 4000);
          }
        };
      } catch {
        if (!stopped) {
          reconnectTimer = window.setTimeout(() => void connect(), 5000);
        }
      }
    };

    void connect();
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
    <BrowserRouter basename={getBasePath() || undefined}>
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
          <Route path="terminal" element={null} />
          <Route path="files" element={<FilesPage />} />
          <Route path="monitor" element={<MonitorPage />} />
          <Route path="network" element={<NetworkPage />} />
          <Route path="netdebug" element={null} />
          <Route path="middleware" element={null} />
          <Route path="tasks" element={<TasksPage />} />
          <Route path="audit" element={<AuditLogsPage />} />
        </Route>
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </BrowserRouter>
  );
};
export default App;
