import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { Link, useNavigate, useSearchParams } from 'react-router-dom';
import {
  Activity,
  AlertTriangle,
  ArrowDown,
  ArrowRight,
  ArrowUp,
  Ban,
  Check,
  CheckCircle2,
  Clock,
  Container,
  Copy,
  FileText,
  GitBranch,
  GitCompare,
  Globe,
  HardDrive,
  History,
  Lock,
  Network as NetworkIcon,
  Play,
  Plus,
  Radar,
  RefreshCw,
  RotateCcw,
  Save,
  Search,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  X,
  XCircle,
} from 'lucide-react';
import { api } from '../api/client';
import { HostMultiSelect } from '../components/HostMultiSelect';
import { DockerConntrackPanel } from '../components/network/DockerConntrackPanel';
import { useI18n } from '../i18n';
import { useAppStore } from '../stores/appStore';
import { confirmDialog, toast as globalToast } from '../stores/feedbackStore';
import type {
  ConnectivityMatrixResult,
  DockerPortMapping,
  FirewallDiffResult,
  FirewallSnapshot,
  FirewallState,
  NetworkOverview,
  PacketSimResult,
} from '../types';
import { formatBytes, formatTime } from '../utils/format';

type MainTab = 'overview' | 'rules' | 'docker' | 'conntrack' | 'versions' | 'diagnostics';
type RulesSubTab = 'firewalld' | 'nftables' | 'iptables' | 'raw';

const NETWORK_SUDO_STORAGE_KEY = 'webops_network_use_sudo_by_host';

function loadSudoPrefMap(): Record<string, boolean> {
  try {
    const raw = localStorage.getItem(NETWORK_SUDO_STORAGE_KEY);
    if (!raw) return {};
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === 'object' ? parsed : {};
  } catch {
    return {};
  }
}

function saveSudoPrefMap(next: Record<string, boolean>) {
  try {
    localStorage.setItem(NETWORK_SUDO_STORAGE_KEY, JSON.stringify(next));
  } catch {
    // ignore storage errors
  }
}

const TableFilterInput: React.FC<{
  value: string;
  onChange: (v: string) => void;
  placeholder: string;
}> = ({ value, onChange, placeholder }) => (
  <div className="relative flex items-center">
    <Search className="pointer-events-none absolute left-2.5 h-3.5 w-3.5 text-slate-500" />
    <input
      value={value}
      onChange={(e) => onChange(e.target.value)}
      placeholder={placeholder}
      className="ops-input w-48 rounded-lg py-1.5 pl-7 pr-6 text-[13px] sm:w-60"
    />
    {value && (
      <button
        type="button"
        onClick={() => onChange('')}
        className="absolute right-1.5 rounded p-0.5 text-slate-500 hover:text-slate-200"
      >
        <X className="h-3 w-3" />
      </button>
    )}
  </div>
);

export const NetworkPage: React.FC = () => {
  const { hosts, clusters, user } = useAppStore();
  const { locale, L } = useI18n();
  const navigate = useNavigate();
  const [searchParams, setSearchParams] = useSearchParams();
  const canEdit = user?.role === 'admin' || user?.role === 'operator';

  const [selectedHostId, setSelectedHostId] = useState<string>(() => searchParams.get('hostId') || '');
  const [tab, setTab] = useState<MainTab>(() => {
    const t = searchParams.get('tab');
    if (t === 'overview' || t === 'rules' || t === 'docker' || t === 'conntrack' || t === 'versions' || t === 'diagnostics') {
      return t;
    }
    return 'overview';
  });
  const [rulesSubTab, setRulesSubTab] = useState<RulesSubTab>('firewalld');
  const [conntrackZombieCount, setConntrackZombieCount] = useState(0);
  const [conntrackInitialFilter, setConntrackInitialFilter] = useState(() => searchParams.get('filter') || '');
  const [conntrackInitialDockerOnly, setConntrackInitialDockerOnly] = useState<boolean | null>(() => {
    const d = searchParams.get('dockerOnly');
    if (d === '0' || d === 'false') return false;
    if (d === '1' || d === 'true') return true;
    return null;
  });

  // Sync deep-link query params (e.g. from NetDebug Path Graph or Docker Container Studio)
  useEffect(() => {
    const qHost = searchParams.get('hostId');
    const qTab = searchParams.get('tab');
    const qFilter = searchParams.get('filter');
    const qDockerOnly = searchParams.get('dockerOnly');
    if (!qHost && !qTab && !qFilter && qDockerOnly === null) return;

    if (qHost && hosts.some((h) => h.id === qHost)) {
      setSelectedHostId(qHost);
    }
    if (qTab === 'overview' || qTab === 'rules' || qTab === 'docker' || qTab === 'conntrack' || qTab === 'versions' || qTab === 'diagnostics') {
      setTab(qTab);
    }
    if (qFilter) {
      setConntrackInitialFilter(qFilter);
    }
    if (qDockerOnly === '0' || qDockerOnly === 'false') {
      setConntrackInitialDockerOnly(false);
    } else if (qDockerOnly === '1' || qDockerOnly === 'true') {
      setConntrackInitialDockerOnly(true);
    }
    setSearchParams({}, { replace: true });
  }, [searchParams, hosts, setSearchParams]);

  const [overview, setOverview] = useState<NetworkOverview | null>(null);
  const [versions, setVersions] = useState<FirewallSnapshot[]>([]);
  const [loading, setLoading] = useState(false);
  const [busy, setBusy] = useState(false);
  const [errMsg, setErrMsg] = useState('');

  // Commit-Confirm safety mode (Dead Man's Switch)
  const [safeConfirmMode, setSafeConfirmMode] = useState(true);
  const [countdown, setCountdown] = useState<number>(0);

  // Per-host sudo execution toggle (persisted in localStorage)
  const [sudoPrefMap, setSudoPrefMap] = useState<Record<string, boolean>>(() => loadSudoPrefMap());

  // Firewalld editor state
  const [selectedZone, setSelectedZone] = useState('');
  const [fwdPort, setFwdPort] = useState('');
  const [fwdProto, setFwdProto] = useState('tcp');
  const [fwdService, setFwdService] = useState('');
  const [fwdSource, setFwdSource] = useState('');
  const [fwdRichSrc, setFwdRichSrc] = useState('');
  const [fwdRichPort, setFwdRichPort] = useState('');
  const [fwdRichProto, setFwdRichProto] = useState('tcp');
  const [fwdRichAction, setFwdRichAction] = useState('accept');
  const [fwdPermanent, setFwdPermanent] = useState(true);

  // iptables editor state
  const [iptTable, setIptTable] = useState('filter');
  const [iptChain, setIptChain] = useState('INPUT');
  const [showManagedIptChains, setShowManagedIptChains] = useState(false);
  const [showAddIpt, setShowAddIpt] = useState(false);
  const [iptForm, setIptForm] = useState({
    position: '1',
    protocol: 'tcp',
    source: '',
    dest: '',
    port: '',
    inIface: '',
    target: 'ACCEPT',
    comment: '',
  });

  // nftables editor state
  const [nftTableKey, setNftTableKey] = useState('');
  const [nftChainName, setNftChainName] = useState('');
  const [showAddNft, setShowAddNft] = useState(false);
  const [nftForm, setNftForm] = useState({
    position: '0', // 0=append, 1=insert top
    protocol: 'tcp',
    source: '',
    port: '',
    inIface: '',
    target: 'accept',
    comment: '',
  });

  // Docker DOCKER-USER state
  const [restrictTarget, setRestrictTarget] = useState<{
    port: string;
    containerPort?: number;
    proto: string;
    name: string;
  } | null>(null);
  const [restrictCidrs, setRestrictCidrs] = useState('10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16');
  const [restrictIface, setRestrictIface] = useState('');
  const [duForm, setDuForm] = useState({
    protocol: 'tcp',
    source: '',
    port: '',
    inIface: '',
    target: 'DROP',
    comment: '',
  });

  // Versioning & Diff state
  const [snapLabel, setSnapLabel] = useState('');
  const [snapNote, setSnapNote] = useState('');
  const [diffFrom, setDiffFrom] = useState('');
  const [diffTo, setDiffTo] = useState('live');
  const [diffResult, setDiffResult] = useState<FirewallDiffResult | null>(null);
  const [loadingDiff, setLoadingDiff] = useState(false);
  const [versionRightView, setVersionRightView] = useState<'diff' | 'detail'>('diff');
  const [selectedVersionId, setSelectedVersionId] = useState('');
  const [versionDetailCache, setVersionDetailCache] = useState<Record<string, FirewallSnapshot>>({});
  const [loadingVersionDetail, setLoadingVersionDetail] = useState(false);
  const [copiedSnapRaw, setCopiedSnapRaw] = useState(false);

  // Simulator & Connectivity Matrix state
  const [simForm, setSimForm] = useState({
    sourceIp: '203.0.113.10',
    destPort: '22',
    protocol: 'tcp',
    inIface: '',
  });
  const [simResult, setSimResult] = useState<PacketSimResult | null>(null);
  const [simRunning, setSimRunning] = useState(false);

  const [matrixHostIds, setMatrixHostIds] = useState<string[]>([]);
  const [matrixPort, setMatrixPort] = useState('22');
  const [matrixResult, setMatrixResult] = useState<ConnectivityMatrixResult | null>(null);
  const [matrixRunning, setMatrixRunning] = useState(false);

  const [copiedRaw, setCopiedRaw] = useState(false);

  // Table keyword filters
  const [portFilter, setPortFilter] = useState('');
  const [nftFilter, setNftFilter] = useState('');
  const [iptFilter, setIptFilter] = useState('');
  const [dockerPortFilter, setDockerPortFilter] = useState('');
  const [dockerUserFilter, setDockerUserFilter] = useState('');
  const [versionFilter, setVersionFilter] = useState('');
  const [peerFilter, setPeerFilter] = useState('');

  const notify = (msg: string) => {
    globalToast.success(msg);
  };

  // Auto-select first online host (or first host)
  useEffect(() => {
    if (!selectedHostId && hosts.length > 0) {
      const firstOnline = hosts.find((h) => h.status === 'online') || hosts[0];
      setSelectedHostId(firstOnline.id);
    }
  }, [hosts, selectedHostId]);

  const selectedHost = useMemo(
    () => hosts.find((h) => h.id === selectedHostId) || null,
    [hosts, selectedHostId]
  );

  // Per-host sudo preference: respects user override; defaults ON only for non-root hosts with a saved SSH password
  // so non-root key-auth hosts without NOPASSWD sudo won't fail with "sudo: a password is required".
  const useSudo = useMemo(() => {
    if (!selectedHostId) return false;
    if (Object.prototype.hasOwnProperty.call(sudoPrefMap, selectedHostId)) {
      return !!sudoPrefMap[selectedHostId];
    }
    if (!selectedHost) return false;
    return selectedHost.username !== 'root' && !!selectedHost.hasPassword;
  }, [selectedHostId, selectedHost, sudoPrefMap]);

  const setUseSudoForSelectedHost = useCallback(
    (nextVal: boolean) => {
      if (!selectedHostId) return;
      setSudoPrefMap((prev) => {
        const next = { ...prev, [selectedHostId]: nextVal };
        saveSudoPrefMap(next);
        return next;
      });
    },
    [selectedHostId]
  );

  const loadAll = useCallback(async (hostId: string, sudoFlag: boolean) => {
    if (!hostId) return;
    setLoading(true);
    setErrMsg('');
    try {
      const [ov, vers] = await Promise.all([
        api.get<NetworkOverview>(`/api/network/${hostId}/overview?useSudo=${sudoFlag ? 'true' : 'false'}`),
        api.get<FirewallSnapshot[]>(`/api/network/${hostId}/firewall/versions`),
      ]);
      setOverview(ov);
      setVersions(vers || []);
      if (ov.firewall) {
        if (ov.firewall.firewalldActive) {
          setRulesSubTab((prev) => (prev === 'raw' ? prev : 'firewalld'));
          const defZone = ov.firewall.zones?.find((z) => z.default) || ov.firewall.zones?.[0];
          if (defZone) {
            setSelectedZone((prev) =>
              prev && ov.firewall.zones.some((z) => z.name === prev) ? prev : defZone.name
            );
          }
        } else if (ov.firewall.primaryEngine === 'nftables') {
          setRulesSubTab((prev) => (prev === 'raw' ? prev : 'nftables'));
        } else {
          setRulesSubTab((prev) => (prev === 'raw' ? prev : 'iptables'));
        }
        if (ov.firewall.nftablesTables && ov.firewall.nftablesTables.length > 0) {
          const first = ov.firewall.nftablesTables[0];
          const firstKey = `${first.family}/${first.name}`;
          setNftTableKey((prev) =>
            prev && ov.firewall.nftablesTables.some((t) => `${t.family}/${t.name}` === prev)
              ? prev
              : firstKey
          );
        }
        if (ov.firewall.pendingConfirm) {
          setCountdown(Math.max(0, ov.firewall.pendingConfirm.secondsLeft));
        } else {
          setCountdown(0);
        }
      }
      if (vers && vers.length > 0) {
        setDiffFrom((prev) => (prev && vers.some((v) => v.id === prev) ? prev : vers[0].id));
      } else {
        setDiffFrom('');
      }
    } catch (err: any) {
      setErrMsg(
        err.message ||
          (locale === 'en' ? 'Failed to inspect host network & firewall' : '采集主机网络与防火墙信息失败')
      );
    } finally {
      setLoading(false);
    }
  }, [locale]);

  useEffect(() => {
    if (selectedHostId) {
      setDiffResult(null);
      setSimResult(null);
      setConntrackZombieCount(0);
      setSelectedVersionId('');
      setVersionDetailCache({});
      setVersionRightView('diff');
    }
  }, [selectedHostId]);

  useEffect(() => {
    if (selectedHostId) {
      void loadAll(selectedHostId, useSudo);
    }
  }, [selectedHostId, useSudo, loadAll]);

  // Live countdown ticker for Commit-Confirm Dead Man's Switch
  const pendingConfirm = overview?.firewall?.pendingConfirm;
  useEffect(() => {
    if (!pendingConfirm) {
      setCountdown(0);
      return;
    }
    const update = () => {
      const rem = Math.max(0, Math.ceil((new Date(pendingConfirm.expiresAt).getTime() - Date.now()) / 1000));
      setCountdown(rem);
      if (rem === 0 && selectedHostId) {
        void loadAll(selectedHostId, useSudo);
      }
    };
    update();
    const timer = window.setInterval(update, 1000);
    return () => window.clearInterval(timer);
  }, [pendingConfirm, selectedHostId, useSudo, loadAll]);

  const fw: FirewallState | null = overview?.firewall || null;

  const clusterIPsText = useMemo(() => {
    const sameCluster = selectedHost?.clusterId
      ? hosts.filter((h) => h.clusterId === selectedHost.clusterId)
      : hosts;
    return sameCluster.map((h) => h.host).join(', ');
  }, [hosts, selectedHost]);

  const currentZone = useMemo(
    () => fw?.zones?.find((z) => z.name === selectedZone) || fw?.zones?.[0] || null,
    [fw, selectedZone]
  );

  const filteredChains = useMemo(
    () => (fw?.iptablesChains || []).filter((c) => c.table === iptTable),
    [fw, iptTable]
  );

  const editableIptChains = useMemo(
    () => filteredChains.filter((c) => !c.isDockerManaged && !c.managedBy),
    [filteredChains]
  );

  const managedIptChains = useMemo(
    () => filteredChains.filter((c) => c.isDockerManaged || !!c.managedBy),
    [filteredChains]
  );

  const visibleIptChains = showManagedIptChains ? filteredChains : editableIptChains.length > 0 ? editableIptChains : filteredChains;

  const currentChain = useMemo(
    () =>
      filteredChains.find((c) => c.name === iptChain) ||
      editableIptChains[0] ||
      filteredChains[0] ||
      null,
    [filteredChains, editableIptChains, iptChain]
  );

  const isCurrentChainManaged = !!(currentChain?.isDockerManaged || currentChain?.managedBy);

  const nftTables = fw?.nftablesTables || [];
  const currentNftTable = useMemo(
    () => nftTables.find((t) => `${t.family}/${t.name}` === nftTableKey) || nftTables[0] || null,
    [nftTables, nftTableKey]
  );
  const currentNftChain = useMemo(
    () =>
      currentNftTable?.chains?.find((c) => c.name === nftChainName) ||
      currentNftTable?.chains?.[0] ||
      null,
    [currentNftTable, nftChainName]
  );
  const hasEditableNftTable = useMemo(
    () => nftTables.some((t) => !t.managedBy),
    [nftTables]
  );

  // Filtered table datasets
  const filteredListeningPorts = useMemo(() => {
    const list = overview?.listeningPorts || [];
    const q = portFilter.trim().toLowerCase();
    if (!q) return list;
    return list.filter((lp) =>
      `${lp.port}/${lp.protocol} ${lp.process || ''} ${lp.container || ''} ${lp.bindAddr} ${lp.firewallRef || ''} ${lp.exposure} ${lp.riskReason || ''}`
        .toLowerCase()
        .includes(q)
    );
  }, [overview?.listeningPorts, portFilter]);

  const filteredNftRules = useMemo(() => {
    const list = currentNftChain?.rules || [];
    const q = nftFilter.trim().toLowerCase();
    if (!q) return list;
    return list.filter((r) =>
      `#${r.handle} ${r.action} ${r.protocol} ${r.source} ${r.dest} ${r.dport || ''} ${r.inIface || ''} ${r.comment || ''} ${r.rawExpr}`
        .toLowerCase()
        .includes(q)
    );
  }, [currentNftChain?.rules, nftFilter]);

  const filteredIptRules = useMemo(() => {
    const list = currentChain?.rules || [];
    const q = iptFilter.trim().toLowerCase();
    if (!q) return list;
    return list.filter((r) =>
      `#${r.index} ${r.target} ${r.protocol} ${r.source} ${r.dest} ${r.dport || ''} ${r.inIface || ''} ${r.outIface || ''} ${r.state || ''} ${r.comment || ''} ${r.extra || ''} ${r.rawSpec}`
        .toLowerCase()
        .includes(q)
    );
  }, [currentChain?.rules, iptFilter]);

  const filteredDockerPorts = useMemo(() => {
    const list = fw?.dockerPorts || [];
    const q = dockerPortFilter.trim().toLowerCase();
    if (!q) return list;
    return list.filter((dp) =>
      `${dp.containerName} ${dp.image} ${dp.hostIp}:${dp.hostPort} ${dp.containerPort}/${dp.protocol}`
        .toLowerCase()
        .includes(q)
    );
  }, [fw?.dockerPorts, dockerPortFilter]);

  const totalDockerContainerCount = useMemo(() => {
    const ids = new Set((fw?.dockerPorts || []).map((dp) => dp.containerId || dp.containerName));
    return ids.size;
  }, [fw?.dockerPorts]);

  const groupedDockerContainers = useMemo(() => {
    interface MergedPort {
      hostIps: string[];
      hostPort: number;
      containerPort: number;
      protocol: string;
      publicBypass: boolean;
    }
    interface GroupedContainer {
      key: string;
      containerId: string;
      containerName: string;
      image: string;
      ports: MergedPort[];
      hasPublicBypass: boolean;
      boundIps: string[];
    }
    const map = new Map<string, GroupedContainer>();
    for (const dp of filteredDockerPorts) {
      const key = dp.containerId || dp.containerName;
      let grp = map.get(key);
      if (!grp) {
        grp = {
          key,
          containerId: dp.containerId,
          containerName: dp.containerName,
          image: dp.image,
          ports: [],
          hasPublicBypass: false,
          boundIps: [],
        };
        map.set(key, grp);
      }
      if (dp.publicBypass) grp.hasPublicBypass = true;
      if (dp.hostIp && !grp.boundIps.includes(dp.hostIp)) grp.boundIps.push(dp.hostIp);
      const existing = grp.ports.find(
        (p) =>
          p.hostPort === dp.hostPort &&
          p.containerPort === dp.containerPort &&
          p.protocol === dp.protocol
      );
      if (existing) {
        if (dp.hostIp && !existing.hostIps.includes(dp.hostIp)) {
          existing.hostIps.push(dp.hostIp);
        }
        if (dp.publicBypass) existing.publicBypass = true;
      } else {
        grp.ports.push({
          hostIps: dp.hostIp ? [dp.hostIp] : [],
          hostPort: dp.hostPort,
          containerPort: dp.containerPort,
          protocol: dp.protocol,
          publicBypass: dp.publicBypass,
        });
      }
    }
    return Array.from(map.values());
  }, [filteredDockerPorts]);

  const filteredDockerUserRules = useMemo(() => {
    const list = fw?.dockerUserRules || [];
    const q = dockerUserFilter.trim().toLowerCase();
    if (!q) return list;
    return list.filter((r) =>
      `#${r.index} ${r.target} ${r.protocol} ${r.source} ${r.dport || ''} ${r.comment || ''} ${r.rawSpec}`
        .toLowerCase()
        .includes(q)
    );
  }, [fw?.dockerUserRules, dockerUserFilter]);

  const filteredVersions = useMemo(() => {
    const q = versionFilter.trim().toLowerCase();
    if (!q) return versions;
    return versions.filter((v) =>
      `v${v.version} ${v.label} ${v.note || ''} ${v.engine} ${v.source} ${v.configHash} ${v.createdBy}`
        .toLowerCase()
        .includes(q)
    );
  }, [versions, versionFilter]);

  const filteredTopPeers = useMemo(() => {
    const list = overview?.topPeers || [];
    const q = peerFilter.trim().toLowerCase();
    if (!q) return list;
    return list.filter((peer) =>
      `${peer.remoteIp} ${peer.ports.join(' ')}`.toLowerCase().includes(q)
    );
  }, [overview?.topPeers, peerFilter]);

  const applyFirewall = async (payload: Record<string, any>, successMsg: string, useSafeMode = safeConfirmMode) => {
    if (!selectedHostId) return;
    setBusy(true);
    setErrMsg('');
    try {
      const res = await api.post<{ state: FirewallState; snapshot?: FirewallSnapshot; pendingConfirm?: any }>(
        `/api/network/${selectedHostId}/firewall/apply`,
        {
          ...payload,
          confirmTimeoutSec: useSafeMode ? 60 : 0,
          useSudo,
        }
      );
      if (res.state) {
        setOverview((prev) => (prev ? { ...prev, firewall: res.state } : prev));
      }
      await loadAll(selectedHostId, useSudo);
      notify(
        res.pendingConfirm
          ? L('规则已应用！请在 60 秒内点击上方「确认保留」，超时将自动回滚。', 'Applied! Click "Confirm Keep" within 60s or it will auto-rollback.')
          : successMsg
      );
    } catch (err: any) {
      setErrMsg(err.message);
    } finally {
      setBusy(false);
    }
  };

  const handleConfirmPending = async () => {
    if (!selectedHostId || !pendingConfirm) return;
    setBusy(true);
    setErrMsg('');
    try {
      await api.post(`/api/network/${selectedHostId}/firewall/confirm`, { token: pendingConfirm.token, useSudo });
      await loadAll(selectedHostId, useSudo);
      notify(L('变更已确认并锁定为当前活跃版本', 'Changes confirmed and saved as active version'));
    } catch (err: any) {
      setErrMsg(err.message);
    } finally {
      setBusy(false);
    }
  };

  const handleRollbackPending = async () => {
    if (!selectedHostId || !pendingConfirm) return;
    setBusy(true);
    setErrMsg('');
    try {
      await api.post(`/api/network/${selectedHostId}/firewall/rollback`, { token: pendingConfirm.token, useSudo });
      await loadAll(selectedHostId, useSudo);
      notify(L('已立即回滚到变更前的安全状态', 'Rolled back immediately to previous safe state'));
    } catch (err: any) {
      setErrMsg(err.message);
    } finally {
      setBusy(false);
    }
  };

  const handleCreateSnapshot = async () => {
    if (!selectedHostId) return;
    setBusy(true);
    setErrMsg('');
    try {
      await api.post(`/api/network/${selectedHostId}/firewall/versions`, {
        label: snapLabel.trim() || L('手动快照', 'Manual Snapshot'),
        note: snapNote.trim(),
        useSudo,
      });
      setSnapLabel('');
      setSnapNote('');
      await loadAll(selectedHostId, useSudo);
      notify(L('已保存当前防火墙规则快照', 'Saved firewall snapshot'));
    } catch (err: any) {
      setErrMsg(err.message);
    } finally {
      setBusy(false);
    }
  };

  const handleSwitchVersion = async (snap: FirewallSnapshot) => {
    if (!selectedHostId) return;
    const ok = await confirmDialog({
      title: L('切换防火墙规则版本', 'Switch Firewall Version'),
      message: L(
        `确定要将防火墙切换至 v${snap.version} (${snap.label}) 吗？${safeConfirmMode ? '\n已启用 60 秒自动回滚保护，若连接中断将自动恢复。' : ''}`,
        `Switch firewall to v${snap.version} (${snap.label})?${safeConfirmMode ? '\n60s auto-rollback protection is enabled.' : ''}`
      ),
      confirmText: L('切换版本', 'Switch Version'),
      danger: !safeConfirmMode,
    });
    if (!ok) return;
    setBusy(true);
    setErrMsg('');
    try {
      const res = await api.post<any>(`/api/network/${selectedHostId}/firewall/versions/${snap.id}/switch`, {
        confirmTimeoutSec: safeConfirmMode ? 60 : 0,
        useSudo,
      });
      await loadAll(selectedHostId, useSudo);
      notify(
        res.pendingConfirm
          ? L(`已切换至 v${snap.version}，请在 60 秒内确认保留！`, `Switched to v${snap.version}, confirm within 60s!`)
          : L(`已成功切换至 v${snap.version}`, `Switched to v${snap.version}`)
      );
    } catch (err: any) {
      setErrMsg(err.message);
    } finally {
      setBusy(false);
    }
  };

  const handleDeleteVersion = async (snap: FirewallSnapshot) => {
    if (!selectedHostId) return;
    const ok = await confirmDialog({
      title: L('删除版本快照', 'Delete Snapshot'),
      message: L(`确定删除快照 v${snap.version} (${snap.label}) 吗？`, `Delete snapshot v${snap.version} (${snap.label})?`),
      confirmText: L('删除', 'Delete'),
      danger: true,
    });
    if (!ok) return;
    try {
      await api.del(`/api/network/${selectedHostId}/firewall/versions/${snap.id}`);
      await loadAll(selectedHostId, useSudo);
      notify(L('快照已删除', 'Snapshot deleted'));
    } catch (err: any) {
      setErrMsg(err.message);
    }
  };

  const loadVersionDetail = async (snap: FirewallSnapshot) => {
    if (!selectedHostId) return;
    setSelectedVersionId(snap.id);
    setVersionRightView('detail');
    if (versionDetailCache[snap.id]) return;
    setLoadingVersionDetail(true);
    setErrMsg('');
    try {
      const detail = await api.get<FirewallSnapshot>(
        `/api/network/${selectedHostId}/firewall/versions/${snap.id}`
      );
      setVersionDetailCache((prev) => ({ ...prev, [snap.id]: detail }));
    } catch (err: any) {
      setErrMsg(err.message);
    } finally {
      setLoadingVersionDetail(false);
    }
  };

  const selectedVersionDetail = selectedVersionId ? versionDetailCache[selectedVersionId] || null : null;

  const selectedVersionParsedMeta = useMemo(() => {
    if (!selectedVersionDetail) return null;
    let dockerRuleCount = 0;
    let iptChainCount = 0;
    let zoneCount = 0;
    let nftTableCount = 0;
    try {
      if (selectedVersionDetail.dockerUserJson) {
        const du = JSON.parse(selectedVersionDetail.dockerUserJson);
        if (Array.isArray(du)) dockerRuleCount = du.length;
      }
    } catch {
      // ignore
    }
    try {
      if (selectedVersionDetail.parsedJson) {
        const parsed = JSON.parse(selectedVersionDetail.parsedJson);
        if (Array.isArray(parsed?.zones)) zoneCount = parsed.zones.length;
        if (Array.isArray(parsed?.iptablesChains)) iptChainCount = parsed.iptablesChains.length;
        if (Array.isArray(parsed?.nftablesTables)) nftTableCount = parsed.nftablesTables.length;
      }
    } catch {
      // ignore
    }
    return { dockerRuleCount, iptChainCount, zoneCount, nftTableCount };
  }, [selectedVersionDetail]);

  const runDiff = async (fromId = diffFrom, toId = diffTo) => {
    if (!selectedHostId || !fromId) return;
    setVersionRightView('diff');
    setLoadingDiff(true);
    setErrMsg('');
    try {
      const res = await api.get<FirewallDiffResult>(
        `/api/network/${selectedHostId}/firewall/diff?from=${encodeURIComponent(fromId)}&to=${encodeURIComponent(toId)}&useSudo=${useSudo ? 'true' : 'false'}`
      );
      setDiffResult(res);
    } catch (err: any) {
      setErrMsg(err.message);
    } finally {
      setLoadingDiff(false);
    }
  };

  const runSimulation = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedHostId) return;
    setSimRunning(true);
    setErrMsg('');
    try {
      const res = await api.post<PacketSimResult>(`/api/network/${selectedHostId}/firewall/simulate`, {
        sourceIp: simForm.sourceIp.trim(),
        destPort: parseInt(simForm.destPort, 10) || 22,
        protocol: simForm.protocol,
        inIface: simForm.inIface.trim(),
        useSudo,
      });
      setSimResult(res);
    } catch (err: any) {
      setErrMsg(err.message);
    } finally {
      setSimRunning(false);
    }
  };

  const runConnectivityMatrix = async () => {
    if (matrixHostIds.length < 2) {
      setErrMsg(L('请至少选择 2 台主机进行连通性矩阵检测', 'Select at least 2 hosts for connectivity matrix'));
      return;
    }
    setMatrixRunning(true);
    setErrMsg('');
    try {
      const res = await api.post<ConnectivityMatrixResult>('/api/network/connectivity-matrix', {
        hostIds: matrixHostIds,
        port: parseInt(matrixPort, 10) || 22,
      });
      setMatrixResult(res);
    } catch (err: any) {
      setErrMsg(err.message);
    } finally {
      setMatrixRunning(false);
    }
  };

  const handleRestrictDockerSubmit = async () => {
    if (!restrictTarget) return;
    const cidrs = restrictCidrs
      .split(/[\s,;]+/)
      .map((s) => s.trim())
      .filter(Boolean);
    await applyFirewall(
      {
        plane: 'docker_user',
        action: 'restrict_docker_port',
        port: restrictTarget.port,
        protocol: restrictTarget.proto,
        inIface: restrictIface.trim(),
        allowedCidrs: cidrs,
        label: `DOCKER-USER restrict ${restrictTarget.name}:${restrictTarget.port}/${restrictTarget.proto}`,
      },
      L('已为容器端口应用 DOCKER-USER 访问限制', 'Applied DOCKER-USER restriction for container port')
    );
    setRestrictTarget(null);
  };

  const copyRawRules = () => {
    const text = [fw?.rawFirewalldText, fw?.rawNftablesRuleset, fw?.rawIptablesSave].filter(Boolean).join('\n\n');
    void navigator.clipboard.writeText(text);
    setCopiedRaw(true);
    setTimeout(() => setCopiedRaw(false), 1800);
  };

  const dangerCount = (overview?.listeningPorts || []).filter((p) => p.riskLevel === 'danger').length;
  const warnCount = (overview?.listeningPorts || []).filter((p) => p.riskLevel === 'warn').length;

  return (
    <div className="ops-canvas flex h-full flex-col overflow-hidden">
      {/* Tier 1: Compact Unified Header & Controls */}
      <div
        style={{ backgroundColor: 'var(--bg-sidebar)', borderColor: 'var(--border-subtle)' }}
        className="flex flex-wrap items-center justify-between gap-3 border-b px-6 py-3"
      >
        <div className="flex items-center gap-3">
          <h1 style={{ color: 'var(--text-primary)' }} className="text-[18px] font-bold tracking-tight">
            {L('网络与防火墙', 'Network & Firewall')}
          </h1>
          <select
            value={selectedHostId}
            onChange={(e) => setSelectedHostId(e.target.value)}
            className="ops-input rounded-lg px-3 py-1.5 text-[13px] font-medium"
          >
            {hosts.length === 0 && <option value="">{L('暂无主机', 'No hosts')}</option>}
            {hosts.map((h) => (
              <option key={h.id} value={h.id}>
                {h.status === 'online' ? '● ' : '○ '}
                {h.name} ({h.host}:{h.port})
              </option>
            ))}
          </select>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Link
            to="/netdebug"
            className="flex items-center gap-1.5 rounded-lg border border-[var(--accent-border)] bg-[var(--accent-soft)] px-3 py-1.5 text-[13px] font-medium text-[var(--accent-text)] hover:opacity-90"
          >
            <Radar className="h-3.5 w-3.5" />
            {L('抓包与网络调试', 'Network Debug')}
          </Link>
          <button
            type="button"
            onClick={() => setUseSudoForSelectedHost(!useSudo)}
            disabled={!selectedHostId || loading || busy}
            title={
              selectedHost?.username === 'root'
                ? L('当前主机以 root 登录，默认直接以 root 权限执行（无需 sudo）', 'Connected as root; commands already run with root privileges')
                : L(
                    '开启后通过 sudo 提权采集和修改防火墙规则（已保存 SSH 密码将自动安全填充；无密码且未配置 NOPASSWD 时请保持关闭，防止报 sudo: a password is required）',
                    'When ON, probe & manage firewall rules via sudo (saved SSH passwords are injected securely; keep OFF for key-only hosts without NOPASSWD sudo)'
                  )
            }
            style={
              useSudo
                ? undefined
                : {
                    backgroundColor: 'var(--bg-surface)',
                    borderColor: 'var(--border-strong)',
                    color: 'var(--text-secondary)',
                  }
            }
            className={`flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-[13px] font-medium transition-colors disabled:opacity-50 ${
              useSudo
                ? 'border-amber-500/45 bg-amber-500/12 text-amber-400'
                : 'hover:opacity-90'
            }`}
          >
            <Shield className="h-3.5 w-3.5" />
            sudo: {useSudo ? L('开启', 'ON') : L('关闭', 'OFF')}
          </button>

          {canEdit && (
            <button
              onClick={() => setSafeConfirmMode((v) => !v)}
              title={L(
                '开启后，每次下发或切换规则将在远端启动 60 秒自动回滚保护，防止误配锁死 SSH',
                'When enabled, changes arm a 60s remote auto-rollback watchdog until you click Confirm'
              )}
              className={`flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-[13px] font-medium ${
                safeConfirmMode
                  ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-400'
                  : 'border-amber-500/40 bg-amber-500/10 text-amber-400'
              }`}
            >
              <ShieldCheck className="h-3.5 w-3.5" />
              {safeConfirmMode
                ? L('60s 防锁死: 开', '60s Commit-Confirm: ON')
                : L('60s 防锁死: 关', '60s Commit-Confirm: OFF')}
            </button>
          )}

          <button
            onClick={() => selectedHostId && void loadAll(selectedHostId, useSudo)}
            disabled={loading || !selectedHostId}
            style={{
              backgroundColor: 'var(--bg-surface)',
              borderColor: 'var(--border-strong)',
              color: 'var(--text-secondary)',
            }}
            className="flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-[13px] font-medium hover:opacity-90 disabled:opacity-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin text-sky-400' : ''}`} />
            {L('刷新', 'Refresh')}
          </button>
        </div>
      </div>

      {/* Commit-Confirm Active Countdown Banner */}
      {pendingConfirm && (
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-amber-500/40 bg-amber-500/12 px-6 py-2.5">
          <div className="flex items-center gap-2.5 text-[13px] text-amber-300">
            <Clock className="h-4 w-4 text-amber-400" />
            <div>
              <span className="font-semibold">
                {L(
                  `防锁死倒计时：${countdown} 秒后若未确认将自动回滚！`,
                  `Commit-Confirm Watchdog: auto-rollback in ${countdown}s unless confirmed!`
                )}
              </span>
              <span className="ml-2 opacity-85">
                {L('SSH 探测已通过，确认业务正常后请点击保留变更。', 'SSH verified reachable. Confirm to keep changes permanently.')}
              </span>
            </div>
          </div>
          <div className="flex items-center gap-2">
            <button
              onClick={() => void handleConfirmPending()}
              disabled={busy}
              className="flex items-center gap-1.5 rounded-lg bg-emerald-600 px-3.5 py-1.5 text-[13px] font-semibold text-white hover:bg-emerald-500 disabled:opacity-50"
            >
              <Check className="h-3.5 w-3.5" />
              {L('确认保留变更', 'Confirm Keep')}
            </button>
            <button
              onClick={() => void handleRollbackPending()}
              disabled={busy}
              className="flex items-center gap-1.5 rounded-lg border border-rose-500/45 bg-rose-500/15 px-3 py-1.5 text-[13px] font-medium text-rose-400 hover:bg-rose-500/25 disabled:opacity-50"
            >
              <RotateCcw className="h-3.5 w-3.5" />
              {L('立即回滚', 'Rollback Now')}
            </button>
          </div>
        </div>
      )}

      {/* Tier 2: Combined Tabs + Plain Typographic Engine Status Strip */}
      <div
        style={{ backgroundColor: 'var(--bg-sidebar)', borderColor: 'var(--border-subtle)' }}
        className="flex flex-wrap items-center justify-between gap-2 border-b px-6"
      >
        <div className="flex items-center gap-1 overflow-x-auto">
          {(
            [
              {
                id: 'overview',
                icon: ShieldAlert,
                label: L('暴露面与网络', 'Exposure & Net'),
                badge: dangerCount > 0 ? `${dangerCount}` : undefined,
                badgeTone: 'rose',
              },
              {
                id: 'rules',
                icon: Shield,
                label: L('防火墙规则', 'Rules'),
              },
              {
                id: 'docker',
                icon: Container,
                label: L('Docker', 'Docker'),
                badge: fw?.dockerPorts?.length ? `${fw.dockerPorts.length}` : undefined,
                badgeTone: 'sky',
              },
              {
                id: 'conntrack',
                icon: Activity,
                label: L('Conntrack 链路', 'Conntrack'),
                badge: conntrackZombieCount > 0 ? `${conntrackZombieCount}` : undefined,
                badgeTone: 'rose',
              },
              {
                id: 'versions',
                icon: History,
                label: L('版本切换', 'Versions'),
                badge: versions.length ? `${versions.length}` : undefined,
                badgeTone: 'neutral',
              },
              {
                id: 'diagnostics',
                icon: NetworkIcon,
                label: L('模拟与诊断', 'Diagnostics'),
              },
            ] as const
          ).map((tItem) => {
            const Icon = tItem.icon;
            const active = tab === tItem.id;
            return (
              <button
                key={tItem.id}
                onClick={() => setTab(tItem.id)}
                className={`flex shrink-0 items-center gap-1.5 border-b-2 px-3 py-2.5 text-[13.5px] font-medium ${
                  active
                    ? 'border-sky-500 text-sky-400'
                    : 'border-transparent text-[var(--text-muted)] hover:text-[var(--text-primary)]'
                }`}
              >
                <Icon className="h-4 w-4" />
                {tItem.label}
                {'badge' in tItem && tItem.badge && (
                  <span
                    className={`rounded-full px-1.5 py-0.5 font-mono text-[11px] font-semibold leading-none ${
                      tItem.badgeTone === 'rose'
                        ? 'bg-rose-500/15 text-rose-400'
                        : tItem.badgeTone === 'sky'
                        ? 'bg-sky-500/15 text-sky-400'
                        : 'bg-slate-500/15 text-[var(--text-muted)]'
                    }`}
                  >
                    {tItem.badge}
                  </span>
                )}
              </button>
            );
          })}
        </div>

        {/* Plain Typographic Engine Metadata Strip (Zero Rainbow Capsule Clutter) */}
        {fw && (
          <div
            style={{ color: 'var(--text-muted)' }}
            className="hidden flex-wrap items-center gap-x-3 gap-y-1 py-2 font-mono text-[12px] xl:flex"
          >
            <span>
              firewalld{' '}
              <strong className={fw.firewalldActive ? 'text-emerald-400' : ''}>
                {fw.firewalldActive ? 'ON' : 'OFF'}
              </strong>
            </span>
            <span className="opacity-35">·</span>
            <span>
              nft{' '}
              <strong style={{ color: 'var(--text-secondary)' }}>
                {fw.nftablesAvailable ? `${fw.nftablesTables.length}t` : 'N/A'}
              </strong>
            </span>
            <span className="opacity-35">·</span>
            <span>
              ipt{' '}
              <strong style={{ color: 'var(--text-secondary)' }}>
                {fw.iptablesAvailable ? fw.iptablesVariant || 'ok' : 'N/A'}
              </strong>
            </span>
            <span className="opacity-35">·</span>
            <span>
              Docker{' '}
              <strong className={fw.dockerRunning ? 'text-sky-400' : ''}>
                {fw.dockerRunning ? 'ON' : 'OFF'}
              </strong>
            </span>
            {fw.k8sDetected && (
              <>
                <span className="opacity-35">·</span>
                <span className="font-sans font-medium text-amber-400">K8s {L('只读保护', 'Protected')}</span>
              </>
            )}
            <span className="opacity-35">·</span>
            <span className="inline-flex items-center gap-1">
              <Lock className="h-3 w-3 text-emerald-500" />
              :{fw.sshPort}
            </span>
            {fw.activeVersion > 0 && (
              <>
                <span className="opacity-35">·</span>
                <span className="inline-flex items-center gap-1" style={{ color: 'var(--text-secondary)' }}>
                  <GitBranch className="h-3 w-3" />v{fw.activeVersion}
                </span>
              </>
            )}
            {fw.drifted && (
              <button
                onClick={() => {
                  setSnapLabel(L('纳管外部变更', 'Captured External Drift'));
                  setTab('versions');
                }}
                className="inline-flex items-center gap-1 font-sans font-medium text-amber-400 underline hover:opacity-80"
              >
                <AlertTriangle className="h-3.5 w-3.5" />
                {L('检测到外部漂移', 'Drifted')}
              </button>
            )}
          </div>
        )}
      </div>

      {/* Inline Warnings & Errors Only (Success uses Global Toast) */}
      {(errMsg || (fw?.warnings && fw.warnings.length > 0)) && (
        <div className="space-y-1.5 px-6 pt-3">
          {fw?.warnings && fw.warnings.length > 0 && (
            <div className="flex items-start gap-2 rounded-lg border border-amber-500/35 bg-amber-500/10 px-3.5 py-2 text-[13px] text-amber-300">
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
              <div className="space-y-0.5">
                {fw.warnings.map((w, i) => (
                  <div key={i}>{w}</div>
                ))}
              </div>
            </div>
          )}
          {errMsg && (
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-rose-500/40 bg-rose-500/10 px-3.5 py-2 text-[13px] text-rose-400">
              <span className="min-w-0 flex-1 break-all">{errMsg}</span>
              <div className="flex shrink-0 items-center gap-2">
                {useSudo && /sudo/i.test(errMsg) && (
                  <button
                    type="button"
                    onClick={() => setUseSudoForSelectedHost(false)}
                    className="rounded-md border border-rose-400/50 bg-rose-500/20 px-2.5 py-0.5 text-[12px] font-medium text-rose-200 hover:bg-rose-500/30"
                  >
                    {L('关闭 sudo 重试', 'Retry without sudo')}
                  </button>
                )}
                <button onClick={() => setErrMsg('')} className="hover:opacity-80">
                  ✕
                </button>
              </div>
            </div>
          )}
        </div>
      )}

      {/* Main Content */}
      <div className="flex-1 overflow-y-auto p-6">
        {!selectedHostId ? (
          <div className="flex h-60 items-center justify-center text-sm text-slate-500">
            {L('请先在「主机与集群」中添加受管服务器', 'Add managed hosts in "Hosts & Clusters" first')}
          </div>
        ) : loading && !overview ? (
          <div className="flex h-60 items-center justify-center gap-2 text-xs text-slate-400">
            <RefreshCw className="h-4 w-4 animate-spin text-cyan-400" />
            {L('正在通过 SSH 采集防火墙与网络状态...', 'Probing firewall & network state via SSH...')}
          </div>
        ) : (
          <>
            {/* TAB 1: OVERVIEW & EXPOSURE AUDIT */}
            {tab === 'overview' && overview && (
              <div className="space-y-5">
                {/* Visual Packet Flow Diagram */}
                <div className="rounded-xl border border-slate-800 bg-[#101725] p-4">
                  <div className="mb-3 flex items-center justify-between">
                    <span className="text-xs font-semibold text-slate-200">
                      {L('Linux 数据包与 Docker 流量路径图', 'Linux Packet & Docker Traffic Flow')}
                    </span>
                    <span className="text-[11px] text-slate-400">
                      {L('提示：Docker 端口映射走 FORWARD -> DOCKER-USER -> DOCKER，会绕过宿主机 INPUT / firewalld！', 'Note: Docker ports traverse FORWARD -> DOCKER-USER -> DOCKER, bypassing host INPUT / firewalld!')}
                    </span>
                  </div>
                  <div className="flex flex-wrap items-center gap-2 text-[11px]">
                    <div className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-slate-200">
                      <Globe className="mr-1 inline h-3.5 w-3.5 text-cyan-400" />
                      {L('外部入站流量', 'Inbound Traffic')}
                    </div>
                    <ArrowRight className="h-3.5 w-3.5 text-slate-500" />
                    <div className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-slate-300">
                      PREROUTING (NAT)
                    </div>
                    <ArrowRight className="h-3.5 w-3.5 text-slate-500" />
                    <div className="flex flex-col gap-1.5">
                      <div className="flex items-center gap-2">
                        <span className="rounded-md border border-emerald-500/40 bg-emerald-500/10 px-2.5 py-1 text-emerald-300">
                          {fw?.firewalldActive
                            ? 'firewalld Zones'
                            : fw?.primaryEngine === 'nftables'
                            ? 'nftables input'
                            : 'iptables INPUT'}
                        </span>
                        <ArrowRight className="h-3 w-3 text-slate-500" />
                        <span className="text-slate-300">{L('宿主机本机服务', 'Host Services')}</span>
                      </div>
                      <div className="flex items-center gap-2">
                        <span className="rounded-md border border-blue-500/40 bg-blue-500/15 px-2.5 py-1 font-medium text-blue-300">
                          DOCKER-USER ({fw?.dockerUserRules.length || 0} {L('条', 'rules')})
                        </span>
                        <ArrowRight className="h-3 w-3 text-slate-500" />
                        <span className="rounded-md border border-slate-700 bg-slate-800 px-2 py-0.5 text-slate-400">
                          DOCKER ({L('自动托管', 'auto')})
                        </span>
                        <ArrowRight className="h-3 w-3 text-slate-500" />
                        <span className="text-slate-300">{L('Docker 容器', 'Containers')}</span>
                      </div>
                    </div>
                  </div>
                </div>

                {/* Exposure Audit Matrix */}
                <div className="rounded-xl border border-slate-800 bg-[#101725]">
                  <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 px-4 py-3">
                    <div className="flex items-center gap-2">
                      <ShieldAlert className="h-4 w-4 text-cyan-400" />
                      <h2 className="text-sm font-semibold text-white">
                        {L('端口暴露面体检（监听端口 × Docker × 防火墙）', 'Port Exposure Audit (Listening × Docker × Firewall)')}
                      </h2>
                    </div>
                    <div className="flex flex-wrap items-center gap-2 text-[11px]">
                      {dangerCount > 0 && (
                        <span className="rounded-full bg-rose-500/15 px-2.5 py-0.5 text-rose-300">
                          {dangerCount} {L('项高危 Docker 绕过', 'Docker bypass risks')}
                        </span>
                      )}
                      {warnCount > 0 && (
                        <span className="rounded-full bg-amber-500/15 px-2.5 py-0.5 text-amber-300">
                          {warnCount} {L('项公网敏感端口', 'public sensitive ports')}
                        </span>
                      )}
                      <span className="text-slate-400">
                        {portFilter
                          ? `${filteredListeningPorts.length} / ${overview.listeningPorts.length}`
                          : `${overview.listeningPorts.length}`}{' '}
                        {L('个监听端口', 'ports')}
                      </span>
                      <TableFilterInput
                        value={portFilter}
                        onChange={setPortFilter}
                        placeholder={L('过滤端口/进程/容器/地址...', 'Filter port, process, container...')}
                      />
                    </div>
                  </div>
                  <div className="max-h-[340px] overflow-auto">
                    <table className="w-full text-left text-xs">
                      <thead className="sticky top-0 z-10 border-b border-slate-800/80 bg-[#121a2b] text-[11px] text-slate-400">
                        <tr>
                          <th className="px-4 py-2.5">{L('端口/协议', 'Port/Proto')}</th>
                          <th className="px-4 py-2.5">{L('进程 / 容器', 'Process / Container')}</th>
                          <th className="px-4 py-2.5">{L('绑定地址', 'Bind')}</th>
                          <th className="px-4 py-2.5">{L('生效防线', 'Policy Ref')}</th>
                          <th className="px-4 py-2.5">{L('暴露状态与风险', 'Exposure & Risk')}</th>
                          <th className="px-4 py-2.5 text-right">{L('快捷操作', 'Action')}</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-800/60">
                        {filteredListeningPorts.map((lp, idx) => (
                          <tr key={`${lp.protocol}-${lp.bindAddr}-${lp.port}-${idx}`} className="hover:bg-slate-800/30">
                            <td className="px-4 py-2.5 font-mono font-semibold text-white">
                              {lp.port}/{lp.protocol}
                            </td>
                            <td className="px-4 py-2.5">
                              {lp.isDocker ? (
                                <span className="inline-flex items-center gap-1 rounded bg-blue-500/15 px-2 py-0.5 text-[11px] text-blue-300">
                                  <Container className="h-3 w-3" />
                                  {lp.container || 'docker'}
                                </span>
                              ) : (
                                <span className="text-slate-300">
                                  {lp.process || '-'}
                                  {lp.pid ? <span className="ml-1 text-slate-500">({lp.pid})</span> : null}
                                </span>
                              )}
                            </td>
                            <td className="px-4 py-2.5 font-mono text-slate-300">{lp.bindAddr}</td>
                            <td className="px-4 py-2.5 font-mono text-[11px] text-slate-400">{lp.firewallRef || '-'}</td>
                            <td className="px-4 py-2.5">
                              <div className="flex items-center gap-1.5">
                                {lp.exposure === 'docker_bypass' && (
                                  <span className="rounded bg-rose-500/20 px-2 py-0.5 text-[11px] font-medium text-rose-300">
                                    {L('Docker 绕过公网暴露', 'Docker Public Bypass')}
                                  </span>
                                )}
                                {lp.exposure === 'public' && (
                                  <span
                                    className={`rounded px-2 py-0.5 text-[11px] font-medium ${
                                      lp.riskLevel === 'warn'
                                        ? 'bg-amber-500/20 text-amber-300'
                                        : 'bg-cyan-500/15 text-cyan-300'
                                    }`}
                                  >
                                    {L('公网开放', 'Public')}
                                  </span>
                                )}
                                {lp.exposure === 'protected' && (
                                  <span className="rounded bg-emerald-500/15 px-2 py-0.5 text-[11px] font-medium text-emerald-300">
                                    {L('受防火墙保护', 'Protected')}
                                  </span>
                                )}
                                {lp.exposure === 'loopback' && (
                                  <span className="rounded bg-slate-800 px-2 py-0.5 text-[11px] text-slate-400">
                                    {L('仅本地回环', 'Loopback Only')}
                                  </span>
                                )}
                              </div>
                              {lp.riskReason && (
                                <div className="mt-0.5 text-[11px] text-slate-400">{lp.riskReason}</div>
                              )}
                            </td>
                            <td className="px-4 py-2.5 text-right">
                              {lp.exposure === 'docker_bypass' && canEdit && (
                                <button
                                  onClick={() => {
                                    setRestrictTarget({
                                      port: String(lp.port),
                                      proto: lp.protocol,
                                      name: lp.container || 'docker',
                                    });
                                    setTab('docker');
                                  }}
                                  className="rounded-md bg-rose-500/20 px-2.5 py-1 text-[11px] font-medium text-rose-200 ring-1 ring-rose-500/40 hover:bg-rose-500/30"
                                >
                                  {L('一键限制访问', 'Restrict Now')}
                                </button>
                              )}
                            </td>
                          </tr>
                        ))}
                        {filteredListeningPorts.length === 0 && (
                          <tr>
                            <td colSpan={6} className="px-4 py-6 text-center text-slate-500">
                              {portFilter
                                ? L('没有匹配的监听端口', 'No matching listening ports')
                                : L('未检测到监听端口', 'No listening ports detected')}
                            </td>
                          </tr>
                        )}
                      </tbody>
                    </table>
                  </div>
                </div>

                {/* Interfaces/Routes & Active Top Peers */}
                <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
                  {/* Interfaces & Routes */}
                  <div className="rounded-xl border border-slate-800 bg-[#101725] p-4">
                    <h3 className="mb-3 flex items-center gap-2 text-xs font-semibold text-white">
                      <HardDrive className="h-4 w-4 text-cyan-400" />
                      {L('网卡与路由', 'Interfaces & Routes')}
                    </h3>
                    <div className="max-h-[210px] space-y-2 overflow-y-auto pr-1">
                      {overview.interfaces.map((ifc) => (
                        <div
                          key={ifc.name}
                          className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800/80 bg-slate-900/60 px-3 py-2 text-xs"
                        >
                          <div className="flex items-center gap-2">
                            <span className="font-mono font-semibold text-cyan-300">{ifc.name}</span>
                            <span
                              className={`rounded px-1.5 py-0.5 text-[10px] ${
                                ifc.state === 'UP'
                                  ? 'bg-emerald-500/15 text-emerald-300'
                                  : 'bg-slate-800 text-slate-400'
                              }`}
                            >
                              {ifc.state}
                            </span>
                            {ifc.mtu ? <span className="text-[10px] text-slate-500">MTU {ifc.mtu}</span> : null}
                          </div>
                          <div className="flex flex-wrap gap-1.5 font-mono text-[11px] text-slate-300">
                            {ifc.ipv4.map((ip) => (
                              <span key={ip} className="rounded bg-slate-800 px-1.5 py-0.5">
                                {ip}
                              </span>
                            ))}
                            {ifc.ipv4.length === 0 && <span className="text-slate-500">-</span>}
                          </div>
                        </div>
                      ))}
                    </div>
                    {overview.routes.length > 0 && (
                      <div className="mt-3 border-t border-slate-800 pt-3">
                        <div className="mb-1.5 text-[11px] font-medium text-slate-400">{L('路由表', 'Routing Table')}</div>
                        <div className="max-h-36 space-y-1 overflow-y-auto font-mono text-[11px] text-slate-300">
                          {overview.routes.map((rt, i) => (
                            <div key={i} className="flex items-center justify-between rounded bg-slate-900/50 px-2.5 py-1">
                              <span>{rt.destination}</span>
                              <span className="text-slate-400">
                                {rt.gateway ? `via ${rt.gateway} ` : ''}
                                {rt.device ? `dev ${rt.device}` : ''}
                              </span>
                            </div>
                          ))}
                        </div>
                      </div>
                    )}
                  </div>

                  {/* Top Connected Peers with One-Click Ban */}
                  <div className="rounded-xl border border-slate-800 bg-[#101725] p-4">
                    <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
                      <h3 className="flex items-center gap-2 text-xs font-semibold text-white">
                        <Globe className="h-4 w-4 text-cyan-400" />
                        {L('活跃远端连接 Top 来源 IP', 'Active Remote Connection Peers')} (
                        {peerFilter
                          ? `${filteredTopPeers.length}/${overview.topPeers.length}`
                          : overview.topPeers.length}
                        )
                      </h3>
                      <TableFilterInput
                        value={peerFilter}
                        onChange={setPeerFilter}
                        placeholder={L('过滤来源 IP / 访问端口...', 'Filter remote IP or port...')}
                      />
                    </div>
                    {filteredTopPeers.length === 0 ? (
                      <div className="py-8 text-center text-xs text-slate-500">
                        {peerFilter
                          ? L('没有匹配的来源 IP', 'No matching remote peers')
                          : L('当前无外部活跃连接', 'No active external peer connections')}
                      </div>
                    ) : (
                      <div className="max-h-[360px] space-y-1.5 overflow-y-auto pr-1">
                        {filteredTopPeers.map((peer) => (
                          <div
                            key={peer.remoteIp}
                            className="flex items-center justify-between rounded-lg border border-slate-800/80 bg-slate-900/60 px-3 py-2 text-xs"
                          >
                            <div>
                              <span className="font-mono font-semibold text-slate-100">{peer.remoteIp}</span>
                              <span className="ml-2 text-[11px] text-slate-400">
                                {peer.count} {L('连接', 'conns')} · {L('访问端口', 'ports')}:{' '}
                                {peer.ports.slice(0, 6).join(', ')}
                              </span>
                            </div>
                            {canEdit && (
                              <button
                                disabled={busy}
                                onClick={async () => {
                                  const ok = await confirmDialog({
                                    title: L('封禁远端 IP', 'Ban Remote IP'),
                                    message: L(
                                      `确定要封禁来源 IP ${peer.remoteIp} 吗？（同时拦截宿主机与 Docker 容器）`,
                                      `Ban remote IP ${peer.remoteIp} across host & Docker?`
                                    ),
                                    confirmText: L('确认封禁', 'Ban IP'),
                                    danger: true,
                                  });
                                  if (ok) {
                                    void applyFirewall(
                                      {
                                        plane: 'quick_ban',
                                        action: 'ban_ip',
                                        source: peer.remoteIp,
                                        permanent: true,
                                      },
                                      L(`已封禁 ${peer.remoteIp}`, `Banned ${peer.remoteIp}`)
                                    );
                                  }
                                }}
                                className="flex items-center gap-1 rounded-md border border-rose-500/40 bg-rose-500/15 px-2 py-1 text-[11px] text-rose-300 hover:bg-rose-500/25 disabled:opacity-50"
                              >
                                <Ban className="h-3 w-3" />
                                {L('封禁 IP', 'Ban IP')}
                              </button>
                            )}
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                </div>
              </div>
            )}

            {/* TAB 2: VISUAL FIREWALL RULES EDITOR */}
            {tab === 'rules' && fw && (
              <div className="space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-1.5 rounded-lg border border-slate-800 bg-slate-900 p-1 text-xs">
                    <button
                      onClick={() => setRulesSubTab('firewalld')}
                      className={`rounded-md px-3 py-1 font-medium transition ${
                        rulesSubTab === 'firewalld' ? 'bg-cyan-500/20 text-cyan-300' : 'text-slate-400 hover:text-slate-200'
                      }`}
                    >
                      firewalld {fw.firewalldActive ? '●' : '(off)'}
                    </button>
                    <button
                      onClick={() => setRulesSubTab('nftables')}
                      className={`rounded-md px-3 py-1 font-medium transition ${
                        rulesSubTab === 'nftables' ? 'bg-cyan-500/20 text-cyan-300' : 'text-slate-400 hover:text-slate-200'
                      }`}
                    >
                      nftables ({nftTables.length} {L('表', 'tables')})
                    </button>
                    <button
                      onClick={() => setRulesSubTab('iptables')}
                      className={`rounded-md px-3 py-1 font-medium transition ${
                        rulesSubTab === 'iptables' ? 'bg-cyan-500/20 text-cyan-300' : 'text-slate-400 hover:text-slate-200'
                      }`}
                    >
                      iptables ({editableIptChains.length}
                      {managedIptChains.length > 0 ? `+${managedIptChains.length}` : ''} {L('链', 'chains')})
                    </button>
                    <button
                      onClick={() => setRulesSubTab('raw')}
                      className={`rounded-md px-3 py-1 font-medium transition ${
                        rulesSubTab === 'raw' ? 'bg-cyan-500/20 text-cyan-300' : 'text-slate-400 hover:text-slate-200'
                      }`}
                    >
                      {L('原始配置文本', 'Raw Output')}
                    </button>
                  </div>
                </div>

                {/* FIREWALLD EDITOR */}
                {rulesSubTab === 'firewalld' && (
                  <>
                    {!fw.firewalldActive ? (
                      <div className="rounded-xl border border-slate-800 bg-[#101725] p-8 text-center text-xs text-slate-400">
                        {L(
                          '当前主机未启用 firewalld 服务，请切换至 iptables 标签查看和管理规则。',
                          'firewalld is not active on this host. Switch to the iptables tab to inspect and manage rules.'
                        )}
                      </div>
                    ) : (
                      <div className="space-y-4">
                        {/* Zone Selector Bar */}
                        <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-800 bg-[#101725] p-3.5">
                          <div className="flex flex-wrap items-center gap-1.5">
                            {fw.zones.map((z) => (
                              <button
                                key={z.name}
                                onClick={() => setSelectedZone(z.name)}
                                className={`flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-xs font-medium transition ${
                                  currentZone?.name === z.name
                                    ? 'border-cyan-500/50 bg-cyan-500/15 text-cyan-200'
                                    : 'border-slate-800 bg-slate-900 text-slate-400 hover:text-slate-200'
                                }`}
                              >
                                {z.name}
                                {z.default && (
                                  <span className="rounded bg-emerald-500/20 px-1 text-[10px] text-emerald-300">
                                    default
                                  </span>
                                )}
                                {z.active && !z.default && (
                                  <span className="rounded bg-cyan-500/20 px-1 text-[10px] text-cyan-300">
                                    active
                                  </span>
                                )}
                                {z.permanentDiff && (
                                  <span
                                    title={L('运行时与永久配置有差异', 'Runtime differs from permanent')}
                                    className="h-2 w-2 rounded-full bg-amber-400"
                                  />
                                )}
                              </button>
                            ))}
                          </div>

                          {canEdit && currentZone && (
                            <div className="flex items-center gap-2">
                              <label className="flex items-center gap-1.5 text-[11px] text-slate-300">
                                <input
                                  type="checkbox"
                                  checked={fwdPermanent}
                                  onChange={(e) => setFwdPermanent(e.target.checked)}
                                  className="rounded border-slate-600 bg-slate-900"
                                />
                                {L('同时写入永久配置 (--permanent)', 'Persist (--permanent)')}
                              </label>
                              <button
                                disabled={busy}
                                onClick={() =>
                                  void applyFirewall(
                                    { plane: 'firewalld', action: 'runtime_to_permanent', zone: currentZone.name },
                                    L('已将运行时规则持久化', 'Persisted runtime rules to permanent'),
                                    false
                                  )
                                }
                                className="flex items-center gap-1 rounded-lg border border-emerald-500/40 bg-emerald-500/15 px-2.5 py-1 text-[11px] text-emerald-300 hover:bg-emerald-500/25"
                              >
                                <Save className="h-3 w-3" />
                                {L('持久化当前配置', 'Save Permanent')}
                              </button>
                            </div>
                          )}
                        </div>

                        {currentZone && (
                          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
                            {/* Ports Card */}
                            <div className="rounded-xl border border-slate-800 bg-[#101725] p-4">
                              <h3 className="mb-3 text-xs font-semibold text-white">
                                {L('放行端口 (Ports)', 'Allowed Ports')} ({currentZone.ports.length})
                              </h3>
                              <div className="mb-3 flex flex-wrap gap-1.5">
                                {currentZone.ports.map((p) => {
                                  const [portNum, proto] = p.split('/');
                                  return (
                                    <span
                                      key={p}
                                      className="inline-flex items-center gap-1.5 rounded-md border border-cyan-500/30 bg-cyan-500/10 px-2.5 py-1 font-mono text-xs text-cyan-200"
                                    >
                                      {p}
                                      {canEdit && (
                                        <button
                                          disabled={busy}
                                          onClick={() =>
                                            void applyFirewall(
                                              {
                                                plane: 'firewalld',
                                                action: 'remove_port',
                                                zone: currentZone.name,
                                                port: portNum,
                                                protocol: proto || 'tcp',
                                                permanent: fwdPermanent,
                                              },
                                              L(`已移除端口 ${p}`, `Removed port ${p}`)
                                            )
                                          }
                                          className="text-cyan-400 hover:text-rose-300"
                                        >
                                          ×
                                        </button>
                                      )}
                                    </span>
                                  );
                                })}
                                {currentZone.ports.length === 0 && (
                                  <span className="text-xs text-slate-500">{L('暂无放行端口', 'No explicit ports')}</span>
                                )}
                              </div>
                              {canEdit && (
                                <div className="flex gap-2">
                                  <input
                                    value={fwdPort}
                                    onChange={(e) => setFwdPort(e.target.value)}
                                    placeholder={L('端口或范围 如 8080 或 8000-8010', 'Port e.g. 8080 or 8000-8010')}
                                    className="flex-1 rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-white focus:border-cyan-500 focus:outline-none"
                                  />
                                  <select
                                    value={fwdProto}
                                    onChange={(e) => setFwdProto(e.target.value)}
                                    className="rounded-lg border border-slate-700 bg-slate-900 px-2 py-1.5 text-xs text-white"
                                  >
                                    <option value="tcp">tcp</option>
                                    <option value="udp">udp</option>
                                  </select>
                                  <button
                                    disabled={busy || !fwdPort.trim()}
                                    onClick={() => {
                                      const p = fwdPort.trim();
                                      setFwdPort('');
                                      void applyFirewall(
                                        {
                                          plane: 'firewalld',
                                          action: 'add_port',
                                          zone: currentZone.name,
                                          port: p,
                                          protocol: fwdProto,
                                          permanent: fwdPermanent,
                                        },
                                        L(`已放行 ${p}/${fwdProto}`, `Added port ${p}/${fwdProto}`)
                                      );
                                    }}
                                    className="flex items-center gap-1 rounded-lg bg-cyan-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-cyan-500 disabled:opacity-50"
                                  >
                                    <Plus className="h-3.5 w-3.5" />
                                    {L('放行', 'Add')}
                                  </button>
                                </div>
                              )}
                            </div>

                            {/* Services & Masquerade Card */}
                            <div className="rounded-xl border border-slate-800 bg-[#101725] p-4">
                              <div className="mb-3 flex items-center justify-between">
                                <h3 className="text-xs font-semibold text-white">
                                  {L('放行服务 (Services)', 'Allowed Services')} ({currentZone.services.length})
                                </h3>
                                {canEdit && (
                                  <button
                                    disabled={busy}
                                    onClick={() =>
                                      void applyFirewall(
                                        {
                                          plane: 'firewalld',
                                          action: 'set_masquerade',
                                          zone: currentZone.name,
                                          masquerade: !currentZone.masquerade,
                                          permanent: fwdPermanent,
                                        },
                                        L('已更新 Masquerade 状态', 'Updated masquerade')
                                      )
                                    }
                                    className={`rounded-md px-2 py-0.5 text-[11px] font-medium ${
                                      currentZone.masquerade
                                        ? 'bg-emerald-500/20 text-emerald-300'
                                        : 'bg-slate-800 text-slate-400'
                                    }`}
                                  >
                                    Masquerade: {currentZone.masquerade ? 'ON' : 'OFF'}
                                  </button>
                                )}
                              </div>
                              <div className="mb-3 flex flex-wrap gap-1.5">
                                {currentZone.services.map((svc) => (
                                  <span
                                    key={svc}
                                    className="inline-flex items-center gap-1.5 rounded-md border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-1 text-xs text-emerald-200"
                                  >
                                    {svc}
                                    {canEdit && (
                                      <button
                                        disabled={busy}
                                        onClick={() =>
                                          void applyFirewall(
                                            {
                                              plane: 'firewalld',
                                              action: 'remove_service',
                                              zone: currentZone.name,
                                              service: svc,
                                              permanent: fwdPermanent,
                                            },
                                            L(`已移除服务 ${svc}`, `Removed service ${svc}`)
                                          )
                                        }
                                        className="text-emerald-400 hover:text-rose-300"
                                      >
                                        ×
                                      </button>
                                    )}
                                  </span>
                                ))}
                              </div>
                              {canEdit && (
                                <div className="flex gap-2">
                                  <input
                                    value={fwdService}
                                    onChange={(e) => setFwdService(e.target.value)}
                                    placeholder={L('服务名 如 http, https, ssh, cockpit', 'Service e.g. http, https, ssh')}
                                    className="flex-1 rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-white focus:border-cyan-500 focus:outline-none"
                                  />
                                  <button
                                    disabled={busy || !fwdService.trim()}
                                    onClick={() => {
                                      const s = fwdService.trim();
                                      setFwdService('');
                                      void applyFirewall(
                                        {
                                          plane: 'firewalld',
                                          action: 'add_service',
                                          zone: currentZone.name,
                                          service: s,
                                          permanent: fwdPermanent,
                                        },
                                        L(`已放行服务 ${s}`, `Added service ${s}`)
                                      );
                                    }}
                                    className="flex items-center gap-1 rounded-lg bg-cyan-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-cyan-500 disabled:opacity-50"
                                  >
                                    <Plus className="h-3.5 w-3.5" />
                                    {L('添加', 'Add')}
                                  </button>
                                </div>
                              )}
                            </div>

                            {/* Rich Rules Card */}
                            <div className="rounded-xl border border-slate-800 bg-[#101725] p-4 lg:col-span-2">
                              <h3 className="mb-3 text-xs font-semibold text-white">
                                {L('富规则 (Rich Rules — 精细源 IP / 端口 / 放行或拦截)', 'Rich Rules (Source CIDR / Port / Action)')} (
                                {currentZone.richRules.length})
                              </h3>
                              <div className="mb-3 space-y-1.5">
                                {currentZone.richRules.map((rr, i) => (
                                  <div
                                    key={i}
                                    className="flex items-center justify-between rounded-lg border border-slate-800 bg-slate-900/70 px-3 py-2 font-mono text-[11px] text-slate-200"
                                  >
                                    <span className="break-all">{rr}</span>
                                    {canEdit && (
                                      <button
                                        disabled={busy}
                                        onClick={() =>
                                          void applyFirewall(
                                            {
                                              plane: 'firewalld',
                                              action: 'remove_rich_rule',
                                              zone: currentZone.name,
                                              richRule: rr,
                                              permanent: fwdPermanent,
                                            },
                                            L('已删除富规则', 'Removed rich rule')
                                          )
                                        }
                                        className="ml-3 shrink-0 text-slate-400 hover:text-rose-400"
                                      >
                                        <Trash2 className="h-3.5 w-3.5" />
                                      </button>
                                    )}
                                  </div>
                                ))}
                                {currentZone.richRules.length === 0 && (
                                  <div className="text-xs text-slate-500">{L('暂无富规则', 'No rich rules')}</div>
                                )}
                              </div>
                              {canEdit && (
                                <div className="grid grid-cols-1 gap-2 sm:grid-cols-5">
                                  <input
                                    value={fwdRichSrc}
                                    onChange={(e) => setFwdRichSrc(e.target.value)}
                                    placeholder={L('来源 IP/CIDR (可选)', 'Source IP/CIDR')}
                                    className="rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-white"
                                  />
                                  <input
                                    value={fwdRichPort}
                                    onChange={(e) => setFwdRichPort(e.target.value)}
                                    placeholder={L('端口 (可选)', 'Port (opt)')}
                                    className="rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-white"
                                  />
                                  <select
                                    value={fwdRichProto}
                                    onChange={(e) => setFwdRichProto(e.target.value)}
                                    className="rounded-lg border border-slate-700 bg-slate-900 px-2 py-1.5 text-xs text-white"
                                  >
                                    <option value="tcp">tcp</option>
                                    <option value="udp">udp</option>
                                  </select>
                                  <select
                                    value={fwdRichAction}
                                    onChange={(e) => setFwdRichAction(e.target.value)}
                                    className="rounded-lg border border-slate-700 bg-slate-900 px-2 py-1.5 text-xs text-white"
                                  >
                                    <option value="accept">ACCEPT</option>
                                    <option value="drop">DROP</option>
                                    <option value="reject">REJECT</option>
                                  </select>
                                  <button
                                    disabled={busy || (!fwdRichSrc.trim() && !fwdRichPort.trim())}
                                    onClick={() => {
                                      void applyFirewall(
                                        {
                                          plane: 'firewalld',
                                          action: 'add_rich_rule',
                                          zone: currentZone.name,
                                          source: fwdRichSrc.trim(),
                                          port: fwdRichPort.trim(),
                                          protocol: fwdRichProto,
                                          target: fwdRichAction,
                                          permanent: fwdPermanent,
                                        },
                                        L('已添加富规则', 'Added rich rule')
                                      );
                                      setFwdRichSrc('');
                                      setFwdRichPort('');
                                    }}
                                    className="flex items-center justify-center gap-1 rounded-lg bg-cyan-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-cyan-500 disabled:opacity-50"
                                  >
                                    <Plus className="h-3.5 w-3.5" />
                                    {L('添加富规则', 'Add Rich Rule')}
                                  </button>
                                </div>
                              )}
                            </div>

                            {/* Sources Card */}
                            <div className="rounded-xl border border-slate-800 bg-[#101725] p-4 lg:col-span-2">
                              <div className="mb-2 flex items-center justify-between">
                                <h3 className="text-xs font-semibold text-white">
                                  {L('绑定网段 (Sources) 与接口 (Interfaces)', 'Zone Sources & Interfaces')}
                                </h3>
                                <span className="font-mono text-[11px] text-slate-400">
                                  Interfaces: {currentZone.interfaces.join(', ') || '-'}
                                </span>
                              </div>
                              <div className="mb-3 flex flex-wrap gap-1.5">
                                {currentZone.sources.map((src) => (
                                  <span
                                    key={src}
                                    className="inline-flex items-center gap-1.5 rounded-md border border-indigo-500/30 bg-indigo-500/10 px-2.5 py-1 font-mono text-xs text-indigo-200"
                                  >
                                    {src}
                                    {canEdit && (
                                      <button
                                        disabled={busy}
                                        onClick={() =>
                                          void applyFirewall(
                                            {
                                              plane: 'firewalld',
                                              action: 'remove_source',
                                              zone: currentZone.name,
                                              source: src,
                                              permanent: fwdPermanent,
                                            },
                                            L(`已移除来源 ${src}`, `Removed source ${src}`)
                                          )
                                        }
                                        className="text-indigo-400 hover:text-rose-300"
                                      >
                                        ×
                                      </button>
                                    )}
                                  </span>
                                ))}
                                {currentZone.sources.length === 0 && (
                                  <span className="text-xs text-slate-500">{L('暂无绑定网段', 'No sources')}</span>
                                )}
                              </div>
                              {canEdit && (
                                <div className="flex max-w-md gap-2">
                                  <input
                                    value={fwdSource}
                                    onChange={(e) => setFwdSource(e.target.value)}
                                    placeholder={L('来源 IP 或 CIDR，如 10.0.0.0/8', 'Source IP or CIDR e.g. 10.0.0.0/8')}
                                    className="flex-1 rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-white"
                                  />
                                  <button
                                    disabled={busy || !fwdSource.trim()}
                                    onClick={() => {
                                      const s = fwdSource.trim();
                                      setFwdSource('');
                                      void applyFirewall(
                                        {
                                          plane: 'firewalld',
                                          action: 'add_source',
                                          zone: currentZone.name,
                                          source: s,
                                          permanent: fwdPermanent,
                                        },
                                        L(`已绑定来源 ${s}`, `Added source ${s}`)
                                      );
                                    }}
                                    className="rounded-lg bg-cyan-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-cyan-500 disabled:opacity-50"
                                  >
                                    {L('添加', 'Add')}
                                  </button>
                                </div>
                              )}
                            </div>
                          </div>
                        )}
                      </div>
                    )}
                  </>
                )}

                {/* NFTABLES EDITOR */}
                {rulesSubTab === 'nftables' && (
                  <div className="space-y-4">
                    {!fw.nftablesAvailable ? (
                      <div className="rounded-xl border border-slate-800 bg-[#101725] p-8 text-center text-xs text-slate-400">
                        {L(
                          '当前主机未安装 nftables (nft) 工具，请切换至 firewalld 或 iptables 标签管理规则。',
                          'nftables (nft) is not installed on this host. Use the firewalld or iptables tab instead.'
                        )}
                      </div>
                    ) : (
                      <>
                        {/* Table & Chain Selector Bar */}
                        <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-slate-800 bg-[#101725] p-3.5">
                          <div className="flex flex-wrap items-center gap-2">
                            <select
                              value={currentNftTable ? `${currentNftTable.family}/${currentNftTable.name}` : ''}
                              onChange={(e) => {
                                setNftTableKey(e.target.value);
                                setNftChainName('');
                                setShowAddNft(false);
                              }}
                              className="rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs font-semibold text-teal-300"
                            >
                              {nftTables.length === 0 && (
                                <option value="">{L('(尚无 nftables 表)', '(No nftables tables)')}</option>
                              )}
                              {nftTables.map((t) => (
                                <option key={`${t.family}/${t.name}`} value={`${t.family}/${t.name}`}>
                                  {t.family} {t.name}
                                  {t.managedBy ? ` [${t.managedBy}]` : ''} ({t.chains.length})
                                </option>
                              ))}
                            </select>

                            {currentNftTable && (
                              <div className="flex flex-wrap gap-1.5">
                                {currentNftTable.chains.map((ch) => (
                                  <button
                                    key={ch.name}
                                    onClick={() => setNftChainName(ch.name)}
                                    className={`flex items-center gap-1 rounded-lg border px-2.5 py-1 font-mono text-xs transition ${
                                      currentNftChain?.name === ch.name
                                        ? 'border-teal-500/50 bg-teal-500/15 text-teal-200'
                                        : 'border-slate-800 bg-slate-900 text-slate-400 hover:text-slate-200'
                                    }`}
                                  >
                                    {currentNftTable.managedBy && <Lock className="h-3 w-3 text-slate-500" />}
                                    {ch.name}
                                    <span className="text-[10px] text-slate-500">({ch.rules.length})</span>
                                  </button>
                                ))}
                              </div>
                            )}
                          </div>

                          <div className="flex flex-wrap items-center gap-2">
                            {fw.nftablesPersistEnabled && fw.nftablesPersistMode !== 'webops' ? (
                              <span
                                title={L(
                                  '检测到宿主机已启用系统持久化配置，WebOps 不做额外介入以避免覆盖已有配置',
                                  'Host already has native persistence enabled; WebOps will not overwrite existing config'
                                )}
                                className="flex items-center gap-1 rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-1.5 text-xs text-emerald-300"
                              >
                                <CheckCircle2 className="h-3.5 w-3.5" />
                                {L(
                                  `系统已持久化 (${fw.nftablesPersistMode || 'nftables.service'})`,
                                  `System Persisted (${fw.nftablesPersistMode || 'nftables.service'})`
                                )}
                              </span>
                            ) : (
                              canEdit &&
                              (fw.nftablesPersistMode === 'webops' || nftTables.length > 0) && (() => {
                                const nftPersistOn = fw.nftablesPersistMode === 'webops';
                                return (
                                  <button
                                    type="button"
                                    role="switch"
                                    aria-checked={nftPersistOn}
                                    disabled={busy}
                                    title={
                                      nftPersistOn
                                        ? L(
                                            '开机持久化已开启（变更规则时自动同步 /etc/nftables.conf），点击关闭（不影响当前生效规则）',
                                            'Boot persistence ON (auto-syncs /etc/nftables.conf on rule changes). Click to disable without affecting active rules.'
                                          )
                                        : L(
                                            '开启 nftables 开机持久化并写入 /etc/nftables.conf',
                                            'Enable nftables boot persistence (/etc/nftables.conf)'
                                          )
                                    }
                                    onClick={async () => {
                                      if (!nftPersistOn) {
                                        await applyFirewall(
                                          { plane: 'nftables', action: 'persist_ruleset' },
                                          L('已开启 nftables 开机持久化 (/etc/nftables.conf)', 'Enabled nftables boot persistence (/etc/nftables.conf)'),
                                          false
                                        );
                                        return;
                                      }
                                      const ok = await confirmDialog({
                                        title: L('关闭 nftables 开机持久化？', 'Disable nftables Boot Persistence?'),
                                        message: L(
                                          '将禁用 nftables.service 开机自启并移除 WebOps 写入的 /etc/nftables.conf（若有备份则自动还原）。当前正在生效的内核规则不受影响。',
                                          'This disables nftables.service on boot and removes the WebOps-managed /etc/nftables.conf (restoring any prior backup). Currently active kernel rules will NOT be affected.'
                                        ),
                                        confirmText: L('关闭持久化', 'Disable'),
                                        danger: true,
                                      });
                                      if (!ok) return;
                                      await applyFirewall(
                                        { plane: 'nftables', action: 'disable_nft_persist' },
                                        L('已关闭 nftables 开机持久化', 'Disabled nftables boot persistence'),
                                        false
                                      );
                                    }}
                                    className={`flex shrink-0 items-center gap-2 rounded-lg border px-2.5 py-1.5 text-xs font-medium transition disabled:opacity-50 ${
                                      nftPersistOn
                                        ? 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300 hover:bg-emerald-500/25'
                                        : 'border-slate-700 bg-slate-800/80 text-slate-300 hover:border-slate-600 hover:text-white'
                                    }`}
                                  >
                                    <span
                                      className={`relative inline-flex h-4 w-7 shrink-0 items-center rounded-full transition-colors ${
                                        nftPersistOn ? 'bg-emerald-500' : 'bg-slate-600'
                                      }`}
                                    >
                                      <span
                                        className={`inline-block h-3 w-3 transform rounded-full bg-white shadow transition-transform ${
                                          nftPersistOn ? 'translate-x-3.5' : 'translate-x-0.5'
                                        }`}
                                      />
                                    </span>
                                    <span>{L('开机持久化', 'Boot Persistence')}</span>
                                  </button>
                                );
                              })()
                            )}
                            {canEdit && !hasEditableNftTable && (
                              <button
                                disabled={busy}
                                onClick={() =>
                                  void applyFirewall(
                                    { plane: 'nftables', action: 'init_table' },
                                    L('已初始化 inet/webops 托管表（默认放行 + SSH 保护）', 'Initialized inet/webops table with SSH protection'),
                                    false
                                  )
                                }
                                className="flex items-center gap-1 rounded-lg border border-teal-500/40 bg-teal-500/15 px-2.5 py-1.5 text-xs font-medium text-teal-200 hover:bg-teal-500/25 disabled:opacity-50"
                              >
                                <Plus className="h-3.5 w-3.5" />
                                {L('初始化 inet/webops 表', 'Init inet/webops Table')}
                              </button>
                            )}
                            {canEdit && currentNftTable && !currentNftTable.managedBy && currentNftChain && (
                              <button
                                onClick={() => setShowAddNft((v) => !v)}
                                className="flex items-center gap-1 rounded-lg bg-cyan-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-cyan-500"
                              >
                                <Plus className="h-3.5 w-3.5" />
                                {L('新增规则', 'Add Rule')}
                              </button>
                            )}
                          </div>
                        </div>

                        {/* Add nftables Rule Form */}
                        {showAddNft && canEdit && currentNftTable && !currentNftTable.managedBy && currentNftChain && (
                          <div className="rounded-xl border border-teal-500/30 bg-[#0e1c24] p-4">
                            <div className="mb-3 text-xs font-semibold text-teal-300">
                              {L(
                                `向 nftables ${currentNftTable.family} ${currentNftTable.name}/${currentNftChain.name} 添加规则`,
                                `Add rule to nftables ${currentNftTable.family} ${currentNftTable.name}/${currentNftChain.name}`
                              )}
                            </div>
                            <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4">
                              <select
                                value={nftForm.position}
                                onChange={(e) => setNftForm({ ...nftForm, position: e.target.value })}
                                className="rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-white"
                              >
                                <option value="0">{L('追加到末尾 (add)', 'Append (add)')}</option>
                                <option value="1">{L('插入到顶部 (insert)', 'Insert Top (insert)')}</option>
                              </select>
                              <select
                                value={nftForm.target}
                                onChange={(e) => setNftForm({ ...nftForm, target: e.target.value })}
                                className="rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-white"
                              >
                                <option value="accept">accept</option>
                                <option value="drop">drop</option>
                                <option value="reject">reject</option>
                              </select>
                              <select
                                value={nftForm.protocol}
                                onChange={(e) => setNftForm({ ...nftForm, protocol: e.target.value })}
                                className="rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-white"
                              >
                                <option value="tcp">tcp</option>
                                <option value="udp">udp</option>
                                <option value="icmp">icmp</option>
                                <option value="all">all</option>
                              </select>
                              <input
                                value={nftForm.port}
                                onChange={(e) => setNftForm({ ...nftForm, port: e.target.value })}
                                placeholder={L('端口/多端口 如 80,443 或 8000-8010', 'Ports e.g. 80,443 or 8000-8010')}
                                className="rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-white"
                              />
                              <input
                                value={nftForm.source}
                                onChange={(e) => setNftForm({ ...nftForm, source: e.target.value })}
                                placeholder={L('源 IP/CIDR (支持 IPv4/IPv6)', 'Source IP/CIDR (v4/v6)')}
                                className="rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-white"
                              />
                              <input
                                value={nftForm.inIface}
                                onChange={(e) => setNftForm({ ...nftForm, inIface: e.target.value })}
                                placeholder={L('入站网卡 如 eth0', 'In iface e.g. eth0')}
                                className="rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-white"
                              />
                              <input
                                value={nftForm.comment}
                                onChange={(e) => setNftForm({ ...nftForm, comment: e.target.value })}
                                placeholder={L('备注 comment', 'Comment')}
                                className="rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-white"
                              />
                              <button
                                disabled={busy}
                                onClick={() => {
                                  void applyFirewall(
                                    {
                                      plane: 'nftables',
                                      action: 'add_rule',
                                      family: currentNftTable.family,
                                      table: currentNftTable.name,
                                      chain: currentNftChain.name,
                                      position: parseInt(nftForm.position, 10) || 0,
                                      protocol: nftForm.protocol,
                                      source: nftForm.source.trim(),
                                      port: nftForm.port.trim(),
                                      inIface: nftForm.inIface.trim(),
                                      target: nftForm.target,
                                      comment: nftForm.comment.trim(),
                                    },
                                    L('已添加 nftables 规则', 'Added nftables rule')
                                  );
                                  setShowAddNft(false);
                                }}
                                className="rounded-lg bg-teal-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-teal-500 disabled:opacity-50"
                              >
                                {L('下发规则', 'Apply Rule')}
                              </button>
                            </div>
                          </div>
                        )}

                        {/* Current nftables Chain Rules Card */}
                        {currentNftTable && currentNftChain ? (
                          <div className="rounded-xl border border-slate-800 bg-[#101725]">
                            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 px-4 py-2.5 text-xs">
                              <div className="flex flex-wrap items-center gap-2 font-mono">
                                <span className="font-semibold text-white">
                                  {currentNftTable.family} {currentNftTable.name} / {currentNftChain.name}
                                </span>
                                {currentNftChain.hook && (
                                  <span className="rounded bg-slate-800 px-2 py-0.5 text-[11px] text-slate-300">
                                    type {currentNftChain.type} hook {currentNftChain.hook} prio {currentNftChain.priority}
                                  </span>
                                )}
                                {currentNftChain.policy && (
                                  <span
                                    className={`rounded px-2 py-0.5 text-[11px] ${
                                      currentNftChain.policy === 'accept'
                                        ? 'bg-emerald-500/15 text-emerald-300'
                                        : 'bg-rose-500/15 text-rose-300'
                                    }`}
                                  >
                                    policy: {currentNftChain.policy}
                                  </span>
                                )}
                                {currentNftTable.managedBy && (
                                  <span className="rounded bg-violet-500/15 px-2 py-0.5 font-sans text-[11px] text-violet-300">
                                    {L(
                                      `由 ${currentNftTable.managedBy} 自动托管（只读视图）`,
                                      `Auto-managed by ${currentNftTable.managedBy} (read-only)`
                                    )}
                                  </span>
                                )}
                              </div>
                              <div className="flex items-center gap-2">
                                <span className="text-[11px] text-slate-400">
                                  {nftFilter
                                    ? `${filteredNftRules.length} / ${currentNftChain.rules.length}`
                                    : `${currentNftChain.rules.length}`}{' '}
                                  {L('条规则', 'rules')}
                                </span>
                                <TableFilterInput
                                  value={nftFilter}
                                  onChange={setNftFilter}
                                  placeholder={L('过滤端口/源IP/动作/备注...', 'Filter port, source, action...')}
                                />
                              </div>
                            </div>

                            <div className="max-h-[420px] overflow-auto">
                              <table className="w-full text-left text-xs">
                                <thead className="sticky top-0 z-10 border-b border-slate-800 bg-[#121a2b] text-[11px] text-slate-400">
                                  <tr>
                                    <th className="px-3 py-2">Handle</th>
                                    <th className="px-3 py-2">{L('动作', 'Action')}</th>
                                    <th className="px-3 py-2">{L('协议', 'Proto')}</th>
                                    <th className="px-3 py-2">{L('来源', 'Source')}</th>
                                    <th className="px-3 py-2">{L('目标端口', 'DPort')}</th>
                                    <th className="px-3 py-2">{L('表达式 / 备注', 'Expression / Comment')}</th>
                                    <th className="px-3 py-2 text-right">{L('命中计数', 'Hits')}</th>
                                    {canEdit && !currentNftTable.managedBy && (
                                      <th className="px-3 py-2 text-right">{L('操作', 'Del')}</th>
                                    )}
                                  </tr>
                                </thead>
                                <tbody className="divide-y divide-slate-800/60 font-mono text-[11px]">
                                  {filteredNftRules.map((r, idx) => (
                                    <tr key={`${r.handle}-${idx}`} className="hover:bg-slate-800/30">
                                      <td className="px-3 py-2 text-slate-500">#{r.handle || idx + 1}</td>
                                      <td className="px-3 py-2">
                                        <span
                                          className={`rounded px-1.5 py-0.5 font-semibold ${
                                            r.action === 'accept'
                                              ? 'bg-emerald-500/15 text-emerald-300'
                                              : r.action === 'drop' || r.action === 'reject'
                                              ? 'bg-rose-500/20 text-rose-300'
                                              : 'bg-slate-800 text-teal-300'
                                          }`}
                                        >
                                          {r.action || '-'}
                                        </span>
                                      </td>
                                      <td className="px-3 py-2 text-slate-300">{r.protocol}</td>
                                      <td className="px-3 py-2 text-slate-200">{r.source}</td>
                                      <td className="px-3 py-2 text-cyan-300">{r.dport || '-'}</td>
                                      <td className="max-w-md truncate px-3 py-2 text-slate-400" title={r.rawExpr}>
                                        {r.comment ? `/* ${r.comment} */ ` : ''}
                                        {r.rawExpr}
                                      </td>
                                      <td className="px-3 py-2 text-right text-slate-400">
                                        {r.packets || r.bytes
                                          ? `${r.packets.toLocaleString()} / ${formatBytes(r.bytes)}`
                                          : '-'}
                                      </td>
                                      {canEdit && !currentNftTable.managedBy && (
                                        <td className="px-3 py-2 text-right">
                                          {r.handle > 0 && (
                                            <button
                                              disabled={busy}
                                              title={L('删除规则', 'Delete rule')}
                                              onClick={() =>
                                                void applyFirewall(
                                                  {
                                                    plane: 'nftables',
                                                    action: 'delete_rule',
                                                    family: currentNftTable.family,
                                                    table: currentNftTable.name,
                                                    chain: currentNftChain.name,
                                                    handle: r.handle,
                                                  },
                                                  L(`已删除 nft 规则 #${r.handle}`, `Deleted nft rule #${r.handle}`)
                                                )
                                              }
                                              className="rounded p-1 text-slate-400 hover:bg-rose-500/20 hover:text-rose-300"
                                            >
                                              <Trash2 className="h-3.5 w-3.5" />
                                            </button>
                                          )}
                                        </td>
                                      )}
                                    </tr>
                                  ))}
                                  {filteredNftRules.length === 0 && (
                                    <tr>
                                      <td colSpan={8} className="px-4 py-6 text-center font-sans text-slate-500">
                                        {nftFilter
                                          ? L('没有匹配的 nftables 规则', 'No matching nftables rules')
                                          : L('该链暂无规则', 'No rules in this chain')}
                                      </td>
                                    </tr>
                                  )}
                                </tbody>
                              </table>
                            </div>

                            {currentNftTable.sets.length > 0 && (
                              <div className="border-t border-slate-800 px-4 py-3">
                                <div className="mb-1.5 text-[11px] font-semibold text-slate-400">
                                  {L('表内集合 (Sets)', 'Named Sets')} ({currentNftTable.sets.length})
                                </div>
                                <div className="flex flex-wrap gap-1.5">
                                  {currentNftTable.sets.map((s) => (
                                    <span
                                      key={s.name}
                                      title={s.elements.join(', ')}
                                      className="rounded-md border border-slate-800 bg-slate-900 px-2 py-1 font-mono text-[11px] text-slate-300"
                                    >
                                      @{s.name}{' '}
                                      <span className="text-slate-500">
                                        ({s.type || 'set'} · {s.elements.length})
                                      </span>
                                    </span>
                                  ))}
                                </div>
                              </div>
                            )}
                          </div>
                        ) : (
                          <div className="rounded-xl border border-slate-800 bg-[#101725] p-8 text-center text-xs text-slate-500">
                            {L(
                              '当前内核 nftables 规则集为空。点击上方「初始化 inet/webops 表」即可安全启用原生 nftables 规则管理。',
                              'Kernel nftables ruleset is empty. Click "Init inet/webops Table" above to get started safely.'
                            )}
                          </div>
                        )}
                      </>
                    )}
                  </div>
                )}

                {/* IPTABLES EDITOR */}
                {rulesSubTab === 'iptables' && (
                  <div className="space-y-4">
                    <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-slate-800 bg-[#101725] p-3.5">
                      <div className="flex flex-wrap items-center gap-2">
                        <select
                          value={iptTable}
                          onChange={(e) => {
                            setIptTable(e.target.value);
                            setIptChain('');
                          }}
                          className="rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs font-semibold text-cyan-300"
                        >
                          <option value="filter">table: filter</option>
                          <option value="nat">table: nat</option>
                          <option value="mangle">table: mangle</option>
                        </select>
                        <div className="flex flex-wrap items-center gap-1.5">
                          {visibleIptChains.map((ch) => {
                            const managed = ch.isDockerManaged || !!ch.managedBy;
                            return (
                              <button
                                key={ch.name}
                                onClick={() => setIptChain(ch.name)}
                                className={`flex items-center gap-1 rounded-lg border px-2.5 py-1 font-mono text-xs transition ${
                                  currentChain?.name === ch.name
                                    ? 'border-cyan-500/50 bg-cyan-500/15 text-cyan-200'
                                    : managed
                                    ? 'border-slate-800/80 bg-slate-900/50 text-slate-500 hover:text-slate-300'
                                    : 'border-slate-800 bg-slate-900 text-slate-400 hover:text-slate-200'
                                }`}
                              >
                                {managed && <Lock className="h-3 w-3 text-slate-500" />}
                                {ch.name}
                                <span className="text-[10px] text-slate-500">({ch.rules.length})</span>
                              </button>
                            );
                          })}
                          {managedIptChains.length > 0 && (
                            <button
                              onClick={() => setShowManagedIptChains((v) => !v)}
                              className="rounded-lg border border-dashed border-slate-700 px-2.5 py-1 text-[11px] text-slate-400 hover:border-violet-500/50 hover:text-violet-300"
                            >
                              {showManagedIptChains
                                ? L('收起托管链', 'Hide Managed')
                                : L(`展开 Docker/K8s 托管链 (${managedIptChains.length})`, `Show Managed Chains (${managedIptChains.length})`)}
                            </button>
                          )}
                        </div>
                      </div>

                      <div className="flex flex-wrap items-center gap-2">
                        {fw.iptablesPersistEnabled && fw.iptablesPersistMode !== 'webops' ? (
                          <span
                            title={L(
                              '检测到宿主机已启用系统持久化配置，WebOps 不做额外介入以避免冲突或覆盖已有配置',
                              'Host already has system firewall persistence enabled; WebOps will not intervene or overwrite existing config'
                            )}
                            className="flex items-center gap-1 rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-1.5 text-xs text-emerald-300"
                          >
                            <CheckCircle2 className="h-3.5 w-3.5" />
                            {L(`系统已持久化 (${fw.iptablesPersistMode})`, `System Persisted (${fw.iptablesPersistMode})`)}
                          </span>
                        ) : (
                          canEdit &&
                          !fw.firewalldActive && (() => {
                            const iptPersistOn = fw.iptablesPersistMode === 'webops';
                            return (
                              <button
                                type="button"
                                role="switch"
                                aria-checked={iptPersistOn}
                                disabled={busy}
                                title={
                                  iptPersistOn
                                    ? L(
                                        '开机持久化已开启（变更规则或切换版本时自动同步，仅恢复宿主机用户策略链），点击关闭（不影响当前生效规则）',
                                        'Boot persistence ON (auto-syncs user-policy chains on edits/switches). Click to disable without affecting active rules.'
                                      )
                                    : L(
                                        '开启 WebOps 独立的 systemd 持久化服务（仅恢复宿主机用户策略链，不触碰 Docker/K8s 动态链和系统自带配置文件）',
                                        'Enable WebOps systemd persistence unit (restores user-policy chains only without touching Docker/K8s chains or OS config files)'
                                      )
                                }
                                onClick={async () => {
                                  if (!iptPersistOn) {
                                    await applyFirewall(
                                      { plane: 'iptables', action: 'install_iptables_persist' },
                                      L('已开启宿主机 iptables 开机持久化服务', 'Enabled host iptables boot persistence service'),
                                      false
                                    );
                                    return;
                                  }
                                  const ok = await confirmDialog({
                                    title: L('关闭宿主机 iptables 开机持久化？', 'Disable Host iptables Boot Persistence?'),
                                    message: L(
                                      '将停用并删除 webops-iptables-firewall.service 及 /etc/webops/iptables-user.sh。当前正在生效的内核防火墙规则不受影响。',
                                      'This disables and removes webops-iptables-firewall.service and /etc/webops/iptables-user.sh. Currently active kernel rules will NOT be affected.'
                                    ),
                                    confirmText: L('关闭持久化', 'Disable'),
                                    danger: true,
                                  });
                                  if (!ok) return;
                                  await applyFirewall(
                                    { plane: 'iptables', action: 'disable_iptables_persist' },
                                    L('已关闭宿主机 iptables 开机持久化', 'Disabled host iptables boot persistence'),
                                    false
                                  );
                                }}
                                className={`flex shrink-0 items-center gap-2 rounded-lg border px-2.5 py-1.5 text-xs font-medium transition disabled:opacity-50 ${
                                  iptPersistOn
                                    ? 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300 hover:bg-emerald-500/25'
                                    : 'border-slate-700 bg-slate-800/80 text-slate-300 hover:border-slate-600 hover:text-white'
                                }`}
                              >
                                <span
                                  className={`relative inline-flex h-4 w-7 shrink-0 items-center rounded-full transition-colors ${
                                    iptPersistOn ? 'bg-emerald-500' : 'bg-slate-600'
                                  }`}
                                >
                                  <span
                                    className={`inline-block h-3 w-3 transform rounded-full bg-white shadow transition-transform ${
                                      iptPersistOn ? 'translate-x-3.5' : 'translate-x-0.5'
                                    }`}
                                  />
                                </span>
                                <span>{L('开机持久化', 'Boot Persistence')}</span>
                              </button>
                            );
                          })()
                        )}
                        {canEdit && currentChain && !isCurrentChainManaged && (
                          <>
                            <button
                              disabled={busy}
                              onClick={() =>
                                void applyFirewall(
                                  { plane: 'iptables', action: 'zero_counters', table: currentChain.table, chain: currentChain.name },
                                  L('计数器已清零', 'Counters reset'),
                                  false
                                )
                              }
                              className="rounded-lg border border-slate-700 bg-slate-800 px-2.5 py-1.5 text-xs text-slate-300 hover:border-cyan-500/40"
                            >
                              {L('清零计数', 'Zero Counters')}
                            </button>
                            <button
                              onClick={() => setShowAddIpt((v) => !v)}
                              className="flex items-center gap-1 rounded-lg bg-cyan-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-cyan-500"
                            >
                              <Plus className="h-3.5 w-3.5" />
                              {L('新增规则', 'Add Rule')}
                            </button>
                          </>
                        )}
                      </div>
                    </div>

                    {showAddIpt && canEdit && currentChain && !isCurrentChainManaged && (
                      <div className="rounded-xl border border-cyan-500/30 bg-[#101a2b] p-4">
                        <div className="mb-3 text-xs font-semibold text-cyan-300">
                          {L(`向 ${currentChain.table}/${currentChain.name} 插入规则`, `Insert rule into ${currentChain.table}/${currentChain.name}`)}
                        </div>
                        <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4">
                          <input
                            value={iptForm.position}
                            onChange={(e) => setIptForm({ ...iptForm, position: e.target.value })}
                            placeholder={L('位置 (1=顶部, 0=末尾)', 'Pos (1=top, 0=append)')}
                            className="rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-white"
                          />
                          <select
                            value={iptForm.target}
                            onChange={(e) => setIptForm({ ...iptForm, target: e.target.value })}
                            className="rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-white"
                          >
                            <option value="ACCEPT">ACCEPT</option>
                            <option value="DROP">DROP</option>
                            <option value="REJECT">REJECT</option>
                          </select>
                          <select
                            value={iptForm.protocol}
                            onChange={(e) => setIptForm({ ...iptForm, protocol: e.target.value })}
                            className="rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-white"
                          >
                            <option value="tcp">tcp</option>
                            <option value="udp">udp</option>
                            <option value="icmp">icmp</option>
                            <option value="all">all</option>
                          </select>
                          <input
                            value={iptForm.port}
                            onChange={(e) => setIptForm({ ...iptForm, port: e.target.value })}
                            placeholder={L('目标端口 如 8080', 'DPort e.g. 8080')}
                            className="rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-white"
                          />
                          <input
                            value={iptForm.source}
                            onChange={(e) => setIptForm({ ...iptForm, source: e.target.value })}
                            placeholder={L('源 IP/CIDR (留空=任意)', 'Source IP/CIDR')}
                            className="rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-white"
                          />
                          <input
                            value={iptForm.inIface}
                            onChange={(e) => setIptForm({ ...iptForm, inIface: e.target.value })}
                            placeholder={L('入站网卡 如 eth0', 'In iface e.g. eth0')}
                            className="rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-white"
                          />
                          <input
                            value={iptForm.comment}
                            onChange={(e) => setIptForm({ ...iptForm, comment: e.target.value })}
                            placeholder={L('备注 comment', 'Comment')}
                            className="rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-white"
                          />
                          <button
                            disabled={busy}
                            onClick={() => {
                              void applyFirewall(
                                {
                                  plane: 'iptables',
                                  action: 'add_rule',
                                  table: currentChain.table,
                                  chain: currentChain.name,
                                  position: parseInt(iptForm.position, 10) || 0,
                                  protocol: iptForm.protocol,
                                  source: iptForm.source.trim(),
                                  dest: iptForm.dest.trim(),
                                  port: iptForm.port.trim(),
                                  inIface: iptForm.inIface.trim(),
                                  target: iptForm.target,
                                  comment: iptForm.comment.trim(),
                                },
                                L('已添加 iptables 规则', 'Added iptables rule')
                              );
                              setShowAddIpt(false);
                            }}
                            className="rounded-lg bg-cyan-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-cyan-500 disabled:opacity-50"
                          >
                            {L('下发规则', 'Apply Rule')}
                          </button>
                        </div>
                      </div>
                    )}

                    {currentChain && (
                      <div className="rounded-xl border border-slate-800 bg-[#101725]">
                        <div className="flex items-center justify-between border-b border-slate-800 px-4 py-2.5 text-xs">
                          <div className="flex items-center gap-2 font-mono">
                            <span className="font-semibold text-white">
                              {currentChain.table} / {currentChain.name}
                            </span>
                            {currentChain.policy && currentChain.policy !== '-' && (
                              <span
                                className={`rounded px-2 py-0.5 text-[11px] ${
                                  currentChain.policy === 'ACCEPT'
                                    ? 'bg-emerald-500/15 text-emerald-300'
                                    : 'bg-rose-500/15 text-rose-300'
                                }`}
                              >
                                Policy: {currentChain.policy}
                              </span>
                            )}
                            {isCurrentChainManaged && (
                              <span className="rounded bg-violet-500/15 px-2 py-0.5 font-sans text-[11px] text-violet-300">
                                {currentChain.managedBy === 'k8s' || currentChain.managedBy === 'cni'
                                  ? L('K8s / CNI 自动托管（只读保护，防误改）', 'K8s / CNI auto-managed (read-only protected)')
                                  : L('Docker 自动维护（只读，请使用 DOCKER-USER）', 'Docker auto-managed (read-only, use DOCKER-USER)')}
                              </span>
                            )}
                          </div>
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="font-mono text-[11px] text-slate-400">
                              {iptFilter
                                ? `${filteredIptRules.length}/${currentChain.rules.length} · `
                                : ''}
                              {currentChain.packets.toLocaleString()} pkts · {formatBytes(currentChain.bytes)}
                            </span>
                            <TableFilterInput
                              value={iptFilter}
                              onChange={setIptFilter}
                              placeholder={L('过滤端口/源IP/动作/备注...', 'Filter port, source, target...')}
                            />
                          </div>
                        </div>
                        <div className="max-h-[420px] overflow-auto">
                          <table className="w-full text-left text-xs">
                            <thead className="sticky top-0 z-10 border-b border-slate-800 bg-[#121a2b] text-[11px] text-slate-400">
                              <tr>
                                <th className="px-3 py-2">#</th>
                                <th className="px-3 py-2">{L('动作', 'Target')}</th>
                                <th className="px-3 py-2">{L('协议', 'Proto')}</th>
                                <th className="px-3 py-2">{L('来源', 'Source')}</th>
                                <th className="px-3 py-2">{L('目标/端口', 'Dest / Port')}</th>
                                <th className="px-3 py-2">{L('网卡/状态/备注', 'Iface / State / Comment')}</th>
                                <th className="px-3 py-2 text-right">{L('命中计数', 'Hits')}</th>
                                {canEdit && !isCurrentChainManaged && (
                                  <th className="px-3 py-2 text-right">{L('操作', 'Actions')}</th>
                                )}
                              </tr>
                            </thead>
                            <tbody className="divide-y divide-slate-800/60 font-mono text-[11px]">
                              {filteredIptRules.map((r) => (
                                <tr key={r.index} className="hover:bg-slate-800/30">
                                  <td className="px-3 py-2 text-slate-500">{r.index}</td>
                                  <td className="px-3 py-2">
                                    <span
                                      className={`rounded px-1.5 py-0.5 font-semibold ${
                                        r.target === 'ACCEPT'
                                          ? 'bg-emerald-500/15 text-emerald-300'
                                          : r.target === 'DROP' || r.target === 'REJECT'
                                          ? 'bg-rose-500/20 text-rose-300'
                                          : 'bg-slate-800 text-cyan-300'
                                      }`}
                                    >
                                      {r.target || '-'}
                                    </span>
                                  </td>
                                  <td className="px-3 py-2 text-slate-300">{r.protocol}</td>
                                  <td className="px-3 py-2 text-slate-200">{r.source}</td>
                                  <td className="px-3 py-2 text-slate-200">
                                    {r.dest}
                                    {r.dport && <span className="ml-1 text-cyan-300">:{r.dport}</span>}
                                  </td>
                                  <td className="px-3 py-2 text-slate-400">
                                    {[
                                      r.inIface ? `in:${r.inIface}` : '',
                                      r.outIface ? `out:${r.outIface}` : '',
                                      r.state ? `[${r.state}]` : '',
                                      r.comment ? `/* ${r.comment} */` : '',
                                      r.extra || '',
                                    ]
                                      .filter(Boolean)
                                      .join(' ')}
                                  </td>
                                  <td className="px-3 py-2 text-right text-slate-400">
                                    {r.packets.toLocaleString()} / {formatBytes(r.bytes)}
                                  </td>
                                  {canEdit && !isCurrentChainManaged && (
                                    <td className="px-3 py-2 text-right">
                                      <div className="inline-flex items-center gap-1">
                                        {r.index > 1 && (
                                          <button
                                            disabled={busy}
                                            title={L('上移优先级', 'Move up')}
                                            onClick={() =>
                                              void applyFirewall(
                                                {
                                                  plane: 'iptables',
                                                  action: 'move_rule',
                                                  table: currentChain.table,
                                                  chain: currentChain.name,
                                                  position: r.index,
                                                  newPosition: r.index - 1,
                                                },
                                                L('已调整规则顺序', 'Reordered rule')
                                              )
                                            }
                                            className="rounded p-1 text-slate-400 hover:bg-slate-800 hover:text-cyan-300"
                                          >
                                            <ArrowUp className="h-3 w-3" />
                                          </button>
                                        )}
                                        {r.index < currentChain.rules.length && (
                                          <button
                                            disabled={busy}
                                            title={L('下移优先级', 'Move down')}
                                            onClick={() =>
                                              void applyFirewall(
                                                {
                                                  plane: 'iptables',
                                                  action: 'move_rule',
                                                  table: currentChain.table,
                                                  chain: currentChain.name,
                                                  position: r.index,
                                                  newPosition: r.index + 1,
                                                },
                                                L('已调整规则顺序', 'Reordered rule')
                                              )
                                            }
                                            className="rounded p-1 text-slate-400 hover:bg-slate-800 hover:text-cyan-300"
                                          >
                                            <ArrowDown className="h-3 w-3" />
                                          </button>
                                        )}
                                        <button
                                          disabled={busy}
                                          title={L('删除规则', 'Delete rule')}
                                          onClick={() =>
                                            void applyFirewall(
                                              {
                                                plane: 'iptables',
                                                action: 'delete_rule',
                                                table: currentChain.table,
                                                chain: currentChain.name,
                                                position: r.index,
                                              },
                                              L(`已删除规则 #${r.index}`, `Deleted rule #${r.index}`)
                                            )
                                          }
                                          className="rounded p-1 text-slate-400 hover:bg-rose-500/20 hover:text-rose-300"
                                        >
                                          <Trash2 className="h-3 w-3" />
                                        </button>
                                      </div>
                                    </td>
                                  )}
                                </tr>
                              ))}
                              {filteredIptRules.length === 0 && (
                                <tr>
                                  <td colSpan={8} className="px-4 py-6 text-center font-sans text-slate-500">
                                    {iptFilter
                                      ? L('没有匹配的 iptables 规则', 'No matching iptables rules')
                                      : L('该链暂无规则', 'No rules in this chain')}
                                  </td>
                                </tr>
                              )}
                            </tbody>
                          </table>
                        </div>
                      </div>
                    )}
                  </div>
                )}

                {/* RAW OUTPUT VIEW */}
                {rulesSubTab === 'raw' && (
                  <div className="rounded-xl border border-slate-800 bg-[#101725] p-4">
                    <div className="mb-2 flex items-center justify-between">
                      <span className="text-xs font-semibold text-slate-200">
                        {L('原始防火墙配置输出 (只读核对)', 'Raw Firewall Configuration (Read-Only)')}
                      </span>
                      <button
                        onClick={copyRawRules}
                        className="flex items-center gap-1 rounded-md border border-slate-700 bg-slate-800 px-2.5 py-1 text-xs text-slate-200 hover:border-cyan-500/40"
                      >
                        {copiedRaw ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
                        {copiedRaw ? L('已复制', 'Copied') : L('复制', 'Copy')}
                      </button>
                    </div>
                    <pre className="max-h-[520px] overflow-auto rounded-lg bg-slate-950 p-3.5 font-mono text-[11px] leading-relaxed text-slate-300">
                      {[
                        fw.rawFirewalldText ? '# === firewalld ===\n' + fw.rawFirewalldText : '',
                        fw.rawNftablesRuleset ? '# === nftables ===\n' + fw.rawNftablesRuleset : '',
                        fw.rawIptablesSave ? '# === iptables-save ===\n' + fw.rawIptablesSave : '',
                      ]
                        .filter(Boolean)
                        .join('\n\n') || L('(无输出)', '(empty)')}
                    </pre>
                  </div>
                )}
              </div>
            )}

            {/* TAB 3: DOCKER (DOCKER-USER) RULES */}
            {tab === 'docker' && fw && (
              <div className="space-y-5">
                <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-blue-500/30 bg-blue-500/10 p-4">
                  <div className="flex items-start gap-3">
                    <Container className="mt-0.5 h-5 w-5 shrink-0 text-blue-400" />
                    <div>
                      <div className="text-[14px] font-semibold text-blue-100">
                        {L('Docker 容器防火墙管理中心（基于官方 DOCKER-USER 链）', 'Docker Firewall Center (Official DOCKER-USER Chain)')}
                      </div>
                      <p className="mt-1 text-[13px] leading-relaxed text-slate-300">
                        {L(
                          'Docker 自动维护 DOCKER 链且会绕过宿主机 INPUT。WebOps 将您的容器白名单/封禁策略统一编排在 DOCKER-USER 链，自动保留末尾 RETURN 规则确保容器正常通信。',
                          'Docker auto-manages DOCKER chain and bypasses host INPUT. WebOps orchestrates container policies in DOCKER-USER while preserving the trailing RETURN rule.'
                        )}
                      </p>
                    </div>
                  </div>
                  <div className="flex shrink-0 flex-wrap items-center gap-2">
                    <button
                      type="button"
                      onClick={() => setTab('conntrack')}
                      className="flex items-center gap-1.5 rounded-lg border border-sky-500/40 bg-sky-500/15 px-3 py-1.5 text-xs font-medium text-sky-300 hover:bg-sky-500/25"
                    >
                      <Activity className="h-3.5 w-3.5" />
                      {L('排查 Conntrack 链路', 'Inspect Conntrack')}
                    </button>
                    {fw.dockerPersistMode === 'system' ? (
                      <span
                        title={L(
                          '检测到宿主机已通过系统服务持久化 DOCKER-USER 规则，WebOps 不做额外介入以避免冲突',
                          'Host already persists DOCKER-USER via system service; WebOps will not intervene to avoid conflicts'
                        )}
                        className="flex shrink-0 items-center gap-1.5 rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-3 py-1.5 text-xs font-medium text-emerald-300"
                      >
                        <CheckCircle2 className="h-3.5 w-3.5" />
                        {L('系统已配置持久化', 'System Persistence ON')}
                      </span>
                    ) : (
                      canEdit && (() => {
                        const dockerPersistOn = fw.dockerPersistMode === 'webops' || fw.dockerPersistUnit;
                        return (
                          <button
                            type="button"
                            role="switch"
                            aria-checked={dockerPersistOn}
                            disabled={busy}
                            title={
                              dockerPersistOn
                                ? L(
                                    '重启自动恢复已开启（webops-docker-firewall.service，变更规则自动同步），点击关闭（不影响当前生效规则）',
                                    'Boot persistence ON (webops-docker-firewall.service, auto-syncs on edits). Click to disable without affecting active rules.'
                                  )
                                : L(
                                    '开启 DOCKER-USER 重启自动持久化（安装 systemd 服务，宿主机或 Docker 重启后自动恢复）',
                                    'Enable DOCKER-USER boot & Docker-restart persistence via systemd'
                                  )
                            }
                            onClick={async () => {
                              if (!dockerPersistOn) {
                                await applyFirewall(
                                  { plane: 'docker_user', action: 'install_docker_persist' },
                                  L('已开启 DOCKER-USER 开机持久化服务', 'Enabled DOCKER-USER boot persistence service'),
                                  false
                                );
                                return;
                              }
                              const ok = await confirmDialog({
                                title: L('关闭 DOCKER-USER 重启持久化？', 'Disable DOCKER-USER Boot Persistence?'),
                                message: L(
                                  '将停用并删除 webops-docker-firewall.service 及恢复脚本。当前已生效的 DOCKER-USER 规则不受影响。',
                                  'This disables and removes webops-docker-firewall.service and its restore script. Currently active DOCKER-USER rules will NOT be affected.'
                                ),
                                confirmText: L('关闭持久化', 'Disable'),
                                danger: true,
                              });
                              if (!ok) return;
                              await applyFirewall(
                                { plane: 'docker_user', action: 'disable_docker_persist' },
                                L('已关闭 DOCKER-USER 开机持久化', 'Disabled DOCKER-USER boot persistence'),
                                false
                              );
                            }}
                            className={`flex shrink-0 items-center gap-2 rounded-lg border px-3 py-1.5 text-xs font-medium transition disabled:opacity-50 ${
                              dockerPersistOn
                                ? 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300 hover:bg-emerald-500/25'
                                : 'border-slate-700 bg-slate-800/80 text-slate-300 hover:border-slate-600 hover:text-white'
                            }`}
                          >
                            <span
                              className={`relative inline-flex h-4 w-7 shrink-0 items-center rounded-full transition-colors ${
                                dockerPersistOn ? 'bg-emerald-500' : 'bg-slate-600'
                              }`}
                            >
                              <span
                                className={`inline-block h-3 w-3 transform rounded-full bg-white shadow transition-transform ${
                                  dockerPersistOn ? 'translate-x-3.5' : 'translate-x-0.5'
                                }`}
                              />
                            </span>
                            <span>{L('重启持久化', 'Boot Persistence')}</span>
                          </button>
                        );
                      })()
                    )}
                  </div>
                </div>

                {/* One-Click Restrict Panel */}
                {restrictTarget && canEdit && (
                  <div className="rounded-xl border border-cyan-500/40 bg-[#101c2d] p-4">
                    <div className="mb-2 flex items-center justify-between">
                      <span className="text-xs font-semibold text-cyan-200">
                        {L(
                          `为容器 ${restrictTarget.name} (宿主机 :${restrictTarget.port}${restrictTarget.containerPort && String(restrictTarget.containerPort) !== restrictTarget.port ? ` → 容器 :${restrictTarget.containerPort}` : ''}/${restrictTarget.proto}) 配置 DOCKER-USER 白名单限制`,
                          `Restrict container ${restrictTarget.name} (Host :${restrictTarget.port}${restrictTarget.containerPort && String(restrictTarget.containerPort) !== restrictTarget.port ? ` → Container :${restrictTarget.containerPort}` : ''}/${restrictTarget.proto}) in DOCKER-USER`
                        )}
                      </span>
                      <button onClick={() => setRestrictTarget(null)} className="text-xs text-slate-400 hover:text-white">
                        ✕
                      </button>
                    </div>
                    <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                      <div className="sm:col-span-2">
                        <label className="mb-1 block text-[11px] text-slate-400">
                          {L('允许访问的来源 IP / CIDR（逗号分隔，其余新建连接全部 DROP）', 'Allowed Source IPs / CIDRs (comma-separated; others DROP)')}
                        </label>
                        <input
                          value={restrictCidrs}
                          onChange={(e) => setRestrictCidrs(e.target.value)}
                          className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 font-mono text-xs text-white"
                        />
                        <div className="mt-1.5 flex flex-wrap gap-1.5">
                          <button
                            type="button"
                            onClick={() => setRestrictCidrs('10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16')}
                            className="rounded bg-slate-800 px-2 py-0.5 text-[10px] text-slate-300 hover:text-cyan-300"
                          >
                            {L('私有内网段 (RFC1918)', 'Private LAN (RFC1918)')}
                          </button>
                          {clusterIPsText && (
                            <button
                              type="button"
                              onClick={() => setRestrictCidrs(clusterIPsText)}
                              className="rounded bg-indigo-500/20 px-2 py-0.5 text-[10px] text-indigo-300 hover:bg-indigo-500/30"
                            >
                              {L('仅允许本集群节点 IP', 'Current Cluster Node IPs Only')}
                            </button>
                          )}
                        </div>
                      </div>
                      <div>
                        <label className="mb-1 block text-[11px] text-slate-400">
                          {L('限定入站网卡（可选，如 eth0）', 'Inbound Interface (optional, e.g. eth0)')}
                        </label>
                        <input
                          value={restrictIface}
                          onChange={(e) => setRestrictIface(e.target.value)}
                          placeholder="eth0"
                          className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 font-mono text-xs text-white"
                        />
                        <button
                          disabled={busy}
                          onClick={() => void handleRestrictDockerSubmit()}
                          className="mt-2 w-full rounded-lg bg-cyan-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-cyan-500 disabled:opacity-50"
                        >
                          {L('应用 DOCKER-USER 保护策略', 'Apply DOCKER-USER Protection')}
                        </button>
                      </div>
                    </div>
                  </div>
                )}

                {/* Published Docker Ports */}
                <div className="rounded-xl border border-slate-800 bg-[#101725]">
                  <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 px-4 py-3 text-xs font-semibold text-white">
                    <span>
                      {L('运行中容器的宿主机端口映射 (docker ps)', 'Running Container Published Ports (docker ps)')} (
                      {dockerPortFilter
                        ? `${groupedDockerContainers.length}/${totalDockerContainerCount}`
                        : totalDockerContainerCount}{' '}
                      {L('个容器', 'containers')})
                    </span>
                    <TableFilterInput
                      value={dockerPortFilter}
                      onChange={setDockerPortFilter}
                      placeholder={L('过滤容器名/镜像/端口...', 'Filter container, image, port...')}
                    />
                  </div>
                  <div className="max-h-[300px] overflow-auto">
                    <table className="w-full text-left text-xs">
                      <thead className="sticky top-0 z-10 border-b border-slate-800 bg-[#121a2b] text-[11px] text-slate-400">
                        <tr>
                          <th className="px-4 py-2">{L('容器名', 'Container')}</th>
                          <th className="px-4 py-2">{L('镜像', 'Image')}</th>
                          <th className="px-4 py-2">{L('端口映射', 'Mappings')}</th>
                          <th className="px-4 py-2">{L('公网暴露风险', 'Exposure')}</th>
                          <th className="px-4 py-2 text-right">{L('操作', 'Action')}</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-800/60">
                        {groupedDockerContainers.map((ctr) => (
                          <tr key={ctr.key} className="align-top hover:bg-slate-800/30">
                            <td className="px-4 py-2.5 font-semibold text-blue-300">{ctr.containerName}</td>
                            <td className="px-4 py-2.5 font-mono text-[11px] text-slate-400">{ctr.image}</td>
                            <td className="px-4 py-2.5">
                              <div className="flex flex-wrap gap-1.5">
                                {ctr.ports.map((p, idx) => (
                                  <span
                                    key={`${p.hostPort}-${p.containerPort}-${p.protocol}-${idx}`}
                                    className="inline-flex items-center rounded-md border border-slate-700/80 bg-slate-900/80 px-2 py-0.5 font-mono text-[11px] text-white"
                                  >
                                    <span className="text-slate-400">{p.hostIps.join('/')}:</span>
                                    <span className="text-cyan-300">{p.hostPort}</span>
                                    <span className="mx-1 text-slate-500">→</span>
                                    <span>
                                      {p.containerPort}/{p.protocol}
                                    </span>
                                  </span>
                                ))}
                              </div>
                            </td>
                            <td className="px-4 py-2.5">
                              {ctr.hasPublicBypass ? (
                                <span className="rounded bg-amber-500/20 px-2 py-0.5 text-[11px] text-amber-300">
                                  0.0.0.0 ({L('绕过 INPUT', 'Bypasses INPUT')})
                                </span>
                              ) : (
                                <span className="rounded bg-slate-800 px-2 py-0.5 font-mono text-[11px] text-slate-300">
                                  {ctr.boundIps.join(', ') || '127.0.0.1'}
                                </span>
                              )}
                            </td>
                            <td className="px-4 py-2.5 text-right">
                              <div className="flex flex-wrap justify-end gap-1.5">
                                <button
                                  type="button"
                                  onClick={() => {
                                    setConntrackInitialFilter(ctr.containerName);
                                    setTab('conntrack');
                                  }}
                                  className="rounded-md border border-slate-700 bg-slate-800/80 px-2 py-1 text-[11px] text-slate-300 hover:border-sky-500/40 hover:text-sky-300"
                                >
                                  {L('查 Conntrack', 'Conntrack')}
                                </button>
                                {canEdit &&
                                  ctr.ports.map((p, idx) => (
                                    <button
                                      key={`${p.hostPort}-${p.containerPort}-${p.protocol}-${idx}`}
                                      onClick={() =>
                                        setRestrictTarget({
                                          port: String(p.hostPort),
                                          containerPort: p.containerPort,
                                          proto: p.protocol,
                                          name: ctr.containerName,
                                        })
                                      }
                                      className="rounded-md border border-cyan-500/40 bg-cyan-500/15 px-2 py-1 text-[11px] text-cyan-200 hover:bg-cyan-500/25"
                                    >
                                      {ctr.ports.length === 1
                                        ? L('配置白名单限制', 'Restrict Access')
                                        : L(`限制 :${p.hostPort}/${p.protocol}`, `Restrict :${p.hostPort}/${p.protocol}`)}
                                    </button>
                                  ))}
                              </div>
                            </td>
                          </tr>
                        ))}
                        {groupedDockerContainers.length === 0 && (
                          <tr>
                            <td colSpan={5} className="px-4 py-6 text-center text-slate-500">
                              {dockerPortFilter
                                ? L('没有匹配的容器端口映射', 'No matching container port mappings')
                                : L('当前主机未检测到暴露端口的运行中容器', 'No running Docker containers with published ports')}
                            </td>
                          </tr>
                        )}
                      </tbody>
                    </table>
                  </div>
                </div>

                {/* DOCKER-USER Rules Table + Add Form */}
                <div className="rounded-xl border border-slate-800 bg-[#101725] p-4">
                  <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
                    <h3 className="text-xs font-semibold text-white">
                      {L('DOCKER-USER 链当前生效规则', 'Active DOCKER-USER Chain Rules')} (
                      {dockerUserFilter
                        ? `${filteredDockerUserRules.length}/${fw.dockerUserRules.length}`
                        : fw.dockerUserRules.length}
                      )
                    </h3>
                    <TableFilterInput
                      value={dockerUserFilter}
                      onChange={setDockerUserFilter}
                      placeholder={L('过滤规则/端口/CIDR...', 'Filter rule, port, CIDR...')}
                    />
                  </div>

                  {canEdit && (
                    <div className="mb-4 grid grid-cols-2 gap-2 sm:grid-cols-7">
                      <select
                        value={duForm.target}
                        onChange={(e) => setDuForm({ ...duForm, target: e.target.value })}
                        className="rounded-lg border border-slate-700 bg-slate-900 px-2 py-1.5 text-xs text-white"
                      >
                        <option value="DROP">DROP</option>
                        <option value="ACCEPT">ACCEPT</option>
                        <option value="REJECT">REJECT</option>
                      </select>
                      <select
                        value={duForm.protocol}
                        onChange={(e) => setDuForm({ ...duForm, protocol: e.target.value })}
                        className="rounded-lg border border-slate-700 bg-slate-900 px-2 py-1.5 text-xs text-white"
                      >
                        <option value="tcp">tcp</option>
                        <option value="udp">udp</option>
                        <option value="all">all</option>
                      </select>
                      <input
                        value={duForm.source}
                        onChange={(e) => setDuForm({ ...duForm, source: e.target.value })}
                        placeholder={L('源 CIDR', 'Source CIDR')}
                        className="rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-white"
                      />
                      <input
                        value={duForm.port}
                        onChange={(e) => setDuForm({ ...duForm, port: e.target.value })}
                        placeholder={L('宿主机端口', 'Host Port')}
                        className="rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-white"
                      />
                      <input
                        value={duForm.inIface}
                        onChange={(e) => setDuForm({ ...duForm, inIface: e.target.value })}
                        placeholder={L('网卡 eth0', 'Iface eth0')}
                        className="rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-white"
                      />
                      <input
                        value={duForm.comment}
                        onChange={(e) => setDuForm({ ...duForm, comment: e.target.value })}
                        placeholder={L('备注', 'Comment')}
                        className="rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-white"
                      />
                      <button
                        disabled={busy}
                        onClick={() => {
                          void applyFirewall(
                            {
                              plane: 'docker_user',
                              action: 'add_docker_rule',
                              position: 1,
                              protocol: duForm.protocol,
                              source: duForm.source.trim(),
                              port: duForm.port.trim(),
                              inIface: duForm.inIface.trim(),
                              target: duForm.target,
                              comment: duForm.comment.trim(),
                            },
                            L('已插入 DOCKER-USER 规则', 'Inserted DOCKER-USER rule')
                          );
                          setDuForm({ ...duForm, source: '', port: '', comment: '' });
                        }}
                        className="flex items-center justify-center gap-1 rounded-lg bg-blue-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-blue-500 disabled:opacity-50"
                      >
                        <Plus className="h-3.5 w-3.5" />
                        {L('插入顶部', 'Insert Top')}
                      </button>
                    </div>
                  )}

                  <div className="max-h-[320px] overflow-auto">
                    <table className="w-full text-left font-mono text-[11px]">
                      <thead className="sticky top-0 z-10 border-b border-slate-800 bg-[#121a2b] text-slate-400">
                        <tr>
                          <th className="px-3 py-2">#</th>
                          <th className="px-3 py-2">Target</th>
                          <th className="px-3 py-2">Rule Spec</th>
                          <th className="px-3 py-2 text-right">Hits</th>
                          {canEdit && <th className="px-3 py-2 text-right">{L('操作', 'Del')}</th>}
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-800/60">
                        {filteredDockerUserRules.map((r) => (
                          <tr key={r.index} className="hover:bg-slate-800/30">
                            <td className="px-3 py-2 text-slate-500">{r.index}</td>
                            <td className="px-3 py-2">
                              <span
                                className={`rounded px-1.5 py-0.5 font-semibold ${
                                  r.target === 'ACCEPT'
                                    ? 'bg-emerald-500/15 text-emerald-300'
                                    : r.target === 'DROP' || r.target === 'REJECT'
                                    ? 'bg-rose-500/20 text-rose-300'
                                    : 'bg-slate-800 text-slate-300'
                                }`}
                              >
                                {r.target}
                              </span>
                            </td>
                            <td className="px-3 py-2 text-slate-200">{r.rawSpec}</td>
                            <td className="px-3 py-2 text-right text-slate-400">
                              {r.packets.toLocaleString()} / {formatBytes(r.bytes)}
                            </td>
                            {canEdit && (
                              <td className="px-3 py-2 text-right">
                                {r.target === 'RETURN' ? (
                                  <span className="text-[10px] text-slate-500">{L('保护', 'Protected')}</span>
                                ) : (
                                  <button
                                    disabled={busy}
                                    onClick={() =>
                                      void applyFirewall(
                                        { plane: 'docker_user', action: 'delete_docker_rule', position: r.index },
                                        L(`已删除 DOCKER-USER #${r.index}`, `Deleted DOCKER-USER #${r.index}`)
                                      )
                                    }
                                    className="rounded p-1 text-slate-400 hover:bg-rose-500/20 hover:text-rose-300"
                                  >
                                    <Trash2 className="h-3.5 w-3.5" />
                                  </button>
                                )}
                              </td>
                            )}
                          </tr>
                        ))}
                        {filteredDockerUserRules.length === 0 && (
                          <tr>
                            <td colSpan={5} className="px-4 py-6 text-center font-sans text-slate-500">
                              {dockerUserFilter
                                ? L('没有匹配的 DOCKER-USER 规则', 'No matching DOCKER-USER rules')
                                : L('当前主机尚未创建 DOCKER-USER 链（添加首条规则时将自动初始化）', 'DOCKER-USER chain not present yet (auto-created on first rule)')}
                            </td>
                          </tr>
                        )}
                      </tbody>
                    </table>
                  </div>
                </div>
              </div>
            )}

            {/* TAB 4: DOCKER CONNTRACK LINK TRACER & ZOMBIE CLEANUP */}
            {tab === 'conntrack' && selectedHostId && (
              <DockerConntrackPanel
                hostId={selectedHostId}
                useSudo={useSudo}
                canEdit={canEdit}
                initialFilter={conntrackInitialFilter}
                initialDockerOnly={conntrackInitialDockerOnly}
                onConsumeInitialFilter={() => {
                  setConntrackInitialFilter('');
                  setConntrackInitialDockerOnly(null);
                }}
                onZombieCountChange={setConntrackZombieCount}
              />
            )}

            {/* TAB 5: RULE VERSIONING, DIFF & SWITCH */}
            {tab === 'versions' && (
              <div className="space-y-4">
                <div className="flex flex-wrap items-start justify-between gap-2.5 rounded-xl border border-sky-500/25 bg-sky-500/[0.07] px-4 py-3 text-[12px] leading-relaxed">
                  <div className="flex items-start gap-2.5">
                    <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-sky-400" />
                    <div className="space-y-0.5 text-slate-300">
                      <div>
                        <span className="font-semibold text-sky-200">
                          {L('版本管理范围（用户策略面）：', 'Version Scope (User Policy Plane): ')}
                        </span>
                        {L(
                          '包含宿主机规则（firewalld、nftables 用户表、iptables INPUT/OUTPUT/自定义链与非 Docker 手工转发/NAT）及 DOCKER-USER 容器策略链；切换版本仅精准恢复这些规则。',
                          'Includes host rules (firewalld zones, user nftables tables, iptables INPUT/OUTPUT/custom chains & manual non-Docker FORWARD/NAT) plus DOCKER-USER; version switches restore these precisely.'
                        )}
                      </div>
                      <div className="text-[11.5px] text-slate-400">
                        <span className="font-medium text-amber-300">
                          {L('已自动排除（不入快照 / 不报漂移 / 回滚不触碰）：', 'Excluded (not snapshotted, ignored in drift/diff & untouched on switch): ')}
                        </span>
                        {L(
                          'Docker 自动创建的动态规则（DOCKER、DOCKER-ISOLATION-*、DOCKER-BRIDGE/CT/FORWARD、docker0/br-* 动态网桥、容器 hairpin MASQUERADE、firewalld docker zone 动态 interfaces）及 K8s/CNI 动态链（KUBE-*、cali-*、FLANNEL-* 等），避免容器启停引发误报漂移或断网。',
                          'Auto-managed Docker runtime rules (DOCKER, DOCKER-ISOLATION-*, DOCKER-BRIDGE/CT/FORWARD, docker0/br-* bridge rules, container hairpin MASQUERADE, firewalld docker zone interfaces) and K8s/CNI dynamic chains (KUBE-*, cali-*, FLANNEL-*), preventing false drift alerts and container outages.'
                        )}
                      </div>
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() => {
                      setTab('rules');
                      setRulesSubTab('raw');
                    }}
                    className="shrink-0 rounded-lg border border-sky-500/35 bg-sky-500/15 px-2.5 py-1 text-[11.5px] font-medium text-sky-300 hover:bg-sky-500/25"
                  >
                    {L('查看实时完整原始规则', 'View Full Live Raw Rules')}
                  </button>
                </div>

                {canEdit && (
                  <div className="flex flex-wrap items-center gap-2 rounded-xl border border-slate-800 bg-[#101725] p-3.5">
                    <input
                      value={snapLabel}
                      onChange={(e) => setSnapLabel(e.target.value)}
                      placeholder={L('快照版本名称（如：上线前基线、开放 8000 端口）', 'Snapshot label (e.g. Pre-release baseline)')}
                      className="min-w-[220px] flex-1 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs text-white focus:border-cyan-500 focus:outline-none"
                    />
                    <input
                      value={snapNote}
                      onChange={(e) => setSnapNote(e.target.value)}
                      placeholder={L('变更备注（可选）', 'Note (optional)')}
                      className="min-w-[180px] flex-1 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs text-white focus:border-cyan-500 focus:outline-none"
                    />
                    <button
                      disabled={busy}
                      onClick={() => void handleCreateSnapshot()}
                      className="flex items-center gap-1.5 rounded-lg bg-cyan-600 px-3.5 py-1.5 text-xs font-medium text-white hover:bg-cyan-500 disabled:opacity-50"
                    >
                      <Save className="h-3.5 w-3.5" />
                      {L('保存当前快照', 'Capture Snapshot')}
                    </button>
                  </div>
                )}

                <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
                  {/* Version Timeline */}
                  <div className="flex flex-col space-y-2 lg:col-span-5">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="text-xs font-semibold text-slate-300">
                        {L('规则版本历史', 'Version History')} (
                        {versionFilter ? `${filteredVersions.length}/${versions.length}` : versions.length})
                      </div>
                      <TableFilterInput
                        value={versionFilter}
                        onChange={setVersionFilter}
                        placeholder={L('过滤版本号/标签/备注...', 'Filter version, label, note...')}
                      />
                    </div>
                    <div className="max-h-[520px] space-y-2 overflow-y-auto pr-1">
                    {filteredVersions.map((v) => (
                      <div
                        key={v.id}
                        onClick={() => void loadVersionDetail(v)}
                        className={`cursor-pointer rounded-xl border p-3.5 transition ${
                          selectedVersionId === v.id && versionRightView === 'detail'
                            ? 'border-cyan-500/60 bg-cyan-500/10'
                            : v.isActive
                            ? 'border-emerald-500/40 bg-emerald-500/10'
                            : 'border-slate-800 bg-[#101725] hover:border-slate-700'
                        }`}
                      >
                        <div className="flex items-start justify-between gap-2">
                          <div>
                            <div className="flex flex-wrap items-center gap-1.5">
                              <span className="font-mono text-xs font-bold text-cyan-300">v{v.version}</span>
                              <span className="text-xs font-semibold text-white">{v.label}</span>
                              {v.isActive && (
                                <span className="rounded bg-emerald-500/20 px-1.5 py-0.5 text-[10px] font-semibold text-emerald-300">
                                  ACTIVE
                                </span>
                              )}
                              <span className="rounded bg-slate-800 px-1.5 py-0.5 text-[10px] text-slate-400">
                                {v.source}
                              </span>
                              {v.rawSize ? (
                                <span className="rounded bg-slate-800/80 px-1.5 py-0.5 font-mono text-[10px] text-slate-400">
                                  {formatBytes(v.rawSize)}
                                </span>
                              ) : null}
                            </div>
                            {v.note && <div className="mt-1 text-[11px] text-slate-400">{v.note}</div>}
                            <div className="mt-1.5 font-mono text-[10px] text-slate-500">
                              {v.engine} · #{v.configHash} · {v.createdBy} · {formatTime(v.createdAt)}
                            </div>
                          </div>
                        </div>
                        <div
                          className="mt-2.5 flex flex-wrap items-center gap-1.5"
                          onClick={(ev) => ev.stopPropagation()}
                        >
                          <button
                            onClick={() => void loadVersionDetail(v)}
                            className="flex items-center gap-1 rounded-md border border-slate-700 bg-slate-800/80 px-2 py-1 text-[11px] text-slate-200 hover:border-cyan-500/50 hover:text-cyan-300"
                          >
                            <FileText className="h-3 w-3" />
                            {L('查看详情', 'Details')}
                          </button>
                          <button
                            onClick={() => {
                              setDiffFrom(v.id);
                              setDiffTo('live');
                              void runDiff(v.id, 'live');
                            }}
                            className="flex items-center gap-1 rounded-md border border-slate-700 bg-slate-800/80 px-2 py-1 text-[11px] text-slate-200 hover:border-cyan-500/50 hover:text-cyan-300"
                          >
                            <GitCompare className="h-3 w-3" />
                            {L('与当前态对比', 'Diff vs Live')}
                          </button>
                          {canEdit && (
                            <button
                              disabled={busy}
                              onClick={() => void handleSwitchVersion(v)}
                              className="flex items-center gap-1 rounded-md border border-indigo-500/40 bg-indigo-500/15 px-2 py-1 text-[11px] font-medium text-indigo-200 hover:bg-indigo-500/25 disabled:opacity-50"
                            >
                              <RotateCcw className="h-3 w-3" />
                              {L('切换到此版本', 'Switch to Version')}
                            </button>
                          )}
                          {canEdit && !v.isActive && (
                            <button
                              onClick={() => void handleDeleteVersion(v)}
                              className="ml-auto rounded p-1 text-slate-500 hover:text-rose-400"
                            >
                              <Trash2 className="h-3.5 w-3.5" />
                            </button>
                          )}
                        </div>
                      </div>
                    ))}
                    {filteredVersions.length === 0 && (
                      <div className="rounded-xl border border-slate-800 bg-[#101725] p-6 text-center text-xs text-slate-500">
                        {versionFilter ? L('没有匹配的版本快照', 'No matching snapshots') : L('暂无历史快照', 'No snapshots yet')}
                      </div>
                    )}
                    </div>
                  </div>

                  {/* Visual Diff Viewer / On-Demand Snapshot Detail */}
                  <div className="rounded-xl border border-slate-800 bg-[#101725] p-4 lg:col-span-7">
                    <div className="mb-3 flex flex-wrap items-center justify-between gap-2 border-b border-slate-800/80 pb-2.5">
                      <div className="inline-flex rounded-lg border border-slate-800 bg-slate-900 p-0.5 text-[11.5px]">
                        <button
                          type="button"
                          onClick={() => setVersionRightView('diff')}
                          className={`flex items-center gap-1 rounded-md px-2.5 py-1 font-medium transition ${
                            versionRightView === 'diff'
                              ? 'bg-cyan-600 text-white'
                              : 'text-slate-400 hover:text-slate-200'
                          }`}
                        >
                          <GitCompare className="h-3.5 w-3.5" />
                          {L('版本差异对比 (Diff)', 'Version Diff')}
                        </button>
                        <button
                          type="button"
                          onClick={() => {
                            setVersionRightView('detail');
                            if (!selectedVersionId && versions.length > 0) {
                              void loadVersionDetail(versions[0]);
                            }
                          }}
                          className={`flex items-center gap-1 rounded-md px-2.5 py-1 font-medium transition ${
                            versionRightView === 'detail'
                              ? 'bg-cyan-600 text-white'
                              : 'text-slate-400 hover:text-slate-200'
                          }`}
                        >
                          <FileText className="h-3.5 w-3.5" />
                          {L('单版本规则详情', 'Snapshot Detail')}
                        </button>
                      </div>

                      {versionRightView === 'diff' && (
                        <div className="flex flex-wrap items-center gap-1.5 text-xs">
                          <select
                            value={diffFrom}
                            onChange={(e) => setDiffFrom(e.target.value)}
                            className="rounded border border-slate-700 bg-slate-900 px-2 py-1 text-[11px] text-slate-200"
                          >
                            {versions.map((v) => (
                              <option key={v.id} value={v.id}>
                                v{v.version} · {v.label}
                              </option>
                            ))}
                          </select>
                          <ArrowRight className="h-3.5 w-3.5 text-slate-500" />
                          <select
                            value={diffTo}
                            onChange={(e) => setDiffTo(e.target.value)}
                            className="rounded border border-slate-700 bg-slate-900 px-2 py-1 text-[11px] text-slate-200"
                          >
                            <option value="live">{L('当前运行态 (Live)', 'Live State')}</option>
                            {versions.map((v) => (
                              <option key={v.id} value={v.id}>
                                v{v.version} · {v.label}
                              </option>
                            ))}
                          </select>
                          <button
                            disabled={loadingDiff || !diffFrom}
                            onClick={() => void runDiff()}
                            className="rounded bg-cyan-600 px-2.5 py-1 text-[11px] font-medium text-white hover:bg-cyan-500 disabled:opacity-50"
                          >
                            {L('对比', 'Compare')}
                          </button>
                        </div>
                      )}
                    </div>

                    {versionRightView === 'detail' ? (
                      loadingVersionDetail ? (
                        <div className="flex items-center justify-center gap-2 py-14 text-xs text-slate-400">
                          <RefreshCw className="h-4 w-4 animate-spin text-cyan-400" />
                          {L('正在按需加载快照完整规则详情...', 'Loading full snapshot detail on demand...')}
                        </div>
                      ) : !selectedVersionDetail ? (
                        <div className="py-12 text-center text-xs text-slate-500">
                          {L('点击左侧任意版本卡片即可按需加载其完整规则配置', 'Click any version card on the left to load its full snapshot configuration on demand')}
                        </div>
                      ) : (
                        <div className="space-y-3">
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <div>
                              <div className="flex flex-wrap items-center gap-1.5 text-xs">
                                <span className="font-mono font-bold text-cyan-300">
                                  v{selectedVersionDetail.version}
                                </span>
                                <span className="font-semibold text-white">{selectedVersionDetail.label}</span>
                                <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-slate-300">
                                  {selectedVersionDetail.engine}
                                </span>
                                {selectedVersionDetail.rawSize ? (
                                  <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-slate-400">
                                    {formatBytes(selectedVersionDetail.rawSize)}
                                  </span>
                                ) : null}
                              </div>
                              <div className="mt-1 font-mono text-[10.5px] text-slate-400">
                                #{selectedVersionDetail.configHash} · {selectedVersionDetail.createdBy} ·{' '}
                                {formatTime(selectedVersionDetail.createdAt)}
                              </div>
                            </div>
                            <div className="flex items-center gap-1.5">
                              <button
                                type="button"
                                onClick={() => {
                                  void navigator.clipboard.writeText(selectedVersionDetail.rawBackup || '');
                                  setCopiedSnapRaw(true);
                                  window.setTimeout(() => setCopiedSnapRaw(false), 1500);
                                }}
                                className="flex items-center gap-1 rounded-md border border-slate-700 bg-slate-800 px-2.5 py-1 text-[11px] text-slate-200 hover:border-cyan-500/40"
                              >
                                {copiedSnapRaw ? (
                                  <Check className="h-3 w-3 text-emerald-400" />
                                ) : (
                                  <Copy className="h-3 w-3" />
                                )}
                                {copiedSnapRaw ? L('已复制', 'Copied') : L('复制配置', 'Copy')}
                              </button>
                            </div>
                          </div>

                          {selectedVersionParsedMeta && (
                            <div className="flex flex-wrap items-center gap-2 text-[11px]">
                              {selectedVersionParsedMeta.zoneCount > 0 && (
                                <span className="rounded bg-slate-900 px-2 py-0.5 font-mono text-slate-300">
                                  firewalld zones: {selectedVersionParsedMeta.zoneCount}
                                </span>
                              )}
                              {selectedVersionParsedMeta.nftTableCount > 0 && (
                                <span className="rounded bg-slate-900 px-2 py-0.5 font-mono text-slate-300">
                                  nft tables: {selectedVersionParsedMeta.nftTableCount}
                                </span>
                              )}
                              {selectedVersionParsedMeta.iptChainCount > 0 && (
                                <span className="rounded bg-slate-900 px-2 py-0.5 font-mono text-slate-300">
                                  iptables chains: {selectedVersionParsedMeta.iptChainCount}
                                </span>
                              )}
                              {selectedVersionParsedMeta.dockerRuleCount > 0 && (
                                <span className="rounded bg-blue-500/15 px-2 py-0.5 font-mono text-blue-300">
                                  DOCKER-USER: {selectedVersionParsedMeta.dockerRuleCount}
                                </span>
                              )}
                            </div>
                          )}

                          <pre className="max-h-[420px] overflow-auto rounded-lg bg-slate-950 p-3 font-mono text-[11px] leading-relaxed text-slate-300">
                            {selectedVersionDetail.rawBackup || L('(无原始配置内容)', '(empty backup)')}
                          </pre>
                        </div>
                      )
                    ) : !diffResult ? (
                      <div className="py-12 text-center text-xs text-slate-500">
                        {L('选择两个版本（或点击左侧「与当前态对比」）查看规则差异', 'Select two versions or click "Diff vs Live" to inspect changes')}
                      </div>
                    ) : diffResult.identical ? (
                      <div className="flex items-center justify-center gap-2 rounded-lg border border-emerald-500/30 bg-emerald-500/10 py-8 text-xs text-emerald-300">
                        <CheckCircle2 className="h-4 w-4" />
                        {L('两个版本的有效防火墙规则完全一致（已忽略数据包计数变化）', 'Effective firewall rules are identical (packet counters ignored)')}
                      </div>
                    ) : (
                      <div className="space-y-3">
                        <div className="flex items-center gap-3 text-xs">
                          <span className="text-slate-400">
                            {diffResult.fromLabel} → {diffResult.toLabel}
                          </span>
                          <span className="rounded bg-emerald-500/15 px-2 py-0.5 font-mono text-emerald-300">
                            +{diffResult.added}
                          </span>
                          <span className="rounded bg-rose-500/15 px-2 py-0.5 font-mono text-rose-300">
                            -{diffResult.removed}
                          </span>
                        </div>
                        <div className="max-h-[420px] space-y-1 overflow-y-auto rounded-lg bg-slate-950 p-3 font-mono text-[11px]">
                          {diffResult.items.map((it, idx) => (
                            <div
                              key={idx}
                              className={`flex items-start gap-2 rounded px-2 py-1 ${
                                it.changeType === 'added'
                                  ? 'bg-emerald-500/10 text-emerald-300'
                                  : 'bg-rose-500/10 text-rose-300'
                              }`}
                            >
                              <span className="shrink-0 font-bold">{it.changeType === 'added' ? '+' : '-'}</span>
                              <span className="shrink-0 rounded bg-slate-900 px-1.5 text-[10px] text-slate-400">
                                {it.section}
                              </span>
                              <span className="break-all">{it.rule}</span>
                            </div>
                          ))}
                        </div>
                      </div>
                    )}
                  </div>
                </div>
              </div>
            )}

            {/* TAB 5: PACKET SIMULATOR & MULTI-HOST CONNECTIVITY MATRIX */}
            {tab === 'diagnostics' && (
              <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
                {/* "What-If" Packet Simulator */}
                <div className="rounded-xl border border-slate-800 bg-[#101725] p-4">
                  <h3 className="mb-1 flex items-center gap-2 text-sm font-semibold text-white">
                    <Play className="h-4 w-4 text-cyan-400" />
                    {L('“What-If” 数据包路径模拟器', '"What-If" Packet Path Simulator')}
                  </h3>
                  <p className="mb-4 text-[11px] text-slate-400">
                    {L(
                      '输入源 IP 与目标端口，按 Linux 真实顺序（Docker DNAT → DOCKER-USER → DOCKER / firewalld / INPUT）推演放行或拦截结果。',
                      'Simulate how a packet traverses Docker DNAT → DOCKER-USER → DOCKER or host firewalld / INPUT rules.'
                    )}
                  </p>
                  <form onSubmit={runSimulation} className="grid grid-cols-2 gap-2.5 sm:grid-cols-4">
                    <input
                      value={simForm.sourceIp}
                      onChange={(e) => setSimForm({ ...simForm, sourceIp: e.target.value })}
                      placeholder={L('源 IP', 'Source IP')}
                      required
                      className="rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 font-mono text-xs text-white"
                    />
                    <input
                      value={simForm.destPort}
                      onChange={(e) => setSimForm({ ...simForm, destPort: e.target.value })}
                      placeholder={L('目标端口', 'Dest Port')}
                      required
                      className="rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 font-mono text-xs text-white"
                    />
                    <select
                      value={simForm.protocol}
                      onChange={(e) => setSimForm({ ...simForm, protocol: e.target.value })}
                      className="rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-white"
                    >
                      <option value="tcp">TCP</option>
                      <option value="udp">UDP</option>
                    </select>
                    <button
                      type="submit"
                      disabled={simRunning}
                      className="rounded-lg bg-cyan-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-cyan-500 disabled:opacity-50"
                    >
                      {simRunning ? L('推演中...', 'Tracing...') : L('开始推演', 'Simulate')}
                    </button>
                  </form>

                  {simResult && (
                    <div className="mt-4 space-y-3">
                      <div
                        className={`flex items-center justify-between rounded-lg border px-3.5 py-2.5 text-xs ${
                          simResult.finalAction === 'ACCEPT'
                            ? 'border-emerald-500/40 bg-emerald-500/15 text-emerald-200'
                            : 'border-rose-500/40 bg-rose-500/15 text-rose-200'
                        }`}
                      >
                        <div className="flex items-center gap-2">
                          {simResult.finalAction === 'ACCEPT' ? (
                            <CheckCircle2 className="h-4 w-4 text-emerald-400" />
                          ) : (
                            <XCircle className="h-4 w-4 text-rose-400" />
                          )}
                          <div>
                            <div className="font-bold">
                              {L('最终结论', 'Verdict')}: {simResult.finalAction}
                            </div>
                            <div className="text-[11px] opacity-90">{simResult.summary}</div>
                          </div>
                        </div>
                        <span className="rounded bg-black/30 px-2 py-0.5 font-mono text-[10px]">
                          {simResult.pathType}
                        </span>
                      </div>

                      {/* Static Request Path Flow Diagram (Highlights DROP/REJECT blocking stage + Docker container linkage) */}
                      {(() => {
                        const matchedDockerPort = overview?.firewall?.dockerPorts?.find(
                          (p) =>
                            String(p.hostPort) === String(simForm.destPort).trim() &&
                            p.protocol.toLowerCase() === simForm.protocol.toLowerCase()
                        );
                        return (
                          <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-3">
                            <div className="mb-2 flex flex-wrap items-center justify-between gap-2 text-[11px]">
                              <div className="flex items-center gap-2 font-semibold text-slate-300">
                                <span>{L('请求路径判定图', 'Packet Traversal Path')}</span>
                                {matchedDockerPort && (
                                  <span className="inline-flex items-center gap-1 rounded bg-indigo-500/20 px-1.5 py-0.5 font-mono text-[10.5px] font-medium text-indigo-300">
                                    <Container className="h-3 w-3" />
                                    {matchedDockerPort.containerName} (:{matchedDockerPort.containerPort})
                                  </span>
                                )}
                              </div>
                              <div className="flex items-center gap-1.5">
                                {matchedDockerPort && (
                                  <button
                                    type="button"
                                    onClick={() =>
                                      navigate(
                                        `/docker?hostId=${encodeURIComponent(selectedHostId)}&container=${encodeURIComponent(matchedDockerPort.containerName)}`
                                      )
                                    }
                                    className="inline-flex items-center gap-1 rounded border border-indigo-500/40 bg-indigo-500/15 px-2 py-0.5 text-[10.5px] font-medium text-indigo-300 hover:bg-indigo-500/25"
                                  >
                                    <Container className="h-3 w-3" />
                                    {L('容器管理', 'Manage Container')}
                                  </button>
                                )}
                                <button
                                  type="button"
                                  onClick={() => {
                                    setConntrackInitialFilter(
                                      matchedDockerPort ? matchedDockerPort.containerName : simForm.sourceIp
                                    );
                                    setConntrackInitialDockerOnly(Boolean(matchedDockerPort));
                                    setTab('conntrack');
                                  }}
                                  className="inline-flex items-center gap-1 rounded border border-slate-700 bg-slate-900 px-2 py-0.5 text-[10.5px] font-medium text-cyan-300 hover:border-cyan-500/40"
                                >
                                  <Activity className="h-3 w-3" />
                                  {L('Conntrack 追踪', 'Conntrack')}
                                </button>
                              </div>
                            </div>
                            <div className="flex flex-wrap items-center gap-x-1.5 gap-y-2">
                              <div className="shrink-0 rounded-lg border border-sky-500/40 bg-slate-900 px-2.5 py-1.5 font-mono text-[11px]">
                                <div className="text-[10px] text-sky-400">{L('源端', 'SRC')}</div>
                                <div className="font-semibold text-white">{simForm.sourceIp}</div>
                                <div className="text-[10px] text-slate-400">
                                  {simForm.protocol.toUpperCase()} :{simForm.destPort}
                                </div>
                              </div>

                              {simResult.steps.map((st, idx) => {
                                const isBlock = st.action === 'DROP' || st.action === 'REJECT';
                                const isAllow = st.action === 'ACCEPT' || st.action === 'DNAT';
                                return (
                                  <React.Fragment key={idx}>
                                    <ArrowRight
                                      className={`h-4 w-4 shrink-0 ${
                                        isBlock ? 'text-rose-500' : isAllow ? 'text-emerald-400' : 'text-slate-500'
                                      }`}
                                    />
                                    <div
                                      className={`min-w-[118px] shrink-0 rounded-lg border px-2.5 py-1.5 text-[11px] ${
                                        isBlock
                                          ? 'border-rose-500/70 bg-rose-500/15'
                                          : isAllow
                                          ? 'border-emerald-500/45 bg-emerald-500/10'
                                          : 'border-slate-700 bg-slate-900/90'
                                      }`}
                                    >
                                      <div className="flex items-center justify-between gap-2">
                                        <span className="font-mono text-[10px] text-slate-400">#{idx + 1}</span>
                                        <span
                                          className={`rounded px-1 py-0.2 font-mono text-[10px] font-bold ${
                                            isBlock
                                              ? 'bg-rose-500/25 text-rose-300'
                                              : isAllow
                                              ? 'bg-emerald-500/20 text-emerald-300'
                                              : 'bg-slate-800 text-slate-300'
                                          }`}
                                        >
                                          {st.action}
                                        </span>
                                      </div>
                                      <div className="mt-0.5 max-w-[140px] truncate font-semibold text-white" title={st.stage}>
                                        {st.stage}
                                      </div>
                                      {isBlock && (
                                        <div className="mt-0.5 text-[10px] font-semibold text-rose-300">
                                          {L('阻断点', 'Blocked Here')}
                                        </div>
                                      )}
                                    </div>
                                  </React.Fragment>
                                );
                              })}

                              <ArrowRight
                                className={`h-4 w-4 shrink-0 ${
                                  simResult.finalAction === 'ACCEPT' ? 'text-emerald-400' : 'text-rose-500'
                                }`}
                              />
                              <div
                                className={`shrink-0 rounded-lg border px-2.5 py-1.5 font-mono text-[11px] ${
                                  simResult.finalAction === 'ACCEPT'
                                    ? 'border-emerald-500/60 bg-emerald-500/15 text-emerald-300'
                                    : 'border-rose-500/60 bg-rose-500/15 text-rose-300'
                                }`}
                              >
                                <div className="font-bold">
                                  {simResult.finalAction === 'ACCEPT' ? L('放行到达', 'DELIVERED') : L('已拦截', 'BLOCKED')}
                                </div>
                                {matchedDockerPort && (
                                  <div className="mt-0.5 max-w-[140px] truncate text-[10px] text-indigo-300" title={matchedDockerPort.containerName}>
                                    {matchedDockerPort.containerName}
                                  </div>
                                )}
                              </div>
                            </div>
                          </div>
                        );
                      })()}

                      <div className="space-y-1.5">
                        {simResult.steps.map((st, idx) => (
                          <div
                            key={idx}
                            className="rounded-lg border border-slate-800 bg-slate-900/70 px-3 py-2 text-[11px]"
                          >
                            <div className="flex items-center justify-between">
                              <span className="font-semibold text-cyan-300">
                                {idx + 1}. {st.stage}
                              </span>
                              <span
                                className={`rounded px-1.5 py-0.5 font-mono text-[10px] font-semibold ${
                                  st.action === 'ACCEPT' || st.action === 'DNAT'
                                    ? 'bg-emerald-500/15 text-emerald-300'
                                    : st.action === 'DROP' || st.action === 'REJECT'
                                    ? 'bg-rose-500/20 text-rose-300'
                                    : 'bg-slate-800 text-slate-300'
                                }`}
                              >
                                {st.action}
                              </span>
                            </div>
                            {st.rule && <div className="mt-1 font-mono text-slate-300">{st.rule}</div>}
                            <div className="mt-0.5 text-slate-400">{st.detail}</div>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                </div>

                {/* Cluster N x N TCP Port Connectivity Matrix */}
                <div className="rounded-xl border border-slate-800 bg-[#101725] p-4">
                  <h3 className="mb-1 flex items-center gap-2 text-sm font-semibold text-white">
                    <NetworkIcon className="h-4 w-4 text-cyan-400" />
                    {L('集群 N×N 端口连通性矩阵', 'Cluster N×N Port Connectivity Matrix')}
                  </h3>
                  <p className="mb-3 text-[11px] text-slate-400">
                    {L(
                      '并发检测集群内节点之间指定端口的 TCP 互通性与延迟，一眼定位被防火墙拦截的节点。',
                      'Concurrently test TCP reachability and latency between cluster nodes on any port.'
                    )}
                  </p>
                  <div className="space-y-3">
                    <HostMultiSelect
                      hosts={hosts}
                      clusters={clusters}
                      selectedIds={matrixHostIds}
                      onChange={setMatrixHostIds}
                    />
                    <div className="flex flex-wrap items-center gap-2">
                      <input
                        value={matrixPort}
                        onChange={(e) => setMatrixPort(e.target.value)}
                        placeholder={L('目标端口', 'Port')}
                        className="w-28 rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 font-mono text-xs text-white"
                      />
                      {['22', '80', '443', '3306', '6379', '8000', '6443'].map((p) => (
                        <button
                          key={p}
                          type="button"
                          onClick={() => setMatrixPort(p)}
                          className={`rounded px-2 py-1 font-mono text-[11px] ${
                            matrixPort === p ? 'bg-cyan-500/20 text-cyan-300' : 'bg-slate-800 text-slate-400 hover:text-slate-200'
                          }`}
                        >
                          :{p}
                        </button>
                      ))}
                      {canEdit && (
                        <button
                          disabled={matrixRunning || matrixHostIds.length < 2}
                          onClick={() => void runConnectivityMatrix()}
                          className="ml-auto rounded-lg bg-cyan-600 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-cyan-500 disabled:opacity-50"
                        >
                          {matrixRunning ? L('探测中...', 'Probing...') : L('开始矩阵检测', 'Run Matrix')}
                        </button>
                      )}
                    </div>

                    {matrixResult && (
                      <div className="space-y-2.5">
                        {(() => {
                          const nodeList = hosts.filter((h) => matrixHostIds.includes(h.id));
                          const nameById = new Map(nodeList.map((n) => [n.id, n.name]));
                          const blockedCells = matrixResult.cells.filter(
                            (c) => c.fromHostId !== c.toHostId && !c.reachable
                          );
                          const lookup = new Map(
                            matrixResult.cells.map((c) => [`${c.fromHostId}->${c.toHostId}`, c])
                          );
                          return (
                            <>
                              {blockedCells.length > 0 ? (
                                <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 p-2.5 text-[11px]">
                                  <div className="mb-1.5 flex items-center gap-1.5 font-semibold text-rose-300">
                                    <XCircle className="h-3.5 w-3.5" />
                                    {L(
                                      `检测到 ${blockedCells.length} 条不可达路径（端口 :${matrixResult.port}）`,
                                      `${blockedCells.length} Blocked Path(s) on Port :${matrixResult.port}`
                                    )}
                                  </div>
                                  <div className="flex flex-wrap gap-1.5">
                                    {blockedCells.slice(0, 12).map((c) => (
                                      <span
                                        key={`${c.fromHostId}->${c.toHostId}`}
                                        title={c.error || 'unreachable'}
                                        className="inline-flex items-center gap-1 rounded border border-rose-500/40 bg-rose-950/60 px-2 py-0.5 font-mono text-[10.5px] text-rose-200"
                                      >
                                        {nameById.get(c.fromHostId) || c.fromHostId}
                                        <ArrowRight className="h-3 w-3 text-rose-400" />
                                        {nameById.get(c.toHostId) || c.toHostId}
                                      </span>
                                    ))}
                                    {blockedCells.length > 12 && (
                                      <span className="px-1 text-rose-300">+{blockedCells.length - 12}</span>
                                    )}
                                  </div>
                                </div>
                              ) : (
                                <div className="flex items-center gap-1.5 rounded-lg border border-emerald-500/35 bg-emerald-500/10 px-3 py-1.5 text-[11px] font-medium text-emerald-300">
                                  <CheckCircle2 className="h-3.5 w-3.5" />
                                  {L(
                                    `全部节点间 :${matrixResult.port} 路径连通正常`,
                                    `All node-to-node paths on :${matrixResult.port} are reachable`
                                  )}
                                </div>
                              )}
                              <div className="overflow-x-auto rounded-lg border border-slate-800">
                                <table className="w-full text-center text-[11px]">
                                  <thead className="border-b border-slate-800 bg-slate-900/60 text-slate-400">
                                    <tr>
                                      <th className="px-2 py-2 text-left">From \ To (:{matrixResult.port})</th>
                                      {nodeList.map((n) => (
                                        <th key={n.id} className="px-2 py-2 font-mono">
                                          {n.name}
                                        </th>
                                      ))}
                                    </tr>
                                  </thead>
                                  <tbody className="divide-y divide-slate-800/60">
                                    {nodeList.map((src) => (
                                      <tr key={src.id}>
                                        <td className="px-2 py-2 text-left font-mono font-semibold text-slate-200">
                                          {src.name}
                                        </td>
                                        {nodeList.map((dst) => {
                                          if (src.id === dst.id) {
                                            return (
                                              <td key={dst.id} className="px-2 py-2 text-slate-600">
                                                —
                                              </td>
                                            );
                                          }
                                          const cell = lookup.get(`${src.id}->${dst.id}`);
                                          return (
                                            <td key={dst.id} className="px-2 py-2">
                                              {cell?.reachable ? (
                                                <span className="inline-block rounded bg-emerald-500/20 px-2 py-0.5 font-mono text-emerald-300">
                                                  {cell.latencyMs ? `${cell.latencyMs.toFixed(1)}ms` : 'OK'}
                                                </span>
                                              ) : (
                                                <span
                                                  title={cell?.error || 'unreachable'}
                                                  className="inline-block rounded bg-rose-500/20 px-2 py-0.5 font-mono text-rose-300"
                                                >
                                                  BLOCKED
                                                </span>
                                              )}
                                            </td>
                                          );
                                        })}
                                      </tr>
                                    ))}
                                  </tbody>
                                </table>
                              </div>
                            </>
                          );
                        })()}
                      </div>
                    )}
                  </div>
                </div>
              </div>
            )}
          </>
        )}
      </div>
    </div>
  );
};
