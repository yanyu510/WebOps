export interface User {
  id: string;
  username: string;
  role: 'admin' | 'operator' | 'viewer' | string;
  createdAt: string;
}

export interface Cluster {
  id: string;
  name: string;
  description: string;
  tags: string[];
  hostCount?: number;
  onlineCount?: number;
  createdAt: string;
}

export interface SSHKey {
  id: string;
  name: string;
  keyType: string;
  publicKey: string;
  hasPassphrase: boolean;
  fingerprint: string;
  createdAt: string;
}

export interface Host {
  id: string;
  clusterId: string;
  clusterName?: string;
  name: string;
  host: string;
  port: number;
  username: string;
  authType: 'password' | 'key';
  hasPassword: boolean;
  sshKeyId: string;
  sshKeyName?: string;
  hostKeyFingerprint: string;
  tags: string[];
  osInfo: string;
  kernelInfo: string;
  cpuModel: string;
  cpuCores: number;
  memTotalBytes: number;
  gpuCount: number;
  status: 'online' | 'offline' | 'unknown';
  lastError?: string;
  lastSeenAt?: string;
  createdAt: string;
}

export interface GPUMetric {
  index: number;
  name: string;
  utilPercent: number;
  memUsedMB: number;
  memTotalMB: number;
  tempC: number;
  powerW: number;
  powerLimitW: number;
}

export interface DiskMount {
  device: string;
  mountPoint: string;
  totalBytes: number;
  usedBytes: number;
  usedPct: number;
}

export interface ProcessInfo {
  pid: number;
  user: string;
  cpuPct: number;
  memPct: number;
  command: string;
}

export interface MetricSample {
  id?: number;
  hostId: string;
  timestamp: string;
  cpuPercent: number;
  load1: number;
  load5: number;
  load15: number;
  memUsedBytes: number;
  memTotalBytes: number;
  swapUsedBytes: number;
  swapTotalBytes: number;
  diskUsedBytes: number;
  diskTotalBytes: number;
  netRxBps: number;
  netTxBps: number;
  uptimeSeconds: number;
  gpus?: GPUMetric[];
  mounts?: DiskMount[];
  topProcesses?: ProcessInfo[];
}

export interface HostOverview {
  host: Host;
  metric?: MetricSample;
}

export interface OverviewPayload {
  timestamp: string;
  totalHosts: number;
  onlineHosts: number;
  offlineHosts: number;
  totalCpuCores: number;
  totalMemBytes: number;
  usedMemBytes: number;
  totalGpus: number;
  avgCpuPercent: number;
  hosts: HostOverview[];
}

export interface Playbook {
  id: string;
  name: string;
  category: string;
  description: string;
  script: string;
  isBuiltin: boolean;
  createdAt: string;
}

export interface TaskStepResult {
  index: number;
  title: string;
  command: string;
  status: 'pending' | 'running' | 'success' | 'failed' | 'skipped';
  exitCode: number;
  output: string;
  durationMs: number;
}

export interface TaskHostResult {
  id?: number;
  taskId: string;
  hostId: string;
  hostName: string;
  hostAddr: string;
  status: 'pending' | 'running' | 'success' | 'failed';
  exitCode: number;
  output: string;
  error?: string;
  durationMs: number;
  steps?: TaskStepResult[];
  startedAt?: string;
  finishedAt?: string;
}

export interface TaskRun {
  id: string;
  name: string;
  command: string;
  playbookId?: string;
  createdBy: string;
  status: 'running' | 'completed' | 'partial_failed' | 'failed';
  totalHosts: number;
  successNum: number;
  failedNum: number;
  startedAt: string;
  finishedAt?: string;
  hostResults?: TaskHostResult[];
}

export interface TransferFileItem {
  name: string;
  size: number;
  uploadedBytes?: number;
  chunkSize?: number;
  sha256?: string;
}

export interface TransferHostResult {
  id?: number;
  jobId: string;
  hostId: string;
  hostName: string;
  hostAddr: string;
  status: 'pending' | 'uploading' | 'paused' | 'stopped' | 'post_cmd' | 'success' | 'failed';
  viaRelay?: string;
  sentBytes: number;
  totalBytes: number;
  speedBps: number;
  currentFile?: string;
  postOutput?: string;
  error?: string;
  updatedAt: string;
  finishedAt?: string;
}

export interface TransferJob {
  id: string;
  files: TransferFileItem[];
  targetDir: string;
  conflictPolicy: string;
  fileMode: string;
  postCommand?: string;
  postUseSudo?: boolean;
  relayMode?: 'relay' | 'direct' | string;
  relayHostId?: string;
  relayHostName?: string;
  concurrency?: number;
  uploadedBytes?: number;
  totalBytes: number;
  status:
    | 'uploading_client'
    | 'running'
    | 'paused'
    | 'stopped'
    | 'completed'
    | 'partial_failed'
    | 'failed';
  createdBy: string;
  createdAt: string;
  finishedAt?: string;
  hostResults?: TransferHostResult[];
}

export interface AuditLog {
  id: number;
  userId: string;
  username: string;
  action: string;
  targetType: string;
  targetSummary: string;
  detailJson?: string;
  clientIp: string;
  status: 'success' | 'failed';
  createdAt: string;
}

export interface FileEntry {
  name: string;
  path: string;
  isDir: boolean;
  size: number;
  mode: string;
  modTime: string;
  isLink: boolean;
}

export interface ServiceStatus {
  name: string;
  loadState: string;
  activeState: string;
  subState: string;
  description: string;
}

export interface TerminalHistoryItem {
  id: number;
  hostId: string;
  hostName: string;
  command: string;
  source?: 'webops' | 'remote';
  createdAt?: string;
}

export interface AIConfig {
  provider: 'ollama' | 'openai';
  baseUrl: string;
  model: string;
  apiKey?: string;
  enableThinking: boolean;
  autoStartOllama: boolean;
}

export interface AIBootstrapState {
  running: boolean;
  stage: 'idle' | 'installing_ollama' | 'starting_ollama' | 'pulling_model' | 'done' | 'failed' | string;
  model?: string;
  percent: number;
  message?: string;
  error?: string;
}

export interface AIStatus {
  config: AIConfig;
  ready: boolean;
  activeEngine: 'ollama' | 'openai';
  activeModel: string;
  ollamaAvailable: boolean;
  ollamaInstalled: boolean;
  ollamaPath?: string;
  installedModels: { name: string; size: number }[];
  recommendedModels: {
    name: string;
    sizeLabel: string;
    description: string;
    recommended?: boolean;
  }[];
  bootstrap: AIBootstrapState;
  note?: string;
}

export interface AIChatMessage {
  role: 'user' | 'assistant';
  content: string;
  thinking?: string;
  engine?: string;
  model?: string;
  durationMs?: number;
  attachedTerminal?: boolean;
  autoExecutedCmd?: string;
  blockedCmd?: string;
}

// ---- Network & Firewall ----

export interface NetInterfaceInfo {
  name: string;
  state: string;
  mac?: string;
  mtu?: number;
  ipv4: string[];
  ipv6: string[];
}

export interface NetRouteInfo {
  destination: string;
  gateway?: string;
  device?: string;
  protocol?: string;
  metric?: number;
}

export interface ListeningPortInfo {
  protocol: string;
  bindAddr: string;
  port: number;
  process?: string;
  pid?: number;
  isDocker?: boolean;
  container?: string;
  exposure: 'loopback' | 'protected' | 'public' | 'docker_bypass' | string;
  firewallRef: string;
  riskLevel: 'ok' | 'warn' | 'danger' | string;
  riskReason?: string;
}

export interface DockerPortMapping {
  containerId: string;
  containerName: string;
  image: string;
  hostIp: string;
  hostPort: number;
  containerPort: number;
  protocol: string;
  publicBypass: boolean;
}

export interface TopConnectionPeer {
  remoteIp: string;
  count: number;
  ports: number[];
}

export interface FirewalldZone {
  name: string;
  active: boolean;
  default: boolean;
  target: string;
  interfaces: string[];
  sources: string[];
  services: string[];
  ports: string[];
  forwardPorts: string[];
  richRules: string[];
  masquerade: boolean;
  permanentDiff?: boolean;
}

export interface IPTablesRule {
  index: number;
  table: string;
  chain: string;
  packets: number;
  bytes: number;
  target: string;
  protocol: string;
  inIface?: string;
  outIface?: string;
  source: string;
  dest: string;
  dport?: string;
  sport?: string;
  state?: string;
  comment?: string;
  extra?: string;
  rawSpec: string;
}

export interface IPTablesChain {
  table: string;
  name: string;
  policy?: string;
  packets: number;
  bytes: number;
  isDockerManaged?: boolean;
  managedBy?: 'docker' | 'k8s' | 'cni' | '' | string;
  rules: IPTablesRule[];
}

export interface NFTablesRule {
  handle: number;
  family: string;
  table: string;
  chain: string;
  action: string;
  protocol: string;
  source: string;
  dest: string;
  dport?: string;
  inIface?: string;
  outIface?: string;
  state?: string;
  comment?: string;
  packets: number;
  bytes: number;
  rawExpr: string;
}

export interface NFTablesChain {
  family: string;
  table: string;
  name: string;
  type?: string;
  hook?: string;
  priority?: string;
  policy?: string;
  rules: NFTablesRule[];
}

export interface NFTablesSet {
  name: string;
  type?: string;
  elements: string[];
}

export interface NFTablesTable {
  family: string;
  name: string;
  managedBy?: 'firewalld' | 'k8s' | 'cni' | 'docker' | '' | string;
  chains: NFTablesChain[];
  sets: NFTablesSet[];
}

export interface PendingConfirmState {
  token: string;
  snapshotId?: string;
  expiresAt: string;
  secondsLeft: number;
}

export interface FirewallState {
  hostId: string;
  hostName: string;
  sshPort: number;
  primaryEngine: 'firewalld' | 'nftables' | 'iptables' | 'none' | string;
  firewalldActive: boolean;
  firewalldBackend?: string;
  nftablesAvailable: boolean;
  nftablesActive: boolean;
  iptablesAvailable: boolean;
  iptablesVariant?: string;
  ufwActive: boolean;
  dockerRunning: boolean;
  dockerPersistUnit: boolean;
  k8sDetected: boolean;
  zones: FirewalldZone[];
  nftablesTables: NFTablesTable[];
  iptablesChains: IPTablesChain[];
  dockerPorts: DockerPortMapping[];
  dockerUserRules: IPTablesRule[];
  rawIptablesSave?: string;
  rawFirewalldText?: string;
  rawNftablesRuleset?: string;
  configHash: string;
  activeVersion: number;
  activeSnapshotId?: string;
  drifted: boolean;
  pendingConfirm?: PendingConfirmState | null;
  collectedAt: string;
  warnings?: string[];
}

export interface NetworkOverview {
  hostId: string;
  hostName: string;
  interfaces: NetInterfaceInfo[];
  routes: NetRouteInfo[];
  listeningPorts: ListeningPortInfo[];
  dockerPorts: DockerPortMapping[];
  topPeers: TopConnectionPeer[];
  firewall: FirewallState;
  collectedAt: string;
}

export interface FirewallSnapshot {
  id: string;
  hostId: string;
  version: number;
  label: string;
  note?: string;
  engine: string;
  hasDocker: boolean;
  isActive: boolean;
  configHash: string;
  rawBackup: string;
  parsedJson?: string;
  dockerUserJson?: string;
  source: string;
  createdBy: string;
  createdAt: string;
}

export interface FirewallDiffItem {
  section: string;
  changeType: 'added' | 'removed' | 'modified' | string;
  rule: string;
}

export interface FirewallDiffResult {
  fromLabel: string;
  toLabel: string;
  identical: boolean;
  added: number;
  removed: number;
  items: FirewallDiffItem[];
  fromRaw: string;
  toRaw: string;
}

export interface PacketSimStep {
  stage: string;
  matched: boolean;
  rule?: string;
  action: string;
  detail: string;
}

export interface PacketSimResult {
  finalAction: string;
  matchedRule: string;
  pathType: string;
  summary: string;
  steps: PacketSimStep[];
}

export interface ConnectivityCell {
  fromHostId: string;
  fromHostName: string;
  toHostId: string;
  toHostName: string;
  toAddr: string;
  port: number;
  reachable: boolean;
  latencyMs?: number;
  error?: string;
}

export interface ConnectivityMatrixResult {
  port: number;
  cells: ConnectivityCell[];
}


