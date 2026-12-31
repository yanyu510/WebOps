export interface User {
  id: string;
  username: string;
  role: 'admin' | 'operator' | 'viewer' | string;
  totpEnabled?: boolean;
  recoveryCodesRemaining?: number;
  passkeyOnly?: boolean;
  idleTimeoutSec?: number;
  accessTokenTtlSec?: number;
  createdAt: string;
}

export interface Passkey {
  id: string;
  userId: string;
  name: string;
  credentialId: string;
  alg: number;
  aaguid?: string;
  signCount: number;
  transports: string[];
  backupEligible: boolean;
  backupState: boolean;
  createdAt: string;
  lastUsedAt?: string | null;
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
  dockerPersistMode?: 'webops' | 'system' | 'none' | string;
  iptablesPersistEnabled?: boolean;
  iptablesPersistMode?: 'firewalld' | 'ufw' | 'netfilter-persistent' | 'iptables-service' | 'webops' | 'none' | string;
  nftablesPersistEnabled?: boolean;
  nftablesPersistMode?: 'webops' | 'nftables.service' | 'none' | string;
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
  rawSize?: number;
  rawBackup?: string;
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

export interface DockerConntrackContainer {
  id: string;
  name: string;
  image?: string;
  network?: string;
  ips: string[];
  state?: string;
}

export interface DockerConntrackNetwork {
  name: string;
  driver?: string;
  subnet: string;
  gateway?: string;
}

export interface ConntrackEntry {
  id: string;
  ctId?: string;
  family: 'ipv4' | 'ipv6' | string;
  protocol: string;
  protoNum?: number;
  timeout: number;
  state?: string;
  origSrc: string;
  origDst: string;
  origSport?: number;
  origDport?: number;
  replySrc: string;
  replyDst: string;
  replySport?: number;
  replyDport?: number;
  icmpType?: number;
  icmpCode?: number;
  icmpId?: number;
  hasIcmp?: boolean;
  packetsOrig?: number;
  bytesOrig?: number;
  packetsReply?: number;
  bytesReply?: number;
  flags?: string[];
  mark?: string;
  zone?: number;
  use?: number;
  rawLine: string;
  isDocker: boolean;
  natType: 'NONE' | 'DNAT' | 'SNAT' | 'DNAT+SNAT' | string;
  containerId?: string;
  containerName?: string;
  dockerNetwork?: string;
  linkSummary?: string;
  isZombie: boolean;
  zombieLevel?: 'critical' | 'warn' | string;
  zombieReasons?: string[];
  deadIps?: string[];
}

export interface ConntrackSummary {
  totalTableCount: number;
  tableMax: number;
  returnedCount: number;
  dockerCount: number;
  zombieCount: number;
  deadIpCount: number;
  unrepliedCount: number;
  staleTcpCount: number;
  natCount: number;
  truncated: boolean;
}

export interface ConntrackListResult {
  hostId: string;
  os: string;
  source: 'conntrack' | 'netlink_helper' | 'proc_nf_conntrack' | 'unsupported' | 'unavailable' | string;
  toolAvailable: boolean;
  dockerRunning: boolean;
  dockerOnly: boolean;
  summary: ConntrackSummary;
  networks: DockerConntrackNetwork[];
  containers: DockerConntrackContainer[];
  entries: ConntrackEntry[];
  warnings: string[];
  collectedAt: string;
}

export interface ConntrackTuple {
  family?: string;
  protocol: string;
  origSrc: string;
  origDst: string;
  origSport?: number;
  origDport?: number;
  replySrc?: string;
  replyDst?: string;
  replySport?: number;
  replyDport?: number;
  icmpType?: number;
  icmpCode?: number;
  icmpId?: number;
  hasIcmp?: boolean;
  zone?: number;
}

export interface ConntrackActionResult {
  ok: boolean;
  deleted?: number;
  updated?: number;
  failed?: number;
  command?: string;
  output?: string;
  errors?: string[];
}

// ---------- Middleware & Database Studio ----------

export type MWCategory = 'database' | 'redis' | 'kafka';
export type MWEngine = 'mysql' | 'starrocks' | 'postgres' | 'sqlite' | 'clickhouse' | 'redis' | 'kafka';
export type MWExecMode = 'host' | 'docker' | 'podman' | 'local';

export interface MiddlewareConnection {
  id: string;
  name: string;
  category: MWCategory;
  engine: MWEngine;
  hostId: string;
  hostName?: string;
  execMode: MWExecMode;
  containerName?: string;
  cliPath?: string;
  cliCandidates: string[];
  targetHost: string;
  targetPort: number;
  databaseName?: string;
  username?: string;
  hasPassword: boolean;
  optionsJson?: string;
  hasExtraSecret: boolean;
  readOnly: boolean;
  tags: string[];
  lastStatus: 'unknown' | 'ok' | 'error' | string;
  lastVersion?: string;
  lastError?: string;
  createdAt: string;
  updatedAt: string;
}

export interface MWContainerPort {
  hostIp?: string;
  hostPort?: number;
  containerPort: number;
  protocol?: string;
}

export type MWDiscoveryMatchMode = 'any' | 'cli' | 'keyword' | 'port';

export interface MWDiscoveryRule {
  engine: MWEngine;
  category: MWCategory;
  enabled: boolean;
  matchMode: MWDiscoveryMatchMode;
  binaries: string[];
  searchDirs: string[];
  keywords: string[];
  ports: number[];
  defaultPort: number;
}

export interface MWDiscoveryConfig {
  scanHost: boolean;
  scanContainers: boolean;
  maxContainers: number;
  rules: MWDiscoveryRule[];
}

export interface MWDiscoveredCLI {
  engine: MWEngine;
  category: MWCategory;
  execMode: MWExecMode;
  containerName?: string;
  containerImage?: string;
  containerPorts?: MWContainerPort[];
  path: string;
  version?: string;
  portHint?: number;
  kcatPath?: string;
  matchedBy?: string[];
}

export interface MWDiscoveryResult {
  hostId: string;
  hostName: string;
  execMode: MWExecMode;
  dockerAvailable: boolean;
  podmanAvailable: boolean;
  listeningPorts: number[];
  items: MWDiscoveredCLI[];
  discoveredAt?: string;
  cached?: boolean;
}

export interface MWTestResult {
  success: boolean;
  version?: string;
  latencyMs: number;
  detail?: string;
  error?: string;
}

export interface MWCLIOption {
  flag: string;
  shortFlag?: string;
  valueHint?: string;
  takesValue: boolean;
  description?: string;
  source?: 'detected' | 'builtin';
}

export interface MWCLIOptionsResult {
  engine: MWEngine;
  cliPath: string;
  version?: string;
  detected: boolean;
  options: MWCLIOption[];
  warning?: string;
}

export interface MWQueryHistory {
  id: number;
  connectionId: string;
  category: string;
  databaseName?: string;
  queryText: string;
  durationMs: number;
  rowCount: number;
  status: string;
  error?: string;
  createdBy: string;
  createdAt: string;
}

export interface MWSavedQuery {
  id: string;
  connectionId: string;
  name: string;
  category: string;
  databaseName?: string;
  queryText: string;
  description?: string;
  createdBy: string;
  createdAt: string;
  updatedAt: string;
}

export interface SQLTableInfo {
  name: string;
  type: string;
  engine?: string;
  rows: number;
  sizeBytes: number;
  comment?: string;
}

export interface SQLColumnMeta {
  name: string;
  type: string;
  nullable: boolean;
  key?: string;
  default?: string;
  extra?: string;
  comment?: string;
}

export interface SQLIndexMeta {
  name: string;
  columns: string[];
  unique: boolean;
  type?: string;
}

export interface SQLTableDetail {
  database: string;
  table: string;
  columns: SQLColumnMeta[];
  indexes: SQLIndexMeta[];
  ddl: string;
}

export interface SQLQueryResult {
  columns: string[];
  rows: any[][];
  rowCount: number;
  truncated: boolean;
  hasMore: boolean;
  affectedRows: number;
  durationMs: number;
  message?: string;
  page: number;
  pageSize: number;
}

export interface SQLImportResult {
  success: boolean;
  insertedRows: number;
  failedRows: number;
  durationMs: number;
  message?: string;
  errors?: string[];
}

export interface RedisKeyItem {
  key: string;
  type: string;
  ttl: number;
  length: number;
}

export interface RedisScanResult {
  cursor: string;
  keys: RedisKeyItem[];
  done: boolean;
  db: number;
}

export interface RedisKeyDetail {
  key: string;
  type: string;
  ttl: number;
  length: number;
  value: any;
}

export interface RedisInfoSummary {
  version: string;
  mode: string;
  uptimeSec: number;
  connectedClients: number;
  usedMemoryHuman: string;
  usedMemoryBytes: number;
  hitRate: number;
  totalKeys: number;
  keyspace: Record<string, string>;
  sections: Record<string, Record<string, string>>;
  slowlog: { id: number; timestamp: number; durationUs: number; command: string }[];
}

export interface KafkaBrokerInfo {
  id: string;
  endpoint: string;
  rack?: string;
  version?: string;
  isController?: boolean;
}

export interface KafkaClusterInfo {
  brokers: KafkaBrokerInfo[];
  clusterId?: string;
  mode?: string;
  hasKcat: boolean;
  binDir?: string;
}

export interface KafkaTopicSummary {
  name: string;
  partitions: number;
  replicationFactor: number;
  internal: boolean;
  approxMessages: number;
}

export interface KafkaPartitionInfo {
  partition: number;
  leader: number;
  replicas: number[];
  isr: number[];
  earliestOffset: number;
  latestOffset: number;
  messages: number;
}

export interface KafkaTopicDetail {
  name: string;
  partitions: KafkaPartitionInfo[];
  configs: Record<string, string>;
  totalMessages: number;
}

export interface KafkaGroupSummary {
  groupId: string;
  state?: string;
  members: number;
  topics: string[];
  totalLag: number;
}

export interface KafkaGroupOffsetRow {
  group: string;
  topic: string;
  partition: number;
  currentOffset: number;
  logEndOffset: number;
  lag: number;
  consumerId?: string;
  host?: string;
  clientId?: string;
}

export interface KafkaOffsetResetResult {
  group: string;
  topic: string;
  executed: boolean;
  rows: { topic: string; partition: number; newOffset: number }[];
  rawOutput?: string;
}

export interface KafkaMessage {
  topic: string;
  partition: number;
  offset: number;
  timestamp?: string;
  key?: string;
  value: string;
  headers?: Record<string, string>;
}

export interface KafkaBenchResult {
  mode: string;
  topic: string;
  records: number;
  recordsPerSec: number;
  mbPerSec: number;
  avgLatencyMs: number;
  maxLatencyMs: number;
  p50Ms: number;
  p95Ms: number;
  p99Ms: number;
  durationMs: number;
  rawSummary?: string;
}

// ---- Network Debugging & Packet Analysis (NetDebug Studio) ----

export interface NetDebugToolItem {
  name: string;
  available: boolean;
  path?: string;
  category: 'capture' | 'socket' | 'protocol' | 'diag' | 'speed' | string;
  installPkg?: string;
}

export interface NetDebugContainerTarget {
  runtime: string;
  id: string;
  name: string;
  image: string;
  pid: number;
}

export interface NetDebugToolsReport {
  hostId: string;
  hostName: string;
  os?: string;
  arch?: string;
  goHelperAvailable?: boolean;
  packageManager: string;
  isRoot: boolean;
  canSudo: boolean;
  sudoError?: string;
  captureEngine: string; // tcpdump | dumpcap | tshark | go_af_packet | go_bpf | none
  captureNote: string;
  interfaces: string[];
  containers: NetDebugContainerTarget[];
  tools: NetDebugToolItem[];
  checkedAt: string;
}

export interface NetDebugCaptureRecord {
  id: string;
  name: string;
  hostId: string;
  hostName: string;
  source: 'live' | 'upload' | string;
  interface: string;
  containerName?: string;
  bpf: string;
  engine: string;
  status: 'running' | 'completed' | 'stopped' | 'error' | string;
  packetCount: number;
  byteCount: number;
  durationMs: number;
  fileFormat: 'pcap' | 'pcapng' | string;
  linkType: number;
  error?: string;
  createdBy: string;
  createdAt: string;
  finishedAt?: string;
}

export interface NetDebugBatchHostTarget {
  hostId: string;
  hostName: string;
  hostAddr: string;
  clusterId?: string;
  status: string;
  arch?: string;
  goHelperAvailable: boolean;
  captureEngine: string;
  isRoot: boolean;
  canSudo: boolean;
  defaultUseSudo: boolean;
  sudoError?: string;
  interfaces: string[];
  containers: NetDebugContainerTarget[];
  error?: string;
}

export interface NetDebugBatchCaptureTargetSpec {
  hostId: string;
  interface?: string;
  containerName?: string;
  containerRuntime?: string;
  bpf?: string;
  useSudo?: boolean;
  name?: string;
}

export interface NetDebugBatchStartResult {
  batchId: string;
  started: number;
  failed: number;
  results: {
    target: NetDebugBatchCaptureTargetSpec;
    capture?: NetDebugCaptureRecord;
    error?: string;
  }[];
}

export interface PacketField {
  name: string;
  value: string;
  offset: number;
  length: number;
}

export interface PacketLayer {
  name: string;
  summary: string;
  offset: number;
  length: number;
  fields: PacketField[];
}

export interface DecodedPacket {
  number: number;
  timestamp: string;
  relativeSec: number;
  capturedLen: number;
  originalLen: number;
  linkType: number;
  srcIp: string;
  dstIp: string;
  srcPort?: number;
  dstPort?: number;
  transport?: string;
  protocol: string;
  info: string;
  tcpFlags?: string;
  streamId: number;
  anomaly?: string;
  severity?: 'normal' | 'warn' | 'error' | string;
  duplicate?: boolean;
  layers?: PacketLayer[];
  rawHex?: string;
  payloadText?: string;
}

export interface CaptureStats {
  totalPackets: number;
  totalBytes: number;
  durationSec: number;
  protocols: { protocol: string; packets: number; bytes: number; percent: number }[];
  topTalkers: { srcIp: string; dstIp: string; protocol: string; packets: number; bytes: number }[];
  tcpAnomalies: {
    retransmissions: number;
    outOfOrder: number;
    rstCount: number;
    zeroWindow: number;
    avgHandshakeMs: number;
    handshakeCount: number;
  };
}

export interface PathGraphContainerInfo {
  id?: string;
  name: string;
  image?: string;
  status?: string;
  network?: string;
  runtime?: string;
  ports?: string[];
}

export interface PathGraphNATInfo {
  type: 'dnat' | 'snat' | string;
  viaHostIp?: string;
  hostPort?: number;
  targetPort?: number;
  targetIp?: string;
  targetName?: string;
  origSources?: string[];
  bridgeNetwork?: string;
}

export interface PathGraphNode {
  id: string;
  label: string;
  zone: 'local' | 'gateway' | 'docker' | 'lan' | 'external' | string;
  role: 'client' | 'hub' | 'server' | string;
  status: 'ok' | 'warn' | 'error' | string;
  inPackets: number;
  outPackets: number;
  inBytes: number;
  outBytes: number;
  services?: string[];
  errorCount: number;
  warnCount: number;
  estHops: number;
  container?: PathGraphContainerInfo;
  bridgeNetwork?: string;
}

export interface PathGraphIssue {
  code: string;
  severity: 'error' | 'warn' | string;
  count: number;
  titleZh: string;
  titleEn: string;
  detailZh: string;
  detailEn: string;
  samplePackets?: number[];
  displayFilter: string;
}

export interface PathGraphEdge {
  id: string;
  source: string;
  target: string;
  sourceContainer?: PathGraphContainerInfo;
  targetContainer?: PathGraphContainerInfo;
  bidirectional: boolean;
  packets: number;
  bytes: number;
  protocols: string[];
  targetPorts?: number[];
  streamCount: number;
  status: 'ok' | 'warn' | 'error' | string;
  avgHandshakeMs?: number;
  estHops: number;
  retransCount?: number;
  retransPct?: number;
  outOfOrderCount?: number;
  outOfOrderPct?: number;
  outOfOrderSamples?: number[];
  rstCount?: number;
  unansweredSyns?: number;
  issues?: PathGraphIssue[];
  nat?: PathGraphNATInfo;
  displayFilter: string;
  problemFilter?: string;
}

export interface PathGraphFinding {
  edgeId: string;
  source: string;
  target: string;
  sourceContainer?: string;
  targetContainer?: string;
  code: string;
  severity: 'error' | 'warn' | string;
  count: number;
  titleZh: string;
  titleEn: string;
  detailZh: string;
  detailEn: string;
  displayFilter: string;
  samplePackets?: number[];
}

export interface CapturePathGraph {
  hostId?: string;
  hostName?: string;
  totalPackets: number;
  dedupedDuplicates?: number;
  totalNodes: number;
  totalEdges: number;
  dockerNodes?: number;
  errorEdges: number;
  warnEdges: number;
  okEdges: number;
  localIpHint?: string;
  truncated?: boolean;
  nodes: PathGraphNode[];
  edges: PathGraphEdge[];
  findings: PathGraphFinding[];
}

export interface TCPStreamResult {
  streamId: number;
  clientAddr: string;
  serverAddr: string;
  packetCount: number;
  clientBytes: number;
  serverBytes: number;
  segments: {
    packetNumber: number;
    timestamp: string;
    direction: 'client' | 'server' | string;
    src: string;
    dst: string;
    length: number;
    text: string;
    hex: string;
  }[];
}

export interface NetDebugSocketEntry {
  protocol: string;
  state: string;
  localAddr: string;
  localPort: number;
  remoteAddr: string;
  remotePort: number;
  recvQ: number;
  sendQ: number;
  pid?: number;
  process?: string;
  rttMs?: number;
  cwnd?: number;
  retrans?: number;
}

export interface NetDebugSocketResult {
  hostId: string;
  hostName: string;
  engine: string;
  stateCounts: Record<string, number>;
  total: number;
  sockets: NetDebugSocketEntry[];
  collectedAt: string;
}

export interface NetDebugPortScanResult {
  hostId: string;
  target: string;
  protocol: string;
  engine: string;
  durationMs: number;
  openCount: number;
  results: {
    port: number;
    protocol: string;
    open: boolean;
    status: string;
    latencyMs: number;
    service?: string;
    banner?: string;
    error?: string;
  }[];
}

export interface NetDebugEchoSession {
  id: string;
  hostId: string;
  hostName: string;
  protocol: string;
  bindAddr: string;
  port: number;
  engine: string;
  status: string;
  hits: number;
  logs: string[];
  startedAt: string;
  expiresAt: string;
  error?: string;
}

export interface NetDebugHTTPResult {
  engine: string;
  statusCode: number;
  statusText: string;
  headers: Record<string, string>;
  rawHeaders: string;
  body: string;
  bodyTruncated: boolean;
  timing: {
    dnsMs: number;
    tcpMs: number;
    tlsMs: number;
    ttfbMs: number;
    transferMs: number;
    totalMs: number;
    remoteIp?: string;
    httpVersion?: string;
    redirectNum?: number;
    sizeDownload: number;
  };
  curlCommand: string;
  error?: string;
}

export interface NetDebugTLSResult {
  engine: string;
  target: string;
  port: number;
  sni: string;
  tlsVersion: string;
  cipherSuite: string;
  handshakeMs: number;
  verified: boolean;
  verifyError?: string;
  certificates: {
    subject: string;
    issuer: string;
    notBefore: string;
    notAfter: string;
    daysRemaining: number;
    expired: boolean;
    sans: string[];
    serial?: string;
  }[];
  error?: string;
}

export interface NetDebugDNSResult {
  engine: string;
  domain: string;
  type: string;
  server: string;
  status: string;
  latencyMs: number;
  records: { name: string; ttl: number; class: string; type: string; value: string }[];
  rawOutput: string;
  error?: string;
}

export interface NetDebugRawResult {
  engine: string;
  protocol: string;
  connected: boolean;
  connectMs: number;
  totalMs: number;
  bytesSent: number;
  bytesRecv: number;
  responseText: string;
  responseHex: string;
  error?: string;
}

export interface NetDebugSIPResult {
  engine: string;
  transport: string;
  target: string;
  port: number;
  method: string;
  requestUri: string;
  statusCode: number;
  statusText: string;
  initialStatus?: number;
  authChallenged?: boolean;
  latencyMs: number;
  callId?: string;
  server?: string;
  allow?: string;
  supported?: string;
  headers?: Record<string, string>;
  body?: string;
  requestRaw?: string;
  responseRaw?: string;
  error?: string;
}

export interface NetDebugPathResult {
  engine: string;
  mode: string;
  target: string;
  reachable: boolean;
  lossPct: number;
  avgMs: number;
  minMs: number;
  maxMs: number;
  discoveredMtu?: number;
  hops?: {
    hop: number;
    host: string;
    lossPct: number;
    sent: number;
    lastMs: number;
    avgMs: number;
    bestMs: number;
    worstMs: number;
    stdevMs: number;
  }[];
  rawOutput: string;
  error?: string;
}

export interface NetDebugKernelResult {
  hostId: string;
  hostName: string;
  engine: string;
  interfaces: {
    name: string;
    rxBytes: number;
    rxPackets: number;
    rxErrs: number;
    rxDrop: number;
    txBytes: number;
    txPackets: number;
    txErrs: number;
    txDrop: number;
  }[];
  tcpStats: Record<string, number>;
  udpStats: Record<string, number>;
  conntrackCount: number;
  conntrackMax: number;
  conntrackPct: number;
  sysctl: Record<string, string>;
  alerts: {
    severity: 'ok' | 'warn' | 'danger' | string;
    category: string;
    metric: string;
    value: string;
    message: string;
  }[];
  collectedAt: string;
}

export interface NetDebugBandwidthResult {
  clientHostId: string;
  clientHostName: string;
  serverHostId: string;
  serverHostName: string;
  engine: string;
  port: number;
  durationSec: number;
  bytesSent: number;
  mbps: number;
  retransmits?: number;
  rawOutput?: string;
  error?: string;
}

export interface NetDebugSavedProbe {
  id: string;
  name: string;
  kind: 'http' | 'tls' | 'dns' | 'sip' | 'raw' | string;
  hostId?: string;
  configJson: string;
  createdBy: string;
  createdAt: string;
  updatedAt: string;
}

export interface NetDebugProtoServerMessage {
  seq: number;
  timestamp: string;
  remoteAddr: string;
  protocol: 'http' | 'tls' | 'dns' | 'sip' | 'raw' | string;
  transport: string;
  method?: string;
  target?: string;
  summary?: string;
  statusCode?: number;
  statusText?: string;
  authStatus?: 'none' | 'challenged' | 'authenticated' | 'failed' | string;
  meta?: Record<string, string>;
  requestRaw?: string;
  responseRaw?: string;
  error?: string;
}

export interface NetDebugProtoServerSession {
  id: string;
  hostId: string;
  hostName: string;
  protocol: 'http' | 'tls' | 'dns' | 'sip' | 'raw' | string;
  transport: string;
  bindAddr: string;
  port: number;
  listenAddr: string;
  engine: string;
  status: 'running' | 'stopped' | 'completed' | 'error' | string;
  hits: number;
  messages: NetDebugProtoServerMessage[];
  error?: string;
  startedAt: string;
  expiresAt: string;
  serverId?: string;
  realm?: string;
  requireAuth?: boolean;
  responseCode?: number;
}

// ---------- Online High-CPU, Flame Graph & High-Memory / Leak Diagnostics ----------

export interface CPUBreakdown {
  totalPct: number;
  userPct: number;
  sysPct: number;
  iowaitPct: number;
  irqPct: number;
  softirqPct: number;
  stealPct: number;
  idlePct: number;
}

export interface CoreCPUStat {
  core: number;
  totalPct: number;
  userPct: number;
  sysPct: number;
  iowaitPct: number;
}

export interface MemoryBreakdown {
  totalBytes: number;
  availableBytes: number;
  usedBytes: number;
  anonBytes: number;
  cacheBytes: number;
  buffersBytes: number;
  slabBytes: number;
  sReclaimableBytes: number;
  sUnreclaimBytes: number;
  shmemBytes: number;
  swapTotalBytes: number;
  swapUsedBytes: number;
}

export interface OOMEvent {
  timestamp?: string;
  process?: string;
  pid?: number;
  rawLine: string;
}

export interface PerfProcess {
  pid: number;
  ppid: number;
  user: string;
  comm: string;
  state: string;
  cpuPct: number;
  userCpuPct: number;
  sysCpuPct: number;
  memPct: number;
  rssBytes: number;
  vszBytes: number;
  swapBytes: number;
  oomScore: number;
  threads: number;
  nice: number;
  runtime: 'java' | 'go' | 'python' | 'node' | 'mysql' | 'redis' | 'nginx' | 'postgres' | 'native' | string;
  containerId?: string;
  containerName?: string;
  cmdline: string;
}

export interface ProfilerToolsAvailability {
  perf: boolean;
  strace: boolean;
  jstack: boolean;
  jstat: boolean;
  jcmd: boolean;
  jmap: boolean;
  asprof: boolean;
  pyspy: boolean;
  curl: boolean;
  docker: boolean;
}

export interface HostPerfOverview {
  hostId: string;
  hostName: string;
  os: string;
  cpuCores: number;
  sampleSec: number;
  cpu: CPUBreakdown;
  perCore: CoreCPUStat[];
  contextSwSec: number;
  procsRunning: number;
  procsBlocked: number;
  load1: number;
  load5: number;
  load15: number;
  memory: MemoryBreakdown;
  oomEvents: OOMEvent[];
  processes: PerfProcess[];
  tools: ProfilerToolsAvailability;
  warnings: string[];
  collectedAt: string;
}

export interface PerfThread {
  tid: number;
  hexTid: string;
  name: string;
  state: string;
  cpuPct: number;
  userCpuPct: number;
  sysCpuPct: number;
  volCtx: number;
  nonVolCtx: number;
}

export interface ProcessMemRegion {
  name: string;
  kind: 'heap' | 'anon' | 'stack' | 'lib' | 'deleted' | 'file' | string;
  rssKb: number;
  pssKb: number;
  privateDirtyKb: number;
  swapKb: number;
  count: number;
}

export interface ProcessMemoryDetail {
  rssKb: number;
  pssKb: number;
  privateDirtyKb: number;
  privateCleanKb: number;
  sharedDirtyKb: number;
  anonKb: number;
  shmemKb: number;
  swapKb: number;
  vmPeakKb: number;
  vmSizeKb: number;
  vmHwmKb: number;
  regions: ProcessMemRegion[];
}

export interface ProcessCgroupStats {
  cpuThrottledCount: number;
  cpuThrottledUsec: number;
  memCurrentBytes: number;
  memMaxBytes: number;
  memOomKills: number;
}

export interface ProcessDetailResult {
  hostId: string;
  pid: number;
  ppid: number;
  user: string;
  comm: string;
  state: string;
  nice: number;
  exe?: string;
  cwd?: string;
  cmdline: string;
  runtime: string;
  containerId?: string;
  containerName?: string;
  wchan?: string;
  threadCount: number;
  oomScore: number;
  readBytes: number;
  writeBytes: number;
  fdCount: number;
  fdLimit?: string;
  fdByType: Record<string, number>;
  deletedFiles: string[];
  threads: PerfThread[];
  memory: ProcessMemoryDetail;
  cgroup: ProcessCgroupStats;
  warnings: string[];
  collectedAt: string;
}

export interface FoldedStack {
  stack: string;
  samples: number;
}

export interface FlameHotspot {
  frame: string;
  selfSamples: number;
  selfPct: number;
  totalSamples: number;
  totalPct: number;
}

export interface ProcessProfileResult {
  kind: string;
  pid: number;
  engine: string;
  durationMs: number;
  totalSamples?: number;
  stacks?: FoldedStack[];
  hotspots?: FlameHotspot[];
  output: string;
  truncated?: boolean;
  warnings?: string[];
  collectedAt: string;
}

// ---- Docker Studio (Phase 1) ----

export interface DockerPortBinding {
  hostIp?: string;
  hostPort?: string;
  containerPort: string;
  protocol: string;
}

export interface DockerContainerSummary {
  id: string;
  fullId: string;
  name: string;
  image: string;
  state: 'running' | 'exited' | 'paused' | 'restarting' | 'created' | 'dead' | string;
  status: string;
  health?: 'healthy' | 'unhealthy' | 'starting' | '' | string;
  createdAt: string;
  ports?: string;
  portBindings: DockerPortBinding[];
  networks: string[];
  composeProject?: string;
  composeService?: string;
  command?: string;
  size?: string;
}

export interface DockerOverview {
  hostId: string;
  hostName: string;
  available: boolean;
  running: boolean;
  engineVersion?: string;
  apiVersion?: string;
  serverOs?: string;
  arch?: string;
  storageDriver?: string;
  containersTotal: number;
  containersRunning: number;
  containersPaused: number;
  containersStopped: number;
  containersUnhealthy: number;
  imagesCount: number;
  networksCount: number;
  volumesCount: number;
  containers: DockerContainerSummary[];
  error?: string;
  collectedAt: string;
}

export interface DockerContainerStatsItem {
  id: string;
  name: string;
  cpuPerc: number;
  memUsageBytes: number;
  memLimitBytes: number;
  memPerc: number;
  memUsageStr: string;
  netRxBytes: number;
  netTxBytes: number;
  netIoStr: string;
  blockReadBytes: number;
  blockWriteBytes: number;
  blockIoStr: string;
  pids: number;
}

export interface DockerEnvVar {
  key: string;
  value: string;
  sensitive: boolean;
}

export interface DockerContainerMount {
  type: string;
  source: string;
  destination: string;
  mode?: string;
  rw: boolean;
}

export interface DockerContainerNetAttachment {
  name: string;
  networkId?: string;
  ipAddress?: string;
  gateway?: string;
  macAddress?: string;
  aliases?: string[];
}

export interface DockerHealthLogEntry {
  start: string;
  end: string;
  exitCode: number;
  output: string;
}

export interface DockerContainerDetail {
  id: string;
  fullId: string;
  name: string;
  image: string;
  imageId?: string;
  created: string;
  state: string;
  status: string;
  running: boolean;
  paused: boolean;
  restarting: boolean;
  oomKilled: boolean;
  dead: boolean;
  pid: number;
  exitCode: number;
  error?: string;
  startedAt?: string;
  finishedAt?: string;
  restartCount: number;
  healthStatus?: string;
  healthLogs?: DockerHealthLogEntry[];
  restartPolicy?: string;
  restartMaxRetry?: number;
  hostname?: string;
  workingDir?: string;
  user?: string;
  entrypoint?: string[];
  cmd?: string[];
  env: DockerEnvVar[];
  labels: Record<string, string>;
  mounts: DockerContainerMount[];
  ports: DockerPortBinding[];
  networks: DockerContainerNetAttachment[];
  memoryLimit: number;
  nanoCpus: number;
  privileged: boolean;
  networkMode?: string;
  rawJson?: string;
}

export interface DockerContainerActionResponse {
  action: string;
  total: number;
  success: number;
  failed: number;
  results: {
    id: string;
    success: boolean;
    output?: string;
    error?: string;
  }[];
}

export interface DockerContainerFileEntry {
  name: string;
  path: string;
  isDir: boolean;
  isSymlink: boolean;
  linkTarget?: string;
  size: number;
  mode: string;
  modTime: string;
}

export interface DockerNetworkContainerEndpoint {
  containerId: string;
  name: string;
  ipv4Address?: string;
  ipv6Address?: string;
  macAddress?: string;
}

export interface DockerNetwork {
  id: string;
  shortId: string;
  name: string;
  driver: string;
  scope: string;
  internal: boolean;
  attachable: boolean;
  enableIpv6: boolean;
  created?: string;
  subnet?: string;
  gateway?: string;
  ipRange?: string;
  containers: DockerNetworkContainerEndpoint[];
  labels?: Record<string, string>;
  isBuiltin: boolean;
}




