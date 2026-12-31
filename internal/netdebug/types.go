package netdebug

import "time"

// CaptureRecord represents metadata for a live or uploaded .pcap/.pcapng capture stored on disk.
type CaptureRecord struct {
	ID            string    `json:"id"`
	Name          string    `json:"name"`
	HostID        string    `json:"hostId"`
	HostName      string    `json:"hostName"`
	Source        string    `json:"source"` // "live" | "upload"
	Interface     string    `json:"interface"`
	ContainerName string    `json:"containerName,omitempty"`
	BPF           string    `json:"bpf"`
	Engine        string    `json:"engine"` // "tcpdump" | "dumpcap" | "tshark" | "python3_af_packet" | "upload"
	Status        string    `json:"status"` // "running" | "completed" | "stopped" | "error"
	PacketCount   int       `json:"packetCount"`
	ByteCount     int64     `json:"byteCount"`
	DurationMs    int64     `json:"durationMs"`
	FilePath      string    `json:"-"`
	FileFormat    string    `json:"fileFormat"` // "pcap" | "pcapng"
	LinkType      uint32    `json:"linkType"`
	Error         string    `json:"error,omitempty"`
	CreatedBy     string    `json:"createdBy"`
	CreatedAt     time.Time `json:"createdAt"`
	FinishedAt    time.Time `json:"finishedAt,omitempty"`
}

// StartCaptureRequest configures a remote live packet capture session.
type StartCaptureRequest struct {
	HostID        string `json:"hostId" binding:"required"`
	Name          string `json:"name,omitempty"`
	Interface     string `json:"interface,omitempty"`     // default "any"
	ContainerName string `json:"containerName,omitempty"` // optional docker/podman container netns
	ContainerRT   string `json:"containerRuntime,omitempty"`
	BPF           string `json:"bpf,omitempty"`
	Snaplen       int    `json:"snaplen,omitempty"`     // default 1600 (0 or >=65535 -> 65535)
	MaxPackets    int    `json:"maxPackets,omitempty"`  // default 2000, max 20000
	MaxDurationS  int    `json:"maxDurationSec,omitempty"` // default 60, max 600
	MaxBytesMB    int    `json:"maxBytesMB,omitempty"`  // default 25, max 100
	ExcludeSSH    *bool  `json:"excludeSsh,omitempty"`  // default true
	UseSudo       *bool  `json:"useSudo,omitempty"`
	Engine        string `json:"engine,omitempty"`      // "auto" | "tcpdump" | "go_helper"
}

// ---- Multi-Host & Multi-Container Batch Capture ----

type BatchHostTarget struct {
	HostID            string               `json:"hostId"`
	HostName          string               `json:"hostName"`
	HostAddr          string               `json:"hostAddr"`
	ClusterID         string               `json:"clusterId,omitempty"`
	Status            string               `json:"status"`
	Arch              string               `json:"arch,omitempty"`
	GoHelperAvailable bool                 `json:"goHelperAvailable"`
	CaptureEngine     string               `json:"captureEngine"`
	IsRoot            bool                 `json:"isRoot"`
	CanSudo           bool                 `json:"canSudo"`
	DefaultUseSudo    bool                 `json:"defaultUseSudo"`
	SudoError         string               `json:"sudoError,omitempty"`
	Interfaces        []string             `json:"interfaces"`
	Containers        []ContainerNetTarget `json:"containers"`
	Error             string               `json:"error,omitempty"`
}

type BatchCaptureTargetSpec struct {
	HostID        string `json:"hostId" binding:"required"`
	Interface     string `json:"interface,omitempty"`
	ContainerName string `json:"containerName,omitempty"`
	ContainerRT   string `json:"containerRuntime,omitempty"`
	BPF           string `json:"bpf,omitempty"`
	UseSudo       *bool  `json:"useSudo,omitempty"`
	Name          string `json:"name,omitempty"`
}

type BatchStartCaptureRequest struct {
	Targets      []BatchCaptureTargetSpec `json:"targets" binding:"required"`
	BPF          string                   `json:"bpf,omitempty"`
	Snaplen      int                      `json:"snaplen,omitempty"`
	MaxPackets   int                      `json:"maxPackets,omitempty"`
	MaxDurationS int                      `json:"maxDurationSec,omitempty"`
	MaxBytesMB   int                      `json:"maxBytesMB,omitempty"`
	ExcludeSSH   *bool                    `json:"excludeSsh,omitempty"`
	Engine       string                   `json:"engine,omitempty"`
}

type BatchStartCaptureItem struct {
	Target  BatchCaptureTargetSpec `json:"target"`
	Capture *CaptureRecord         `json:"capture,omitempty"`
	Error   string                 `json:"error,omitempty"`
}

type BatchStartCaptureResult struct {
	BatchID string                  `json:"batchId"`
	Started int                     `json:"started"`
	Failed  int                     `json:"failed"`
	Results []BatchStartCaptureItem `json:"results"`
}

// PacketField represents a single decoded protocol field with byte range for Hex highlight.
type PacketField struct {
	Name   string `json:"name"`
	Value  string `json:"value"`
	Offset int    `json:"offset"`
	Length int    `json:"length"`
}

// PacketLayer represents one protocol layer in the Wireshark-style protocol tree.
type PacketLayer struct {
	Name    string        `json:"name"`
	Summary string        `json:"summary"`
	Offset  int           `json:"offset"`
	Length  int           `json:"length"`
	Fields  []PacketField `json:"fields"`
}

// DecodedPacket is a single packet parsed from PCAP/PCAPNG.
type DecodedPacket struct {
	Number       int           `json:"number"`
	Timestamp    time.Time     `json:"timestamp"`
	RelativeSec  float64       `json:"relativeSec"`
	CapturedLen  int           `json:"capturedLen"`
	OriginalLen  int           `json:"originalLen"`
	LinkType     uint32        `json:"linkType"`
	SrcIP        string        `json:"srcIp"`
	DstIP        string        `json:"dstIp"`
	SrcPort      int           `json:"srcPort,omitempty"`
	DstPort      int           `json:"dstPort,omitempty"`
	Transport    string        `json:"transport,omitempty"` // TCP, UDP, ICMP, ICMPv6, ARP
	Protocol     string        `json:"protocol"`            // Highest detected protocol: HTTP, DNS, TLS, SSH, Redis, MySQL, TCP, UDP, ICMP, ARP...
	Info         string        `json:"info"`
	TCPFlags     string        `json:"tcpFlags,omitempty"`
	StreamID     int           `json:"streamId"` // >=0 for TCP streams, -1 otherwise
	Anomaly      string        `json:"anomaly,omitempty"` // "retransmission" | "rst" | "zero_window" | "out_of_order"
	Severity     string        `json:"severity,omitempty"` // "normal" | "warn" | "error"
	Duplicate    bool          `json:"duplicate,omitempty"` // true if cross-interface forwarded/GSO copy on -i any
	Layers       []PacketLayer `json:"layers,omitempty"`
	RawHex       string        `json:"rawHex,omitempty"` // included in detail view
	PayloadText  string        `json:"payloadText,omitempty"`
	PayloadBytes []byte        `json:"-"` // internal for stream reassembly
	RawBytes     []byte        `json:"-"` // internal for filtered pcap export
	tcpSeq       uint32
	tcpAck       uint32
	tcpFlagBits  uint8
	tcpWindow    uint16
	tcpChecksum  uint16
	ipTTL        uint8
	ipID         uint16
	linkIfIndex  uint32 // SLL2 (DLT 276) interface index; 0 if unavailable
	linkPktType  uint8  // SLL/SLL2 packet type (0=HOST/IN, 4=OUTGOING, etc.)
	hasLinkMeta  bool   // true for Linux -i any captures (SLL / SLL2)
	isLocalDup   bool   // true if cross-interface forwarded or GSO-split duplicate on -i any
}

// CaptureStats summarizes protocol distribution, top talkers, and TCP anomalies.
type CaptureStats struct {
	TotalPackets    int               `json:"totalPackets"`
	TotalBytes      int64             `json:"totalBytes"`
	DurationSec     float64           `json:"durationSec"`
	Protocols       []ProtocolStat    `json:"protocols"`
	TopTalkers      []TalkerStat      `json:"topTalkers"`
	TCPAnomalies    TCPAnomalySummary `json:"tcpAnomalies"`
}

type ProtocolStat struct {
	Protocol string  `json:"protocol"`
	Packets  int     `json:"packets"`
	Bytes    int64   `json:"bytes"`
	Percent  float64 `json:"percent"`
}

type TalkerStat struct {
	SrcIP    string `json:"srcIp"`
	DstIP    string `json:"dstIp"`
	Protocol string `json:"protocol"`
	Packets  int    `json:"packets"`
	Bytes    int64  `json:"bytes"`
}

type TCPAnomalySummary struct {
	Retransmissions int     `json:"retransmissions"`
	OutOfOrder      int     `json:"outOfOrder"`
	RSTCount        int     `json:"rstCount"`
	ZeroWindow      int     `json:"zeroWindow"`
	AvgHandshakeMs  float64 `json:"avgHandshakeMs"`
	HandshakeCount  int     `json:"handshakeCount"`
}

// TCPStreamSegment is one directional chunk in a Follow TCP Stream view.
type TCPStreamSegment struct {
	PacketNumber int       `json:"packetNumber"`
	Timestamp    time.Time `json:"timestamp"`
	Direction    string    `json:"direction"` // "client" | "server"
	Src          string    `json:"src"`
	Dst          string    `json:"dst"`
	Length       int       `json:"length"`
	Text         string    `json:"text"`
	Hex          string    `json:"hex"`
}

type TCPStreamResult struct {
	StreamID    int                `json:"streamId"`
	ClientAddr  string             `json:"clientAddr"`
	ServerAddr  string             `json:"serverAddr"`
	PacketCount int                `json:"packetCount"`
	ClientBytes int                `json:"clientBytes"`
	ServerBytes int                `json:"serverBytes"`
	Segments    []TCPStreamSegment `json:"segments"`
}

// ---- Tool Readiness & One-Click Install ----

type ToolItem struct {
	Name      string `json:"name"`
	Available bool   `json:"available"`
	Path      string `json:"path,omitempty"`
	Category  string `json:"category"` // capture | socket | protocol | diag | speed
	InstallPkg string `json:"installPkg,omitempty"`
}

type ContainerNetTarget struct {
	Runtime string `json:"runtime"` // docker | podman
	ID      string `json:"id"`
	Name    string `json:"name"`
	Image   string `json:"image"`
	PID     int    `json:"pid"`
}

type HostToolsReport struct {
	HostID            string               `json:"hostId"`
	HostName          string               `json:"hostName"`
	OS                string               `json:"os,omitempty"`   // linux | darwin
	Arch              string               `json:"arch,omitempty"`
	GoHelperAvailable bool                 `json:"goHelperAvailable"`
	PackageManager    string               `json:"packageManager"` // apt, dnf, yum, apk, zypper, pacman, brew, ""
	IsRoot            bool                 `json:"isRoot"`
	CanSudo           bool                 `json:"canSudo"`
	SudoError         string               `json:"sudoError,omitempty"`
	CaptureEngine     string               `json:"captureEngine"` // tcpdump | dumpcap | tshark | go_af_packet | go_bpf | none
	CaptureNote       string               `json:"captureNote"`
	Interfaces        []string             `json:"interfaces"`
	Containers        []ContainerNetTarget `json:"containers"`
	Tools             []ToolItem           `json:"tools"`
	CheckedAt         time.Time            `json:"checkedAt"`
}

// ---- Socket & Port Inspector ----

type SocketEntry struct {
	Protocol   string  `json:"protocol"` // tcp, tcp6, udp, udp6
	State      string  `json:"state"`    // LISTEN, ESTABLISHED, TIME-WAIT, CLOSE-WAIT...
	LocalAddr  string  `json:"localAddr"`
	LocalPort  int     `json:"localPort"`
	RemoteAddr string  `json:"remoteAddr"`
	RemotePort int     `json:"remotePort"`
	RecvQ      int     `json:"recvQ"`
	SendQ      int     `json:"sendQ"`
	PID        int     `json:"pid,omitempty"`
	Process    string  `json:"process,omitempty"`
	RTTMs      float64 `json:"rttMs,omitempty"`
	Cwnd       int     `json:"cwnd,omitempty"`
	Retrans    int     `json:"retrans,omitempty"`
}

type SocketInspectResult struct {
	HostID      string         `json:"hostId"`
	HostName    string         `json:"hostName"`
	Engine      string         `json:"engine"` // ss | netstat | procfs
	StateCounts map[string]int `json:"stateCounts"`
	Total       int            `json:"total"`
	Sockets     []SocketEntry  `json:"sockets"`
	CollectedAt time.Time      `json:"collectedAt"`
}

// ---- Active Port Scanner & Ephemeral Echo Listener ----

type PortScanRequest struct {
	HostID      string `json:"hostId" binding:"required"`
	Target      string `json:"target" binding:"required"`
	Ports       string `json:"ports" binding:"required"` // e.g. "22,80,443,3306,8000-8010"
	Protocol    string `json:"protocol,omitempty"`       // tcp | udp (default tcp)
	TimeoutMs   int    `json:"timeoutMs,omitempty"`      // default 1500
	GrabBanner  bool   `json:"grabBanner"`
	Concurrency int    `json:"concurrency,omitempty"` // default 32
}

type PortScanEntry struct {
	Port      int     `json:"port"`
	Protocol  string  `json:"protocol"`
	Open      bool    `json:"open"`
	Status    string  `json:"status"` // open | closed | filtered | open|filtered
	LatencyMs float64 `json:"latencyMs"`
	Service   string  `json:"service,omitempty"`
	Banner    string  `json:"banner,omitempty"`
	Error     string  `json:"error,omitempty"`
}

type PortScanResult struct {
	HostID     string          `json:"hostId"`
	Target     string          `json:"target"`
	Protocol   string          `json:"protocol"`
	Engine     string          `json:"engine"`
	DurationMs int64           `json:"durationMs"`
	OpenCount  int             `json:"openCount"`
	Results    []PortScanEntry `json:"results"`
}

type EchoListenerRequest struct {
	HostID      string `json:"hostId" binding:"required"`
	Protocol    string `json:"protocol,omitempty"` // tcp | udp
	BindAddr    string `json:"bindAddr,omitempty"` // default 0.0.0.0
	Port        int    `json:"port" binding:"required"`
	DurationSec int    `json:"durationSec,omitempty"` // default 30, max 120
	UseSudo     *bool  `json:"useSudo,omitempty"`
}

type EchoListenerSession struct {
	ID          string    `json:"id"`
	HostID      string    `json:"hostId"`
	HostName    string    `json:"hostName"`
	Protocol    string    `json:"protocol"`
	BindAddr    string    `json:"bindAddr"`
	Port        int       `json:"port"`
	Engine      string    `json:"engine"`
	Status      string    `json:"status"` // running | stopped | completed | error
	Hits        int       `json:"hits"`
	Logs        []string  `json:"logs"`
	StartedAt   time.Time `json:"startedAt"`
	ExpiresAt   time.Time `json:"expiresAt"`
	Error       string    `json:"error,omitempty"`
}

// ---- Multi-Protocol Tester ----

type HTTPProbeRequest struct {
	HostID          string            `json:"hostId" binding:"required"`
	Method          string            `json:"method,omitempty"`
	URL             string            `json:"url" binding:"required"`
	Headers         map[string]string `json:"headers,omitempty"`
	Body            string            `json:"body,omitempty"`
	TimeoutSec      int               `json:"timeoutSec,omitempty"`
	FollowRedirects bool              `json:"followRedirects"`
	InsecureTLS     bool              `json:"insecureTls"`
	ProxyURL        string            `json:"proxyUrl,omitempty"`
	ResolveOverride string            `json:"resolveOverride,omitempty"` // host:port:ip
}

type HTTPTiming struct {
	DNSMs        float64 `json:"dnsMs"`
	TCPMs        float64 `json:"tcpMs"`
	TLSMs        float64 `json:"tlsMs"`
	TTFBMs       float64 `json:"ttfbMs"`
	TransferMs   float64 `json:"transferMs"`
	TotalMs      float64 `json:"totalMs"`
	RemoteIP     string  `json:"remoteIp,omitempty"`
	HTTPVersion  string  `json:"httpVersion,omitempty"`
	RedirectNum  int     `json:"redirectNum,omitempty"`
	SizeDownload int64   `json:"sizeDownload"`
}

type HTTPProbeResult struct {
	Engine      string            `json:"engine"` // curl | python3
	StatusCode  int               `json:"statusCode"`
	StatusText  string            `json:"statusText"`
	Headers     map[string]string `json:"headers"`
	RawHeaders  string            `json:"rawHeaders"`
	Body        string            `json:"body"`
	BodyTrunc   bool              `json:"bodyTruncated"`
	Timing      HTTPTiming        `json:"timing"`
	CurlCommand string            `json:"curlCommand"`
	Error       string            `json:"error,omitempty"`
}

type TLSInspectRequest struct {
	HostID     string `json:"hostId" binding:"required"`
	Target     string `json:"target" binding:"required"` // host or host:port
	Port       int    `json:"port,omitempty"`            // default 443
	ServerName string `json:"serverName,omitempty"`      // SNI override
	TimeoutSec int    `json:"timeoutSec,omitempty"`
}

type TLSCertInfo struct {
	Subject       string   `json:"subject"`
	Issuer        string   `json:"issuer"`
	NotBefore     string   `json:"notBefore"`
	NotAfter      string   `json:"notAfter"`
	DaysRemaining int      `json:"daysRemaining"`
	Expired       bool     `json:"expired"`
	SANs          []string `json:"sans"`
	Serial        string   `json:"serial,omitempty"`
	SigAlg        string   `json:"sigAlg,omitempty"`
}

type TLSInspectResult struct {
	Engine       string        `json:"engine"` // openssl | python3
	Target       string        `json:"target"`
	Port         int           `json:"port"`
	SNI          string        `json:"sni"`
	TLSVersion   string        `json:"tlsVersion"`
	CipherSuite  string        `json:"cipherSuite"`
	HandshakeMs  float64       `json:"handshakeMs"`
	Verified     bool          `json:"verified"`
	VerifyError  string        `json:"verifyError,omitempty"`
	Certificates []TLSCertInfo `json:"certificates"`
	Error        string        `json:"error,omitempty"`
}

type DNSProbeRequest struct {
	HostID     string `json:"hostId" binding:"required"`
	Domain     string `json:"domain" binding:"required"`
	RecordType string `json:"recordType,omitempty"` // A, AAAA, CNAME, MX, TXT, NS, SOA, SRV, PTR
	Server     string `json:"server,omitempty"`     // optional @dns-server
	UseTCP     bool   `json:"useTcp"`
	Trace      bool   `json:"trace"`
}

type DNSRecord struct {
	Name  string `json:"name"`
	TTL   int    `json:"ttl"`
	Class string `json:"class"`
	Type  string `json:"type"`
	Value string `json:"value"`
}

type DNSProbeResult struct {
	Engine    string      `json:"engine"` // dig | python3_dns | nslookup | getent
	Domain    string      `json:"domain"`
	Type      string      `json:"type"`
	Server    string      `json:"server"`
	Status    string      `json:"status"` // NOERROR, NXDOMAIN, SERVFAIL...
	LatencyMs float64     `json:"latencyMs"`
	Records   []DNSRecord `json:"records"`
	RawOutput string      `json:"rawOutput"`
	Error     string      `json:"error,omitempty"`
}

type RawSocketProbeRequest struct {
	HostID      string `json:"hostId" binding:"required"`
	Protocol    string `json:"protocol" binding:"required"` // tcp | udp | ws
	Target      string `json:"target" binding:"required"`   // host or ws://.../wss://...
	Port        int    `json:"port,omitempty"`
	Payload     string `json:"payload"`
	Encoding    string `json:"encoding,omitempty"` // text | hex
	AppendCRLF  bool   `json:"appendCrlf"`
	UseTLS      bool   `json:"useTls"`
	InsecureTLS bool   `json:"insecureTls"`
	TimeoutMs   int    `json:"timeoutMs,omitempty"`
	MaxReadBytes int   `json:"maxReadBytes,omitempty"`
}

type RawSocketProbeResult struct {
	Engine       string  `json:"engine"` // go_helper | python3 | nc
	Protocol     string  `json:"protocol"`
	Connected    bool    `json:"connected"`
	ConnectMs    float64 `json:"connectMs"`
	TotalMs      float64 `json:"totalMs"`
	BytesSent    int     `json:"bytesSent"`
	BytesRecv    int     `json:"bytesRecv"`
	ResponseText string  `json:"responseText"`
	ResponseHex  string  `json:"responseHex"`
	Error        string  `json:"error,omitempty"`
}

type SIPProbeRequest struct {
	HostID      string            `json:"hostId" binding:"required"`
	Transport   string            `json:"transport,omitempty"`   // udp | tcp | tls (default udp)
	Target      string            `json:"target" binding:"required"`
	Port        int               `json:"port,omitempty"`        // default 5060 (5061 for tls)
	Method      string            `json:"method,omitempty"`      // OPTIONS | REGISTER | INVITE | MESSAGE | SUBSCRIBE | CUSTOM
	RequestURI  string            `json:"requestUri,omitempty"`  // optional sip:...
	FromUser    string            `json:"fromUser,omitempty"`
	ToUser      string            `json:"toUser,omitempty"`
	Domain      string            `json:"domain,omitempty"`
	Username    string            `json:"username,omitempty"`
	Password    string            `json:"password,omitempty"`
	Expires     int               `json:"expires,omitempty"`
	ContentType string            `json:"contentType,omitempty"`
	Body        string            `json:"body,omitempty"`
	Headers     map[string]string `json:"headers,omitempty"`
	CustomRaw   string            `json:"customRaw,omitempty"`
	InsecureTLS bool              `json:"insecureTls"`
	TimeoutMs   int               `json:"timeoutMs,omitempty"`
}

type SIPProbeResult struct {
	Engine         string            `json:"engine"` // go_helper
	Transport      string            `json:"transport"`
	Target         string            `json:"target"`
	Port           int               `json:"port"`
	Method         string            `json:"method"`
	RequestURI     string            `json:"requestUri"`
	StatusCode     int               `json:"statusCode"`
	StatusText     string            `json:"statusText"`
	InitialStatus  int               `json:"initialStatus,omitempty"`
	AuthChallenged bool              `json:"authChallenged,omitempty"`
	LatencyMs      float64           `json:"latencyMs"`
	CallID         string            `json:"callId,omitempty"`
	Server         string            `json:"server,omitempty"`
	Allow          string            `json:"allow,omitempty"`
	Supported      string            `json:"supported,omitempty"`
	Headers        map[string]string `json:"headers,omitempty"`
	Body           string            `json:"body,omitempty"`
	RequestRaw     string            `json:"requestRaw,omitempty"`
	ResponseRaw    string            `json:"responseRaw,omitempty"`
	Error          string            `json:"error,omitempty"`
}

// ---- Path, Kernel & Bandwidth Diagnostics ----

type PathDiagRequest struct {
	HostID     string `json:"hostId" binding:"required"`
	Mode       string `json:"mode" binding:"required"` // ping | mtr | traceroute | mtu
	Target     string `json:"target" binding:"required"`
	Count      int    `json:"count,omitempty"`   // default 5
	MaxHops    int    `json:"maxHops,omitempty"` // default 20
	UseNumeric bool   `json:"useNumeric"`
}

type MTRHop struct {
	Hop     int     `json:"hop"`
	Host    string  `json:"host"`
	LossPct float64 `json:"lossPct"`
	Sent    int     `json:"sent"`
	LastMs  float64 `json:"lastMs"`
	AvgMs   float64 `json:"avgMs"`
	BestMs  float64 `json:"bestMs"`
	WorstMs float64 `json:"worstMs"`
	StDevMs float64 `json:"stdevMs"`
}

type PathDiagResult struct {
	Engine        string   `json:"engine"`
	Mode          string   `json:"mode"`
	Target        string   `json:"target"`
	Reachable     bool     `json:"reachable"`
	LossPct       float64  `json:"lossPct"`
	AvgMs         float64  `json:"avgMs"`
	MinMs         float64  `json:"minMs"`
	MaxMs         float64  `json:"maxMs"`
	DiscoveredMTU int      `json:"discoveredMtu,omitempty"`
	Hops          []MTRHop `json:"hops,omitempty"`
	RawOutput     string   `json:"rawOutput"`
	Error         string   `json:"error,omitempty"`
}

type KernelInterfaceCounter struct {
	Name      string `json:"name"`
	RxBytes   uint64 `json:"rxBytes"`
	RxPackets uint64 `json:"rxPackets"`
	RxErrs    uint64 `json:"rxErrs"`
	RxDrop    uint64 `json:"rxDrop"`
	TxBytes   uint64 `json:"txBytes"`
	TxPackets uint64 `json:"txPackets"`
	TxErrs    uint64 `json:"txErrs"`
	TxDrop    uint64 `json:"txDrop"`
}

type KernelMetricAlert struct {
	Severity string `json:"severity"` // ok | warn | danger
	Category string `json:"category"`
	Metric   string `json:"metric"`
	Value    string `json:"value"`
	Message  string `json:"message"`
}

type KernelNetstackResult struct {
	HostID          string                   `json:"hostId"`
	HostName        string                   `json:"hostName"`
	Engine          string                   `json:"engine"` // procfs | procfs+conntrack+ethtool
	Interfaces      []KernelInterfaceCounter `json:"interfaces"`
	TCPStats        map[string]int64         `json:"tcpStats"`
	UDPStats        map[string]int64         `json:"udpStats"`
	ConntrackCount  int64                    `json:"conntrackCount"`
	ConntrackMax    int64                    `json:"conntrackMax"`
	ConntrackPct    float64                  `json:"conntrackPct"`
	Sysctl          map[string]string        `json:"sysctl"`
	Alerts          []KernelMetricAlert      `json:"alerts"`
	CollectedAt     time.Time                `json:"collectedAt"`
}

type BandwidthTestRequest struct {
	ClientHostID string `json:"clientHostId" binding:"required"`
	ServerHostID string `json:"serverHostId" binding:"required"`
	Port         int    `json:"port,omitempty"`        // default 15201
	DurationSec  int    `json:"durationSec,omitempty"` // default 5, max 30
	Streams      int    `json:"streams,omitempty"`     // default 1, max 8
	Reverse      bool   `json:"reverse"`
}

type BandwidthTestResult struct {
	ClientHostID   string  `json:"clientHostId"`
	ClientHostName string  `json:"clientHostName"`
	ServerHostID   string  `json:"serverHostId"`
	ServerHostName string  `json:"serverHostName"`
	Engine         string  `json:"engine"` // iperf3 | python3_tcp
	Port           int     `json:"port"`
	DurationSec    float64 `json:"durationSec"`
	BytesSent      int64   `json:"bytesSent"`
	Mbps           float64 `json:"mbps"`
	Retransmits    int     `json:"retransmits,omitempty"`
	RawOutput      string  `json:"rawOutput,omitempty"`
	Error          string  `json:"error,omitempty"`
}

// SavedProbe persists reusable HTTP/DNS/TLS/TCP/UDP/WS probe templates.
type SavedProbe struct {
	ID         string    `json:"id"`
	Name       string    `json:"name"`
	Kind       string    `json:"kind"` // http | tls | dns | sip | raw
	HostID     string    `json:"hostId,omitempty"`
	ConfigJSON string    `json:"configJson"`
	CreatedBy  string    `json:"createdBy"`
	CreatedAt  time.Time `json:"createdAt"`
	UpdatedAt  time.Time `json:"updatedAt"`
}

// ---- Unified Protocol Mock Server (HTTP/HTTPS, TLS, DNS, SIP, TCP/UDP/WS) ----

type ProtoServerRequest struct {
	HostID       string            `json:"hostId" binding:"required"`
	Protocol     string            `json:"protocol" binding:"required"` // http | tls | dns | sip | raw
	Transport    string            `json:"transport,omitempty"`         // http|https, tls, udp|tcp, udp|tcp, tcp|udp|ws
	BindAddr     string            `json:"bindAddr,omitempty"`          // default 0.0.0.0
	Port         int               `json:"port,omitempty"`
	DurationSec  int               `json:"durationSec,omitempty"` // default 120, max 600
	UseSudo      *bool             `json:"useSudo,omitempty"`
	ResponseCode int               `json:"responseCode,omitempty"`
	ContentType  string            `json:"contentType,omitempty"`
	ResponseBody string            `json:"responseBody,omitempty"`
	Headers      map[string]string `json:"headers,omitempty"`
	// TLS
	ServerName    string `json:"serverName,omitempty"`
	MinTLSVersion string `json:"minTlsVersion,omitempty"`
	// DNS
	DNSAnswerIP   string `json:"dnsAnswerIp,omitempty"`
	DNSAnswerIPv6 string `json:"dnsAnswerIpv6,omitempty"`
	DNSAnswerText string `json:"dnsAnswerText,omitempty"`
	DNSRCode      string `json:"dnsRcode,omitempty"`
	DNSTTL        int    `json:"dnsTtl,omitempty"`
	// SIP
	ServerID     string `json:"serverId,omitempty"`
	Realm        string `json:"realm,omitempty"`
	ServerHeader string `json:"serverHeader,omitempty"`
	RequireAuth  bool   `json:"requireAuth,omitempty"`
	Username     string `json:"username,omitempty"`
	Password     string `json:"password,omitempty"`
	// Raw / WS
	ReplyMode string `json:"replyMode,omitempty"` // echo | fixed | none
}

type ProtoServerMessage struct {
	Seq         int64             `json:"seq"`
	Timestamp   string            `json:"timestamp"`
	RemoteAddr  string            `json:"remoteAddr"`
	Protocol    string            `json:"protocol"`
	Transport   string            `json:"transport"`
	Method      string            `json:"method,omitempty"`
	Target      string            `json:"target,omitempty"`
	Summary     string            `json:"summary,omitempty"`
	StatusCode  int               `json:"statusCode,omitempty"`
	StatusText  string            `json:"statusText,omitempty"`
	AuthStatus  string            `json:"authStatus,omitempty"`
	Meta        map[string]string `json:"meta,omitempty"`
	RequestRaw  string            `json:"requestRaw,omitempty"`
	ResponseRaw string            `json:"responseRaw,omitempty"`
	Error       string            `json:"error,omitempty"`
}

type ProtoServerSession struct {
	ID           string               `json:"id"`
	HostID       string               `json:"hostId"`
	HostName     string               `json:"hostName"`
	Protocol     string               `json:"protocol"`
	Transport    string               `json:"transport"`
	BindAddr     string               `json:"bindAddr"`
	Port         int                  `json:"port"`
	ListenAddr   string               `json:"listenAddr"`
	Engine       string               `json:"engine"`
	Status       string               `json:"status"` // running | stopped | completed | error
	Hits         int                  `json:"hits"`
	Messages     []ProtoServerMessage `json:"messages"`
	Error        string               `json:"error,omitempty"`
	StartedAt    time.Time            `json:"startedAt"`
	ExpiresAt    time.Time            `json:"expiresAt"`
	ServerID     string               `json:"serverId,omitempty"`
	Realm        string               `json:"realm,omitempty"`
	RequireAuth  bool                 `json:"requireAuth,omitempty"`
	ResponseCode int                  `json:"responseCode,omitempty"`
}
