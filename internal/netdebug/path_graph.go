package netdebug

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"webops/internal/model"
)

// PathGraphContainerInfo identifies a Docker/Podman container associated with a node IP.
type PathGraphContainerInfo struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	Image   string   `json:"image,omitempty"`
	Status  string   `json:"status,omitempty"`
	Network string   `json:"network,omitempty"`
	Runtime string   `json:"runtime,omitempty"` // "docker" | "podman"
	Ports   []string `json:"ports,omitempty"`   // e.g. ["19092->9092/tcp"]
}

// PathGraphNATInfo describes detected Docker DNAT or Bridge SNAT/Hairpin translation on a path.
type PathGraphNATInfo struct {
	Type          string   `json:"type"` // "dnat" | "snat"
	ViaHostIP     string   `json:"viaHostIp,omitempty"`
	HostPort      int      `json:"hostPort,omitempty"`
	TargetPort    int      `json:"targetPort,omitempty"`
	TargetIP      string   `json:"targetIp,omitempty"`
	TargetName    string   `json:"targetName,omitempty"`
	OrigSources   []string `json:"origSources,omitempty"`
	BridgeNetwork string   `json:"bridgeNetwork,omitempty"`
}

// PathGraphNode represents an endpoint (IP/host) in the request path graph.
type PathGraphNode struct {
	ID            string                  `json:"id"`
	Label         string                  `json:"label"`
	Zone          string                  `json:"zone"` // "local" | "gateway" | "docker" | "lan" | "external"
	Role          string                  `json:"role"` // "client" | "hub" | "server"
	Status        string                  `json:"status"` // "ok" | "warn" | "error"
	InPackets     int                     `json:"inPackets"`
	OutPackets    int                     `json:"outPackets"`
	InBytes       int64                   `json:"inBytes"`
	OutBytes      int64                   `json:"outBytes"`
	Services      []string                `json:"services,omitempty"`
	ErrorCount    int                     `json:"errorCount"`
	WarnCount     int                     `json:"warnCount"`
	EstHops       int                     `json:"estHops"` // -1 if unknown
	Container     *PathGraphContainerInfo `json:"container,omitempty"`
	BridgeNetwork string                  `json:"bridgeNetwork,omitempty"`
}

// PathGraphIssue describes one detected anomaly on a directed request path.
type PathGraphIssue struct {
	Code          string `json:"code"`
	Severity      string `json:"severity"` // "error" | "warn"
	Count         int    `json:"count"`
	TitleZh       string `json:"titleZh"`
	TitleEn       string `json:"titleEn"`
	DetailZh      string `json:"detailZh"`
	DetailEn      string `json:"detailEn"`
	SamplePackets []int  `json:"samplePackets,omitempty"`
	DisplayFilter string `json:"displayFilter"`
}

// PathGraphEdge represents a directional client -> server communication path between two endpoints.
type PathGraphEdge struct {
	ID              string                  `json:"id"`
	Source          string                  `json:"source"`
	Target          string                  `json:"target"`
	SourceContainer *PathGraphContainerInfo `json:"sourceContainer,omitempty"`
	TargetContainer *PathGraphContainerInfo `json:"targetContainer,omitempty"`
	Bidirectional   bool                    `json:"bidirectional"`
	Packets         int                     `json:"packets"`
	Bytes           int64                   `json:"bytes"`
	Protocols       []string                `json:"protocols"`
	TargetPorts     []int                   `json:"targetPorts,omitempty"`
	StreamCount     int                     `json:"streamCount"`
	Status          string                  `json:"status"` // "ok" | "warn" | "error"
	AvgHandshakeMs    float64          `json:"avgHandshakeMs,omitempty"`
	EstHops           int              `json:"estHops"` // -1 if unknown
	RetransCount      int              `json:"retransCount,omitempty"`
	RetransPct        float64          `json:"retransPct,omitempty"`
	OutOfOrderCount   int              `json:"outOfOrderCount,omitempty"`
	OutOfOrderPct     float64          `json:"outOfOrderPct,omitempty"`
	OutOfOrderSamples []int            `json:"outOfOrderSamples,omitempty"`
	RSTCount          int              `json:"rstCount,omitempty"`
	UnansweredSYNs    int               `json:"unansweredSyns,omitempty"`
	Issues            []PathGraphIssue  `json:"issues,omitempty"`
	NAT               *PathGraphNATInfo `json:"nat,omitempty"`
	DisplayFilter     string            `json:"displayFilter"`
	ProblemFilter     string            `json:"problemFilter,omitempty"`
}

// PathGraphFinding is a flat top-level triage finding referencing a problematic edge.
type PathGraphFinding struct {
	EdgeID          string `json:"edgeId"`
	Source          string `json:"source"`
	Target          string `json:"target"`
	SourceContainer string `json:"sourceContainer,omitempty"`
	TargetContainer string `json:"targetContainer,omitempty"`
	Code            string `json:"code"`
	Severity        string `json:"severity"` // "error" | "warn"
	Count           int    `json:"count"`
	TitleZh         string `json:"titleZh"`
	TitleEn         string `json:"titleEn"`
	DetailZh        string `json:"detailZh"`
	DetailEn        string `json:"detailEn"`
	DisplayFilter   string `json:"displayFilter"`
	SamplePackets   []int  `json:"samplePackets,omitempty"`
}

// CapturePathGraph is the PacketTriage-style request path & problem triage graph for a PCAP/PCAPNG file.
type CapturePathGraph struct {
	HostID            string             `json:"hostId,omitempty"`
	HostName          string             `json:"hostName,omitempty"`
	TotalPackets      int                `json:"totalPackets"`
	DedupedDuplicates int                `json:"dedupedDuplicates,omitempty"`
	TotalNodes        int                `json:"totalNodes"`
	TotalEdges        int                `json:"totalEdges"`
	DockerNodes       int                `json:"dockerNodes"`
	ErrorEdges        int                `json:"errorEdges"`
	WarnEdges         int                `json:"warnEdges"`
	OkEdges           int                `json:"okEdges"`
	LocalIPHint       string             `json:"localIpHint,omitempty"`
	Truncated         bool               `json:"truncated,omitempty"`
	Nodes             []PathGraphNode    `json:"nodes"`
	Edges             []PathGraphEdge    `json:"edges"`
	Findings          []PathGraphFinding `json:"findings"`
}

// PathGraphOptions supplies optional host & Docker container context for enriching a capture path graph.
type PathGraphOptions struct {
	HostID               string
	HostName             string
	LocalHostHint        string
	CaptureContainerName string
	ContainerByIP        map[string]*PathGraphContainerInfo
	GatewayByIP          map[string]string // Docker bridge gateway IP -> network name (e.g. 172.18.0.1 -> hp-net)
}

// HostDockerTopology holds container IP metadata and Docker bridge gateway IPs resolved from a host.
type HostDockerTopology struct {
	ContainerByIP map[string]*PathGraphContainerInfo
	GatewayByIP   map[string]string
}

type issueBucket struct {
	code          string
	severity      string
	count         int
	titleZh       string
	titleEn       string
	detailZh      string
	detailEn      string
	samplePackets []int
	filterSuffix  string
}

func (b *issueBucket) addSample(pktNum int) {
	if pktNum <= 0 || len(b.samplePackets) >= 6 {
		return
	}
	for _, n := range b.samplePackets {
		if n == pktNum {
			return
		}
	}
	b.samplePackets = append(b.samplePackets, pktNum)
}

type pairAgg struct {
	a, b         string // canonical lexicographic order: a < b
	voteAB       int    // positive => a is client, b is server; negative => b is client, a is server
	firstDirAB   bool
	seenAB       bool
	seenBA       bool
	packets      int
	bytes        int64
	protocols    map[string]int
	portsOnB     map[int]int // dstPort when a -> b
	portsOnA     map[int]int // dstPort when b -> a
	streams      map[int]bool
	rttSumMs        float64
	rttCount        int
	retransCount    int
	retransSamples  []int
	outOfOrderCount int
	oooSamples      []int
	rstCount        int
	rstSamples      []int
	zeroWinCount    int
	zeroWinSamples  []int
	minHopsA        int // hops estimated from packets sent by a
	minHopsB        int // hops estimated from packets sent by b
	issues          map[string]*issueBucket
}

func appendSamplePkt(dst []int, pktNum int) []int {
	if pktNum <= 0 || len(dst) >= 6 {
		return dst
	}
	for _, n := range dst {
		if n == pktNum {
			return dst
		}
	}
	return append(dst, pktNum)
}

func roundPct2(num, den int) float64 {
	if den <= 0 || num <= 0 {
		return 0
	}
	v := float64(num) * 100.0 / float64(den)
	return float64(int(v*100+0.5)) / 100.0
}

type tcpSynTrack struct {
	pairKey    string
	clientIP   string
	serverIP   string
	serverPort int
	synCount   int
	gotSynAck  bool
	gotRST     bool
	firstPkt   int
	synTime    time.Time
}

// BuildCapturePathGraph analyzes a PCAP/PCAPNG file and constructs a directional request path graph.
func BuildCapturePathGraph(filePath, filter, localHostHint string) (*CapturePathGraph, error) {
	return BuildCapturePathGraphWithOptions(filePath, filter, PathGraphOptions{
		LocalHostHint: localHostHint,
	})
}

// BuildCapturePathGraphWithOptions analyzes a PCAP/PCAPNG file with optional host & Docker container IP metadata.
func BuildCapturePathGraphWithOptions(filePath, filter string, opts PathGraphOptions) (*CapturePathGraph, error) {
	localHostHint := opts.LocalHostHint
	f, err := os.Open(filePath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	pr, err := NewPacketReader(f)
	if err != nil {
		return nil, err
	}

	dis := NewDissector()
	pairs := make(map[string]*pairAgg)
	nodeStats := make(map[string]*PathGraphNode)
	nodeMinHops := make(map[string]int)
	nodeServices := make(map[string]map[string]int)
	synStreams := make(map[string]*tcpSynTrack)

	type dnatObs struct {
		ts        time.Time
		dstIP     string
		dstPort   int
		transport string
		tcpSeq    uint32
		ipID      uint16
		origLen   int
	}
	type dnatMatch struct {
		clientIP   string
		hostIP     string
		hostPort   int
		targetIP   string
		targetPort int
	}
	recentBySrcEp := make(map[string][]dnatObs)
	dnatMatches := make(map[string]dnatMatch) // key: "clientIP->targetIP"

	ensureNode := func(ip string) *PathGraphNode {
		n, ok := nodeStats[ip]
		if !ok {
			n = &PathGraphNode{
				ID:      ip,
				Label:   ip,
				Zone:    classifyIPZone(ip, localHostHint),
				Status:  "ok",
				EstHops: -1,
			}
			nodeStats[ip] = n
			nodeMinHops[ip] = -1
			nodeServices[ip] = make(map[string]int)
		}
		return n
	}

	ensurePair := func(src, dst string) (*pairAgg, bool) {
		a, b := src, dst
		isAB := true
		if a > b {
			a, b = b, a
			isAB = false
		}
		key := a + "<->" + b
		p, ok := pairs[key]
		if !ok {
			p = &pairAgg{
				a:          a,
				b:          b,
				firstDirAB: isAB,
				protocols:  make(map[string]int),
				portsOnA:   make(map[int]int),
				portsOnB:   make(map[int]int),
				streams:    make(map[int]bool),
				minHopsA:   -1,
				minHopsB:   -1,
				issues:     make(map[string]*issueBucket),
			}
			pairs[key] = p
		}
		return p, isAB
	}

	recordIssue := func(p *pairAgg, code, severity, titleZh, titleEn, detailZh, detailEn, filterSuffix string, pktNum int) {
		ib, ok := p.issues[code]
		if !ok {
			ib = &issueBucket{
				code:         code,
				severity:     severity,
				titleZh:      titleZh,
				titleEn:      titleEn,
				detailZh:     detailZh,
				detailEn:     detailEn,
				filterSuffix: filterSuffix,
			}
			p.issues[code] = ib
		}
		ib.count++
		ib.addSample(pktNum)
	}

	totalPackets := 0
	dedupedDuplicates := 0
	var lastCaptureTS time.Time
	for {
		raw, rerr := pr.Next()
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			break
		}
		if raw.Timestamp.After(lastCaptureTS) {
			lastCaptureTS = raw.Timestamp
		}
		pkt := dis.Dissect(raw, false)
		if !MatchDisplayFilter(pkt, filter) {
			continue
		}
		if pkt.isLocalDup {
			dedupedDuplicates++
			continue
		}
		totalPackets++

		src := strings.TrimSpace(pkt.SrcIP)
		dst := strings.TrimSpace(pkt.DstIP)
		if src == "" || dst == "" || src == dst {
			continue
		}

		srcNode := ensureNode(src)
		dstNode := ensureNode(dst)
		srcNode.OutPackets++
		srcNode.OutBytes += int64(pkt.OriginalLen)
		dstNode.InPackets++
		dstNode.InBytes += int64(pkt.OriginalLen)

		// Estimate hop distance from observed TTL/HopLimit of sender
		if hops := estimateHopsFromTTL(pkt.ipTTL); hops >= 0 {
			if cur, ok := nodeMinHops[src]; !ok || cur < 0 || hops < cur {
				nodeMinHops[src] = hops
			}
		}

		p, isAB := ensurePair(src, dst)
		if isAB {
			p.seenAB = true
			if pkt.DstPort > 0 {
				p.portsOnB[pkt.DstPort]++
			}
		} else {
			p.seenBA = true
			if pkt.DstPort > 0 {
				p.portsOnA[pkt.DstPort]++
			}
		}
		p.packets++
		p.bytes += int64(pkt.OriginalLen)
		if pkt.Protocol != "" && pkt.Protocol != "UNKNOWN" {
			p.protocols[pkt.Protocol]++
		}
		if pkt.StreamID >= 0 {
			p.streams[pkt.StreamID] = true
		}

		// Direction inference votes (who initiated the request)
		vote := inferDirectionVote(pkt)
		if isAB {
			p.voteAB += vote
		} else {
			p.voteAB -= vote
		}

		// Record well-known service badge on likely server node
		if pkt.DstPort > 0 && isServicePort(pkt.DstPort) && (pkt.SrcPort == 0 || !isServicePort(pkt.SrcPort) || pkt.DstPort < pkt.SrcPort) {
			svc := fmt.Sprintf("%d/%s", pkt.DstPort, pkt.Protocol)
			nodeServices[dst][svc]++
		}

		// Track TCP SYN / SYN-ACK / RTT / RST
		if pkt.Transport == "TCP" {
			const (
				flagFIN = 0x01
				flagSYN = 0x02
				flagRST = 0x04
				flagACK = 0x10
			)
			isPureSYN := (pkt.tcpFlagBits&flagSYN) != 0 && (pkt.tcpFlagBits&flagACK) == 0
			isSynAck := (pkt.tcpFlagBits&flagSYN) != 0 && (pkt.tcpFlagBits&flagACK) != 0
			isRST := (pkt.tcpFlagBits & flagRST) != 0

			if isPureSYN {
				sk := fmt.Sprintf("%s:%d->%s:%d", src, pkt.SrcPort, dst, pkt.DstPort)
				st, ok := synStreams[sk]
				if !ok {
					st = &tcpSynTrack{
						pairKey:    p.a + "<->" + p.b,
						clientIP:   src,
						serverIP:   dst,
						serverPort: pkt.DstPort,
						firstPkt:   pkt.Number,
						synTime:    pkt.Timestamp,
					}
					synStreams[sk] = st
				}
				st.synCount++
			} else if isSynAck {
				revKey := fmt.Sprintf("%s:%d->%s:%d", dst, pkt.DstPort, src, pkt.SrcPort)
				if st, ok := synStreams[revKey]; ok {
					if !st.gotSynAck {
						st.gotSynAck = true
						rttMs := pkt.Timestamp.Sub(st.synTime).Seconds() * 1000
						if rttMs >= 0 && rttMs < 30000 {
							p.rttSumMs += rttMs
							p.rttCount++
						}
					}
				}
			} else if isRST {
				fwdKey := fmt.Sprintf("%s:%d->%s:%d", src, pkt.SrcPort, dst, pkt.DstPort)
				revKey := fmt.Sprintf("%s:%d->%s:%d", dst, pkt.DstPort, src, pkt.SrcPort)
				if st, ok := synStreams[fwdKey]; ok {
					st.gotRST = true
				}
				if st, ok := synStreams[revKey]; ok {
					st.gotRST = true
				}
			}
		}

		// Inspect packet-level anomalies & protocol errors
		inspectPacketForPathIssues(pkt, p, recordIssue)

		// Detect exact packet-level DNAT: same (srcIP, srcPort) hits hostIP:hostPort and within 15ms
		// appears with identical TCP Seq (or UDP ipID/len) targeting a different container/docker IP.
		if pkt.SrcPort > 0 && pkt.DstPort > 0 && (pkt.Transport == "TCP" || pkt.Transport == "UDP") {
			epKey := fmt.Sprintf("%s:%d|%s", src, pkt.SrcPort, pkt.Transport)
			obsList := recentBySrcEp[epKey]
			keptObs := obsList[:0]
			for _, o := range obsList {
				dt := pkt.Timestamp.Sub(o.ts)
				if dt >= 0 && dt <= 15*time.Millisecond {
					keptObs = append(keptObs, o)
				}
			}
			for _, prev := range keptObs {
				if prev.dstIP == dst {
					continue
				}
				samePkt := false
				if pkt.Transport == "TCP" && pkt.tcpSeq == prev.tcpSeq {
					samePkt = true
				} else if pkt.Transport == "UDP" && ((pkt.ipID != 0 && pkt.ipID == prev.ipID) || pkt.OriginalLen == prev.origLen) {
					samePkt = true
				}
				if !samePkt {
					continue
				}
				// Determine which destination is host (pre-DNAT) and which is container/internal target (post-DNAT)
				dstIsDocker := (opts.ContainerByIP != nil && opts.ContainerByIP[dst] != nil) || classifyIPZone(dst, localHostHint) == "docker"
				prevIsDocker := (opts.ContainerByIP != nil && opts.ContainerByIP[prev.dstIP] != nil) || classifyIPZone(prev.dstIP, localHostHint) == "docker"
				if dstIsDocker && !prevIsDocker {
					mk := src + "->" + dst
					if _, exists := dnatMatches[mk]; !exists {
						dnatMatches[mk] = dnatMatch{
							clientIP:   src,
							hostIP:     prev.dstIP,
							hostPort:   prev.dstPort,
							targetIP:   dst,
							targetPort: pkt.DstPort,
						}
					}
				} else if prevIsDocker && !dstIsDocker {
					mk := src + "->" + prev.dstIP
					if _, exists := dnatMatches[mk]; !exists {
						dnatMatches[mk] = dnatMatch{
							clientIP:   src,
							hostIP:     dst,
							hostPort:   pkt.DstPort,
							targetIP:   prev.dstIP,
							targetPort: prev.dstPort,
						}
					}
				}
			}
			keptObs = append(keptObs, dnatObs{
				ts:        pkt.Timestamp,
				dstIP:     dst,
				dstPort:   pkt.DstPort,
				transport: pkt.Transport,
				tcpSeq:    pkt.tcpSeq,
				ipID:      pkt.ipID,
				origLen:   pkt.OriginalLen,
			})
			if len(keptObs) > 16 {
				keptObs = keptObs[len(keptObs)-16:]
			}
			recentBySrcEp[epKey] = keptObs
		}
	}

	// Post-pass: check unanswered TCP SYNs (connection timeout / firewall DROP blackhole).
	// Ignore isolated single SYNs sent in the final <1s tail of the capture to prevent tail-cutoff false alarms.
	unansweredByPair := make(map[string]int)
	for _, st := range synStreams {
		if st.gotSynAck || st.gotRST {
			continue
		}
		if st.synCount < 2 && !lastCaptureTS.IsZero() && lastCaptureTS.Sub(st.synTime) < 1*time.Second {
			continue
		}
		p, ok := pairs[st.pairKey]
		if !ok {
			continue
		}
		unansweredByPair[st.pairKey]++
		recordIssue(
			p,
			"syn_no_reply",
			"error",
			"TCP 建连无响应（SYN 黑洞/拦截）",
			"TCP SYN Unanswered (Timeout / Firewall DROP)",
			fmt.Sprintf("向 %s:%d 发送 SYN 后未收到 SYN-ACK，常见于防火墙 DROP、路由黑洞或目标主机离线。", st.serverIP, st.serverPort),
			fmt.Sprintf("TCP SYN to %s:%d received no SYN-ACK; typically caused by firewall DROP, routing blackhole, or host unreachable.", st.serverIP, st.serverPort),
			"tcp.syn",
			st.firstPkt,
		)
	}

	// Identify local host IP hint (matches capture host address or highest-degree hub node)
	localIP := ""
	if hint := strings.TrimSpace(localHostHint); hint != "" {
		if _, ok := nodeStats[hint]; ok {
			localIP = hint
		}
	}
	if localIP == "" && len(pairs) >= 2 {
		degree := make(map[string]int)
		for _, p := range pairs {
			degree[p.a]++
			degree[p.b]++
		}
		bestIP := ""
		bestDeg := 0
		for ip, deg := range degree {
			if deg > bestDeg {
				bestDeg = deg
				bestIP = ip
			}
		}
		if bestIP != "" && bestDeg*2 >= len(pairs) {
			localIP = bestIP
		}
	}
	if localIP != "" {
		if n, ok := nodeStats[localIP]; ok {
			n.Zone = "local"
		}
	}

	// Enrich nodes with matched Docker/Podman container metadata & Docker bridge gateway labels
	for ip, n := range nodeStats {
		if opts.ContainerByIP != nil {
			if ci, ok := opts.ContainerByIP[ip]; ok && ci != nil {
				cp := *ci
				n.Container = &cp
				n.Zone = "docker"
				if cp.Name != "" {
					n.Label = cp.Name
				}
				continue
			}
		}
		if opts.GatewayByIP != nil {
			if gwNet, ok := opts.GatewayByIP[ip]; ok && gwNet != "" {
				n.Zone = "gateway"
				n.BridgeNetwork = gwNet
				continue
			}
		}
		// Offline fallback heuristic: 172.17-31.x.1 not matched to a container is typically a Docker bridge gateway
		if n.Zone == "docker" && n.Container == nil {
			if ip4 := net.ParseIP(ip).To4(); ip4 != nil && ip4[3] == 1 {
				n.Zone = "gateway"
				n.BridgeNetwork = fmt.Sprintf("%d.%d.%d.0/24", ip4[0], ip4[1], ip4[2])
			}
		}
	}
	// If capture ran inside a specific container's netns and localIP didn't match an IP from live inspect,
	// still annotate the localIP node with that container name.
	if capCName := strings.TrimSpace(opts.CaptureContainerName); capCName != "" && localIP != "" {
		if n, ok := nodeStats[localIP]; ok && n.Container == nil {
			n.Container = &PathGraphContainerInfo{
				Name:    capCName,
				Runtime: "docker",
			}
			n.Zone = "docker"
			n.Label = capCName
		}
	}

	// Build edges
	allEdges := make([]PathGraphEdge, 0, len(pairs))
	for pairKey, p := range pairs {
		// Determine Source (client) -> Target (server)
		src, dst := p.a, p.b
		dstPortsMap := p.portsOnB
		if p.voteAB < 0 || (p.voteAB == 0 && !p.firstDirAB) {
			src, dst = p.b, p.a
			dstPortsMap = p.portsOnA
		}

		// Post-pass TCP quality & severity grading (rate-aware, avoids false alarms on occasional out-of-order)
		avgRTT := 0.0
		if p.rttCount > 0 {
			avgRTT = p.rttSumMs / float64(p.rttCount)
		}
		retransPct := roundPct2(p.retransCount, p.packets)
		oooPct := roundPct2(p.outOfOrderCount, p.packets)
		rstPct := roundPct2(p.rstCount, p.packets)

		addGradedIssue := func(code, severity string, count int, titleZh, titleEn, detailZh, detailEn, filterSuffix string, samples []int) {
			p.issues[code] = &issueBucket{
				code:          code,
				severity:      severity,
				count:         count,
				titleZh:       titleZh,
				titleEn:       titleEn,
				detailZh:      detailZh,
				detailEn:      detailEn,
				samplePackets: samples,
				filterSuffix:  filterSuffix,
			}
		}

		// 1. Handshake RTT: >= 500ms => Error, > 150ms => Warning
		if avgRTT >= 500 {
			addGradedIssue(
				"high_rtt",
				"error",
				p.rttCount,
				fmt.Sprintf("TCP 握手严重高延迟 (%.0fms)", avgRTT),
				fmt.Sprintf("Severe TCP Handshake Latency (%.0fms)", avgRTT),
				fmt.Sprintf("SYN → SYN-ACK 平均握手耗时 %.1fms，存在严重链路劣化、跨境拥塞或服务端 SYN 队列严重积压。", avgRTT),
				fmt.Sprintf("Average SYN → SYN-ACK latency is %.1fms, indicating severe network degradation or server backlog.", avgRTT),
				"tcp.syn",
				nil,
			)
		} else if avgRTT > 150 {
			addGradedIssue(
				"high_rtt",
				"warn",
				p.rttCount,
				fmt.Sprintf("TCP 握手高延迟 (%.0fms)", avgRTT),
				fmt.Sprintf("High TCP Handshake RTT (%.0fms)", avgRTT),
				fmt.Sprintf("SYN → SYN-ACK 平均握手耗时 %.1fms，存在跨区高延迟、链路拥塞或服务端 SYN 队列积压。", avgRTT),
				fmt.Sprintf("Average SYN → SYN-ACK handshake latency is %.1fms, indicating WAN congestion or server backlog.", avgRTT),
				"tcp.syn",
				nil,
			)
		}

		// 2. TCP Retransmission: >= 5% (with >=3 pkts) or >=10 pkts => Error; otherwise => Warning
		if p.retransCount > 0 {
			if (retransPct >= 5.0 && p.retransCount >= 3) || p.retransCount >= 10 {
				addGradedIssue(
					"tcp_retrans",
					"error",
					p.retransCount,
					fmt.Sprintf("严重 TCP 重传 / 丢包 (%.1f%%)", retransPct),
					fmt.Sprintf("Severe TCP Retransmission / Loss (%.1f%%)", retransPct),
					fmt.Sprintf("检测到 %d 个 TCP 重传报文（占比 %.2f%%），路径存在明显丢包、拥塞或 MTU 黑洞。", p.retransCount, retransPct),
					fmt.Sprintf("%d TCP retransmissions (%.2f%%), indicating significant packet loss, congestion, or MTU blackhole.", p.retransCount, retransPct),
					"tcp.retrans",
					p.retransSamples,
				)
			} else {
				addGradedIssue(
					"tcp_retrans",
					"warn",
					p.retransCount,
					fmt.Sprintf("TCP 数据包重传 (%.1f%%)", retransPct),
					fmt.Sprintf("TCP Retransmission (%.1f%%)", retransPct),
					fmt.Sprintf("检测到 %d 个 TCP 重传报文（占比 %.2f%%），说明路径存在轻度丢包或对端确认延迟。", p.retransCount, retransPct),
					fmt.Sprintf("%d TCP retransmissions (%.2f%%) detected on this path.", p.retransCount, retransPct),
					"tcp.retrans",
					p.retransSamples,
				)
			}
		}

		// Precompute hop estimate & Docker/local context so diagnostic copy matches the actual network type
		estHops := -1
		if h, ok := nodeMinHops[dst]; ok && h >= 0 && dst != localIP {
			estHops = h
		} else if h, ok := nodeMinHops[src]; ok && h >= 0 && src != localIP {
			estHops = h
		}
		var srcCtr, dstCtr *PathGraphContainerInfo
		if sn := nodeStats[src]; sn != nil && sn.Container != nil {
			cp := *sn.Container
			srcCtr = &cp
		}
		if dn := nodeStats[dst]; dn != nil && dn.Container != nil {
			cp := *dn.Container
			dstCtr = &cp
		}
		srcZone := ""
		if sn := nodeStats[src]; sn != nil {
			srcZone = sn.Zone
		}
		dstZone := ""
		if dn := nodeStats[dst]; dn != nil {
			dstZone = dn.Zone
		}
		isLocalOrDockerPath := estHops == 0 || srcCtr != nil || dstCtr != nil ||
			srcZone == "docker" || dstZone == "docker" ||
			(srcZone == "local" && dstZone == "local")

		// 3. TCP Out-of-Order (3-tier):
		//    - OK / Info: occasional (<0.5% or small sample) & no retrans/RTT degradation -> keep edge GREEN, expose count in detail panel only
		//    - Warning: sustained >1% (with sufficient sample >=30 pkts & >=3 ooo) OR accompanied by retrans/RTT degradation -> AMBER
		if p.outOfOrderCount > 0 {
			accompaniedByDegradation := p.retransCount > 0 || avgRTT > 150
			sustainedOOO := oooPct > 1.0 && p.packets >= 30 && p.outOfOrderCount >= 3
			if accompaniedByDegradation || sustainedOOO {
				hintZh := "建议排查多路径 ECMP / 网卡多队列抖动。"
				hintEn := "check ECMP multipath routing or NIC RSS queue jitter."
				if isLocalOrDockerPath {
					hintZh = "本机/容器网络路径建议检查宿主机 CPU 软中断负载、docker-proxy 或虚拟网卡（bridge/veth）拥塞。"
					hintEn = "for local/container paths, check host CPU softirq load, docker-proxy, or virtual NIC (bridge/veth) congestion."
				}
				detailZh := fmt.Sprintf("检测到 %d 个 TCP 乱序报文（乱序率 %.2f%%），乱序已影响传输效率/触发重传（重传 %d 包，握手延迟 %.1fms）；%s", p.outOfOrderCount, oooPct, p.retransCount, avgRTT, hintZh)
				detailEn := fmt.Sprintf("%d out-of-order TCP packets (%.2f%%); reordering is impacting throughput or triggering retransmissions (retrans=%d, RTT=%.1fms); %s", p.outOfOrderCount, oooPct, p.retransCount, avgRTT, hintEn)
				if !accompaniedByDegradation {
					detailZh = fmt.Sprintf("检测到持续 TCP 乱序 %d 包（乱序率 %.2f%% > 1%%），已影响传输效率，%s", p.outOfOrderCount, oooPct, hintZh)
					detailEn = fmt.Sprintf("Sustained TCP out-of-order packets: %d (%.2f%% > 1%%), impacting transfer efficiency; %s", p.outOfOrderCount, oooPct, hintEn)
				}
				addGradedIssue(
					"out_of_order",
					"warn",
					p.outOfOrderCount,
					fmt.Sprintf("TCP 报文乱序（%.2f%%，影响效率）", oooPct),
					fmt.Sprintf("TCP Out-of-Order (%.2f%%, Impacting Efficiency)", oooPct),
					detailZh,
					detailEn,
					"tcp.ooo",
					p.oooSamples,
				)
			}
		}

		// 4. TCP RST: heavy RST (>=3) or short/refused connection (<=15 pkts or >=5%) => Error; isolated 1-2 RST on large stream => Warning
		if p.rstCount > 0 {
			if p.rstCount >= 3 || p.packets <= 15 || rstPct >= 5.0 {
				addGradedIssue(
					"tcp_rst",
					"error",
					p.rstCount,
					"TCP 连接被强制重置（RST）",
					"TCP Connection Reset (RST)",
					fmt.Sprintf("路径中出现 %d 个 TCP RST 报文（占比 %.1f%%），常见于目标端口未监听（Connection Refused）、防火墙 REJECT 或中间设备强断连接。", p.rstCount, rstPct),
					fmt.Sprintf("%d TCP RST packets (%.1f%%) observed, typically caused by closed target port, firewall REJECT, or mid-box connection teardown.", p.rstCount, rstPct),
					"tcp.rst",
					p.rstSamples,
				)
			} else {
				addGradedIssue(
					"tcp_rst",
					"warn",
					p.rstCount,
					"偶发 TCP 连接重置（RST）",
					"Occasional TCP Reset (RST)",
					fmt.Sprintf("大流量会话中出现 %d 个偶发 RST 报文（占比 %.2f%%），可能为客户端主动取消或长连接空闲回收。", p.rstCount, rstPct),
					fmt.Sprintf("%d isolated TCP RST packet(s) (%.2f%%) in a high-volume path, possibly client abort or idle keepalive close.", p.rstCount, rstPct),
					"tcp.rst",
					p.rstSamples,
				)
			}
		}

		// 5. TCP Zero Window: >=5 => Error (severe throughput stall), 1-4 => Warning
		if p.zeroWinCount > 0 {
			sev := "warn"
			titleZh := "TCP 零窗口（接收缓冲区满）"
			titleEn := "TCP Zero Window (Receiver Buffer Full)"
			if p.zeroWinCount >= 5 {
				sev = "error"
				titleZh = "持续 TCP 零窗口（吞吐严重受阻）"
				titleEn = "Sustained TCP Zero Window (Throughput Stalled)"
			}
			addGradedIssue(
				"zero_window",
				sev,
				p.zeroWinCount,
				titleZh,
				titleEn,
				fmt.Sprintf("接收端通告 %d 次 TCP Window=0，说明对端应用读取缓慢或内核接收缓冲已满。", p.zeroWinCount),
				fmt.Sprintf("Receiver advertised TCP Window=0 %d time(s), indicating application backpressure or full socket receive buffer.", p.zeroWinCount),
				"tcp.zero_window",
				p.zeroWinSamples,
			)
		}

		baseFilter := fmt.Sprintf("ip == %s && ip == %s", src, dst)
		issues := make([]PathGraphIssue, 0, len(p.issues))
		edgeStatus := "ok"
		for _, ib := range p.issues {
			issueFilter := baseFilter
			if ib.filterSuffix != "" {
				issueFilter = fmt.Sprintf("(%s) && (%s)", baseFilter, ib.filterSuffix)
			}
			issues = append(issues, PathGraphIssue{
				Code:          ib.code,
				Severity:      ib.severity,
				Count:         ib.count,
				TitleZh:       ib.titleZh,
				TitleEn:       ib.titleEn,
				DetailZh:      ib.detailZh,
				DetailEn:      ib.detailEn,
				SamplePackets: ib.samplePackets,
				DisplayFilter: issueFilter,
			})
			if ib.severity == "error" {
				edgeStatus = "error"
			} else if ib.severity == "warn" && edgeStatus != "error" {
				edgeStatus = "warn"
			}
		}
		sort.Slice(issues, func(i, j int) bool {
			if issues[i].Severity != issues[j].Severity {
				return issues[i].Severity == "error"
			}
			if issues[i].Count != issues[j].Count {
				return issues[i].Count > issues[j].Count
			}
			return issues[i].Code < issues[j].Code
		})

		problemFilter := ""
		if edgeStatus != "ok" {
			problemFilter = fmt.Sprintf("(%s) && (anomaly || tcp.rst || tcp.retrans || icmp || dns || http || tls || sip)", baseFilter)
			if len(issues) == 1 && issues[0].DisplayFilter != "" {
				problemFilter = issues[0].DisplayFilter
			}
		}

		edge := PathGraphEdge{
			ID:                src + "->" + dst,
			Source:            src,
			Target:            dst,
			SourceContainer:   srcCtr,
			TargetContainer:   dstCtr,
			Bidirectional:     p.seenAB && p.seenBA,
			Packets:           p.packets,
			Bytes:             p.bytes,
			Protocols:         topKeys(p.protocols, 4),
			TargetPorts:       topIntKeys(dstPortsMap, 5),
			StreamCount:       len(p.streams),
			Status:            edgeStatus,
			AvgHandshakeMs:    avgRTT,
			EstHops:           estHops,
			RetransCount:      p.retransCount,
			RetransPct:        retransPct,
			OutOfOrderCount:   p.outOfOrderCount,
			OutOfOrderPct:     oooPct,
			OutOfOrderSamples: p.oooSamples,
			RSTCount:          p.rstCount,
			UnansweredSYNs:    unansweredByPair[pairKey],
			Issues:            issues,
			DisplayFilter:     baseFilter,
			ProblemFilter:     problemFilter,
		}
		allEdges = append(allEdges, edge)
	}

	// Correlate DNAT & Bridge SNAT/Hairpin paths across built edges
	edgeIdxByID := make(map[string]int, len(allEdges))
	for i := range allEdges {
		edgeIdxByID[allEdges[i].ID] = i
	}

	// Fallback DNAT correlation using container published hostPort->containerPort mappings
	for i := range allEdges {
		e := &allEdges[i]
		if _, ok := dnatMatches[e.ID]; ok {
			continue
		}
		if localIP == "" || e.Source == localIP || e.TargetContainer == nil || len(e.TargetContainer.Ports) == 0 {
			continue
		}
		preIdx, hasPre := edgeIdxByID[e.Source+"->"+localIP]
		if !hasPre {
			continue
		}
		preEdge := &allEdges[preIdx]
		for _, mapping := range e.TargetContainer.Ports {
			// Format: "19092->9092/tcp"
			lhs, rhs, ok := strings.Cut(mapping, "->")
			if !ok {
				continue
			}
			rhsPortStr, _, _ := strings.Cut(rhs, "/")
			hp, err1 := strconv.Atoi(lhs)
			cp, err2 := strconv.Atoi(rhsPortStr)
			if err1 != nil || err2 != nil || hp <= 0 || cp <= 0 {
				continue
			}
			if intSliceContains(preEdge.TargetPorts, hp) && intSliceContains(e.TargetPorts, cp) {
				dnatMatches[e.ID] = dnatMatch{
					clientIP:   e.Source,
					hostIP:     localIP,
					hostPort:   hp,
					targetIP:   e.Target,
					targetPort: cp,
				}
				break
			}
		}
	}

	// Annotate DNAT & SNAT metadata onto edges
	for i := range allEdges {
		e := &allEdges[i]
		if dm, ok := dnatMatches[e.ID]; ok {
			tName := ""
			if e.TargetContainer != nil {
				tName = e.TargetContainer.Name
			}
			e.NAT = &PathGraphNATInfo{
				Type:       "dnat",
				ViaHostIP:  dm.hostIP,
				HostPort:   dm.hostPort,
				TargetPort: dm.targetPort,
				TargetIP:   dm.targetIP,
				TargetName: tName,
			}
			if preIdx, exists := edgeIdxByID[dm.clientIP+"->"+dm.hostIP]; exists && allEdges[preIdx].NAT == nil {
				allEdges[preIdx].NAT = &PathGraphNATInfo{
					Type:       "dnat",
					ViaHostIP:  dm.hostIP,
					HostPort:   dm.hostPort,
					TargetPort: dm.targetPort,
					TargetIP:   dm.targetIP,
					TargetName: tName,
				}
			}
			continue
		}
		// Docker bridge gateway -> container (SNAT / Hairpin MASQUERADE)
		sn := nodeStats[e.Source]
		if sn != nil && sn.Zone == "gateway" && (e.TargetContainer != nil || (nodeStats[e.Target] != nil && nodeStats[e.Target].Zone == "docker")) {
			tName := ""
			if e.TargetContainer != nil {
				tName = e.TargetContainer.Name
			}
			tPort := 0
			if len(e.TargetPorts) > 0 {
				tPort = e.TargetPorts[0]
			}
			hPort := 0
			if e.TargetContainer != nil && tPort > 0 {
				for _, mapping := range e.TargetContainer.Ports {
					lhs, rhs, ok := strings.Cut(mapping, "->")
					if !ok {
						continue
					}
					rhsPortStr, _, _ := strings.Cut(rhs, "/")
					if cp, err := strconv.Atoi(rhsPortStr); err == nil && cp == tPort {
						if hp, err2 := strconv.Atoi(lhs); err2 == nil {
							hPort = hp
							break
						}
					}
				}
			}
			e.NAT = &PathGraphNATInfo{
				Type:          "snat",
				ViaHostIP:     localIP,
				HostPort:      hPort,
				TargetPort:    tPort,
				TargetIP:      e.Target,
				TargetName:    tName,
				BridgeNetwork: sn.BridgeNetwork,
			}
		}
	}

	// Prioritize error -> warn -> highest packet count so problematic paths are never truncated
	sort.Slice(allEdges, func(i, j int) bool {
		ri, rj := statusRank(allEdges[i].Status), statusRank(allEdges[j].Status)
		if ri != rj {
			return ri > rj
		}
		if allEdges[i].Packets != allEdges[j].Packets {
			return allEdges[i].Packets > allEdges[j].Packets
		}
		return allEdges[i].ID < allEdges[j].ID
	})

	const maxGraphEdges = 80
	truncated := false
	if len(allEdges) > maxGraphEdges {
		allEdges = allEdges[:maxGraphEdges]
		truncated = true
	}

	// Collect kept nodes, roles, statuses, and top-level findings
	hasOut := make(map[string]bool)
	hasIn := make(map[string]bool)
	keptNodesMap := make(map[string]*PathGraphNode)
	findings := make([]PathGraphFinding, 0)
	errEdges, warnEdges, okEdges := 0, 0, 0

	for _, e := range allEdges {
		switch e.Status {
		case "error":
			errEdges++
		case "warn":
			warnEdges++
		default:
			okEdges++
		}
		hasOut[e.Source] = true
		hasIn[e.Target] = true

		sn := nodeStats[e.Source]
		tn := nodeStats[e.Target]
		keptNodesMap[e.Source] = sn
		keptNodesMap[e.Target] = tn

		for _, iss := range e.Issues {
			srcCtrName := ""
			if e.SourceContainer != nil {
				srcCtrName = e.SourceContainer.Name
			}
			dstCtrName := ""
			if e.TargetContainer != nil {
				dstCtrName = e.TargetContainer.Name
			}
			findings = append(findings, PathGraphFinding{
				EdgeID:          e.ID,
				Source:          e.Source,
				Target:          e.Target,
				SourceContainer: srcCtrName,
				TargetContainer: dstCtrName,
				Code:            iss.Code,
				Severity:      iss.Severity,
				Count:         iss.Count,
				TitleZh:       iss.TitleZh,
				TitleEn:       iss.TitleEn,
				DetailZh:      iss.DetailZh,
				DetailEn:      iss.DetailEn,
				DisplayFilter: iss.DisplayFilter,
				SamplePackets: iss.SamplePackets,
			})
			if iss.Severity == "error" {
				tn.ErrorCount += iss.Count
				sn.ErrorCount += iss.Count
				tn.Status = "error"
				sn.Status = "error"
			} else {
				tn.WarnCount += iss.Count
				sn.WarnCount += iss.Count
				if tn.Status != "error" {
					tn.Status = "warn"
				}
				if sn.Status != "error" {
					sn.Status = "warn"
				}
			}
		}
	}

	nodes := make([]PathGraphNode, 0, len(keptNodesMap))
	dockerNodes := 0
	for ip, n := range keptNodesMap {
		if n.Container != nil {
			dockerNodes++
		}
		if h, ok := nodeMinHops[ip]; ok {
			n.EstHops = h
		}
		n.Services = topKeys(nodeServices[ip], 4)
		switch {
		case hasOut[ip] && hasIn[ip]:
			n.Role = "hub"
		case hasOut[ip]:
			n.Role = "client"
		default:
			n.Role = "server"
		}
		nodes = append(nodes, *n)
	}

	sort.Slice(nodes, func(i, j int) bool {
		ri, rj := statusRank(nodes[i].Status), statusRank(nodes[j].Status)
		if ri != rj {
			return ri > rj
		}
		ti := nodes[i].InPackets + nodes[i].OutPackets
		tj := nodes[j].InPackets + nodes[j].OutPackets
		if ti != tj {
			return ti > tj
		}
		return nodes[i].ID < nodes[j].ID
	})

	sort.Slice(findings, func(i, j int) bool {
		if findings[i].Severity != findings[j].Severity {
			return findings[i].Severity == "error"
		}
		if findings[i].Count != findings[j].Count {
			return findings[i].Count > findings[j].Count
		}
		return findings[i].EdgeID < findings[j].EdgeID
	})

	return &CapturePathGraph{
		HostID:            opts.HostID,
		HostName:          opts.HostName,
		TotalPackets:      totalPackets,
		DedupedDuplicates: dedupedDuplicates,
		TotalNodes:        len(nodes),
		TotalEdges:        len(allEdges),
		DockerNodes:       dockerNodes,
		ErrorEdges:        errEdges,
		WarnEdges:         warnEdges,
		OkEdges:           okEdges,
		LocalIPHint:       localIP,
		Truncated:         truncated,
		Nodes:             nodes,
		Edges:             allEdges,
		Findings:          findings,
	}, nil
}

const hostContainerIPScript = `
RT=""
if command -v docker >/dev/null 2>&1; then
  RT="docker"
elif command -v podman >/dev/null 2>&1; then
  RT="podman"
fi
[ -z "$RT" ] && exit 0
IDS=$($RT ps -aq 2>/dev/null || true)
[ -z "$IDS" ] && exit 0
echo "RUNTIME=$RT"
$RT inspect --format '{{.Id}}	{{.Name}}	{{.State.Status}}	{{.Config.Image}}	{{range $k,$v := .NetworkSettings.Networks}}{{$k}}={{$v.IPAddress}}|{{$v.GlobalIPv6Address}}|{{$v.Gateway}};{{end}}	{{range $p,$bs := .NetworkSettings.Ports}}{{range $bs}}{{$p}}={{.HostPort}};{{end}}{{end}}' $IDS 2>/dev/null || true
`

// LookupHostContainerIPs best-effort resolves all Docker/Podman container IPs on a host into container metadata.
func (m *Manager) LookupHostContainerIPs(ctx context.Context, host *model.Host, useSudo bool) map[string]*PathGraphContainerInfo {
	topo := m.LookupHostDockerTopology(ctx, host, useSudo)
	if topo == nil {
		return nil
	}
	return topo.ContainerByIP
}

// LookupHostDockerTopology best-effort resolves container IPs, published port mappings, and bridge gateway IPs.
// Uses a short 4-second timeout so path graph rendering is never blocked if Docker is absent or unreachable.
func (m *Manager) LookupHostDockerTopology(ctx context.Context, host *model.Host, useSudo bool) *HostDockerTopology {
	if m == nil || m.sshMgr == nil || host == nil {
		return nil
	}
	pctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()

	stdout, _, _, err := m.sshMgr.ExecOutputWithSudo(pctx, host, hostContainerIPScript, useSudo)
	if err != nil && strings.TrimSpace(stdout) == "" {
		return nil
	}
	return ParseHostDockerTopologyOutput(stdout)
}

// ParseHostContainerIPOutput parses `docker/podman inspect` tab-delimited output into an IP -> container map.
func ParseHostContainerIPOutput(stdout string) map[string]*PathGraphContainerInfo {
	return ParseHostDockerTopologyOutput(stdout).ContainerByIP
}

// ParseHostDockerTopologyOutput parses container IPs, published host->container ports, and bridge gateway IPs.
func ParseHostDockerTopologyOutput(stdout string) *HostDockerTopology {
	topo := &HostDockerTopology{
		ContainerByIP: make(map[string]*PathGraphContainerInfo),
		GatewayByIP:   make(map[string]string),
	}
	runtime := "docker"
	for _, rawLine := range strings.Split(stdout, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "RUNTIME=") {
			runtime = strings.TrimSpace(strings.TrimPrefix(line, "RUNTIME="))
			continue
		}
		parts := strings.Split(line, "\t")
		if len(parts) < 5 {
			continue
		}
		id := strings.TrimSpace(parts[0])
		if len(id) > 12 {
			id = id[:12]
		}
		name := strings.TrimPrefix(strings.TrimSpace(parts[1]), "/")
		status := strings.TrimSpace(parts[2])
		image := strings.TrimSpace(parts[3])
		netsRaw := strings.TrimSpace(parts[4])
		portsRaw := ""
		if len(parts) >= 6 {
			portsRaw = strings.TrimSpace(parts[5])
		}
		var portMappings []string
		seenPortMap := map[string]bool{}
		if portsRaw != "" {
			for _, seg := range strings.Split(portsRaw, ";") {
				seg = strings.TrimSpace(seg)
				if seg == "" {
					continue
				}
				cPortProto, hPort, ok := strings.Cut(seg, "=")
				if !ok || strings.TrimSpace(hPort) == "" || strings.TrimSpace(cPortProto) == "" {
					continue
				}
				entry := fmt.Sprintf("%s->%s", strings.TrimSpace(hPort), strings.TrimSpace(cPortProto))
				if !seenPortMap[entry] {
					seenPortMap[entry] = true
					portMappings = append(portMappings, entry)
				}
			}
		}
		if name == "" || netsRaw == "" {
			continue
		}
		for _, seg := range strings.Split(netsRaw, ";") {
			seg = strings.TrimSpace(seg)
			if seg == "" {
				continue
			}
			netName, addrs, ok := strings.Cut(seg, "=")
			if !ok {
				continue
			}
			netName = strings.TrimSpace(netName)
			addrFields := strings.Split(addrs, "|")
			// Third field (when present) is the Docker network Gateway IP (e.g. 172.18.0.1)
			if len(addrFields) >= 3 {
				gw := strings.TrimSpace(addrFields[2])
				if idx := strings.IndexByte(gw, '/'); idx > 0 {
					gw = gw[:idx]
				}
				if gw != "" && net.ParseIP(gw) != nil && netName != "" {
					topo.GatewayByIP[gw] = netName
				}
			}
			for fi := 0; fi < len(addrFields) && fi < 2; fi++ {
				ipStr := strings.TrimSpace(addrFields[fi])
				if idx := strings.IndexByte(ipStr, '/'); idx > 0 {
					ipStr = ipStr[:idx]
				}
				if ipStr == "" || net.ParseIP(ipStr) == nil {
					continue
				}
				// Prefer running container over exited container if an IP was recycled
				if existing, exists := topo.ContainerByIP[ipStr]; exists && existing.Status == "running" && status != "running" {
					continue
				}
				topo.ContainerByIP[ipStr] = &PathGraphContainerInfo{
					ID:      id,
					Name:    name,
					Image:   image,
					Status:  status,
					Network: netName,
					Runtime: runtime,
					Ports:   portMappings,
				}
			}
		}
	}
	return topo
}

func intSliceContains(arr []int, target int) bool {
	for _, v := range arr {
		if v == target {
			return true
		}
	}
	return false
}

func inspectPacketForPathIssues(
	pkt *DecodedPacket,
	p *pairAgg,
	record func(p *pairAgg, code, severity, titleZh, titleEn, detailZh, detailEn, filterSuffix string, pktNum int),
) {
	// 1. Collect TCP anomaly counters & samples (graded in edge post-pass using full packet counts & rates)
	switch pkt.Anomaly {
	case "retransmission":
		p.retransCount++
		p.retransSamples = appendSamplePkt(p.retransSamples, pkt.Number)
	case "rst":
		p.rstCount++
		p.rstSamples = appendSamplePkt(p.rstSamples, pkt.Number)
	case "zero_window":
		p.zeroWinCount++
		p.zeroWinSamples = appendSamplePkt(p.zeroWinSamples, pkt.Number)
	case "out_of_order":
		p.outOfOrderCount++
		p.oooSamples = appendSamplePkt(p.oooSamples, pkt.Number)
	}

	infoLower := strings.ToLower(pkt.Info)

	// 2. HTTP 4xx / 5xx responses (strip optional TCP anomaly prefix like "[RETRANSMISSION] ")
	if pkt.Protocol == "HTTP" {
		httpInfo := pkt.Info
		if strings.HasPrefix(httpInfo, "[") {
			if idx := strings.Index(httpInfo, "] "); idx > 0 {
				httpInfo = httpInfo[idx+2:]
			}
		}
		if strings.HasPrefix(httpInfo, "HTTP/") {
			parts := strings.Fields(httpInfo)
			if len(parts) >= 2 {
				if code, err := strconv.Atoi(parts[1]); err == nil {
					if code >= 500 {
						record(
							p,
							"http_5xx",
							"error",
							fmt.Sprintf("HTTP %d 服务端错误", code),
							fmt.Sprintf("HTTP %d Server Error", code),
							fmt.Sprintf("响应返回 %s，说明上游服务异常、网关超时或后端崩溃。", httpInfo),
							fmt.Sprintf("HTTP server returned %s, indicating upstream error or gateway failure.", httpInfo),
							"http",
							pkt.Number,
						)
					} else if code >= 400 {
						record(
							p,
							"http_4xx",
							"warn",
							fmt.Sprintf("HTTP %d 请求错误", code),
							fmt.Sprintf("HTTP %d Client Error", code),
							fmt.Sprintf("响应返回 %s，请核查鉴权、路径或请求参数。", httpInfo),
							fmt.Sprintf("HTTP server returned %s; check auth, route, or request parameters.", httpInfo),
							"http",
							pkt.Number,
						)
					}
				}
			}
		}
	}

	// 3. DNS resolution errors (NXDOMAIN / SERVFAIL / REFUSED / FORMERR)
	if pkt.Protocol == "DNS" {
		for _, errCode := range []string{"NXDOMAIN", "SERVFAIL", "REFUSED", "FORMERR"} {
			if strings.Contains(pkt.Info, errCode) {
				record(
					p,
					"dns_error",
					"error",
					fmt.Sprintf("DNS 解析异常 (%s)", errCode),
					fmt.Sprintf("DNS Resolution Error (%s)", errCode),
					fmt.Sprintf("DNS 返回 %s：%s", errCode, pkt.Info),
					fmt.Sprintf("DNS returned %s: %s", errCode, pkt.Info),
					"dns",
					pkt.Number,
				)
				break
			}
		}
	}

	// 4. ICMP unreachable / TTL exceeded
	if (pkt.Protocol == "ICMP" || pkt.Protocol == "ICMPv6") &&
		(strings.Contains(infoLower, "unreachable") || strings.Contains(infoLower, "exceeded")) {
		record(
			p,
			"icmp_error",
			"error",
			"ICMP 不可达 / TTL 超时",
			"ICMP Unreachable / TTL Exceeded",
			fmt.Sprintf("网络层返回 %s，说明路由不可达、端口关闭、防火墙拦截或存在 MTU 分片黑洞。", pkt.Info),
			fmt.Sprintf("Network returned %s, indicating routing failure, blocked port, or MTU blackhole.", pkt.Info),
			"icmp",
			pkt.Number,
		)
	}

	// 5. TLS Fatal Alert (match TLSv1.0/1.1/1.2/1.3 & SSLv3; ignore normal encrypted close_notify)
	if (strings.HasPrefix(pkt.Protocol, "TLS") || strings.HasPrefix(pkt.Protocol, "SSL")) &&
		strings.Contains(infoLower, "fatal alert") {
		record(
			p,
			"tls_alert",
			"error",
			"TLS 握手致命告警 / 证书或协议失败",
			"TLS Fatal Alert / Handshake Failure",
			fmt.Sprintf("检测到 TLS Fatal Alert（%s），请排查证书链、SNI 或 TLS 版本/加密套件兼容性。", pkt.Info),
			fmt.Sprintf("TLS Fatal Alert detected (%s); verify certificate trust, SNI, or cipher/protocol compatibility.", pkt.Info),
			"tls",
			pkt.Number,
		)
	}

	// 6. SIP 4xx/5xx/6xx
	if pkt.Protocol == "SIP" && pkt.Severity == "error" {
		record(
			p,
			"sip_error",
			"error",
			"SIP 信令错误响应",
			"SIP Error Response",
			fmt.Sprintf("SIP 交互返回错误：%s", pkt.Info),
			fmt.Sprintf("SIP returned an error response: %s", pkt.Info),
			"sip",
			pkt.Number,
		)
	}

	// 7. MySQL / Redis errors
	if (pkt.Protocol == "MySQL" && pkt.Severity == "error") ||
		(pkt.Protocol == "Redis" && strings.Contains(pkt.Info, "RESP: -")) {
		record(
			p,
			"db_error",
			"error",
			fmt.Sprintf("%s 协议返回错误", pkt.Protocol),
			fmt.Sprintf("%s Protocol Error", pkt.Protocol),
			fmt.Sprintf("数据层返回错误：%s", pkt.Info),
			fmt.Sprintf("Datastore returned an error: %s", pkt.Info),
			strings.ToLower(pkt.Protocol),
			pkt.Number,
		)
	}
}

func inferDirectionVote(pkt *DecodedPacket) int {
	if pkt.Transport == "TCP" {
		const (
			flagSYN = 0x02
			flagACK = 0x10
		)
		if (pkt.tcpFlagBits&flagSYN) != 0 && (pkt.tcpFlagBits&flagACK) == 0 {
			return 100
		}
		if (pkt.tcpFlagBits&flagSYN) != 0 && (pkt.tcpFlagBits&flagACK) != 0 {
			return -100
		}
	}
	switch pkt.Protocol {
	case "HTTP":
		if strings.HasPrefix(pkt.Info, "HTTP/") {
			return -50
		}
		return 50
	case "DNS":
		if strings.Contains(pkt.Info, "Response") {
			return -50
		}
		if strings.Contains(pkt.Info, "Query") {
			return 50
		}
	case "SIP":
		if strings.HasPrefix(pkt.Info, "SIP/2.0 ") {
			return -50
		}
		return 50
	case "ICMP", "ICMPv6":
		low := strings.ToLower(pkt.Info)
		if strings.Contains(low, "request") {
			return 40
		}
		if strings.Contains(low, "reply") || strings.Contains(low, "unreachable") || strings.Contains(low, "exceeded") {
			return -40
		}
	}
	if pkt.DstPort > 0 && pkt.SrcPort > 0 {
		dstSvc := isServicePort(pkt.DstPort)
		srcSvc := isServicePort(pkt.SrcPort)
		if dstSvc && !srcSvc {
			return 15
		}
		if srcSvc && !dstSvc {
			return -15
		}
		if pkt.DstPort < pkt.SrcPort && pkt.SrcPort >= 32768 {
			return 5
		}
		if pkt.SrcPort < pkt.DstPort && pkt.DstPort >= 32768 {
			return -5
		}
	}
	return 0
}

func isServicePort(p int) bool {
	if p <= 0 {
		return false
	}
	if p <= 1024 {
		return true
	}
	switch p {
	case 1433, 1521, 2181, 2379, 2380, 3000, 3306, 3389, 5000, 5060, 5061,
		5432, 5672, 6379, 6380, 6443, 7001, 8000, 8080, 8081, 8443, 8888,
		9000, 9090, 9092, 9200, 9300, 11211, 27017:
		return true
	}
	return false
}

func classifyIPZone(ipStr, localHint string) string {
	if localHint != "" && ipStr == localHint {
		return "local"
	}
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return "lan"
	}
	if ip.IsLoopback() {
		return "local"
	}
	if ip4 := ip.To4(); ip4 != nil {
		// 172.17.0.0/16 - 172.31.0.0/16 commonly Docker / container bridge subnets
		if ip4[0] == 172 && ip4[1] >= 17 && ip4[1] <= 31 {
			return "docker"
		}
		if ip4[0] == 10 || (ip4[0] == 172 && ip4[1] == 16) || (ip4[0] == 192 && ip4[1] == 168) || (ip4[0] == 169 && ip4[1] == 254) || (ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127) {
			return "lan"
		}
		return "external"
	}
	if ip.IsLinkLocalUnicast() || ip.IsPrivate() {
		return "lan"
	}
	return "external"
}

func estimateHopsFromTTL(ttl uint8) int {
	if ttl == 0 {
		return -1
	}
	var initTTL int
	switch {
	case ttl <= 64:
		initTTL = 64
	case ttl <= 128:
		initTTL = 128
	default:
		initTTL = 255
	}
	h := initTTL - int(ttl)
	if h < 0 {
		return -1
	}
	return h
}

func statusRank(s string) int {
	switch s {
	case "error":
		return 3
	case "warn":
		return 2
	default:
		return 1
	}
}

func topKeys(m map[string]int, limit int) []string {
	type kv struct {
		k string
		v int
	}
	arr := make([]kv, 0, len(m))
	for k, v := range m {
		arr = append(arr, kv{k, v})
	}
	sort.Slice(arr, func(i, j int) bool {
		if arr[i].v != arr[j].v {
			return arr[i].v > arr[j].v
		}
		return arr[i].k < arr[j].k
	})
	if len(arr) > limit {
		arr = arr[:limit]
	}
	out := make([]string, len(arr))
	for i, x := range arr {
		out[i] = x.k
	}
	return out
}

func topIntKeys(m map[int]int, limit int) []int {
	type kv struct {
		k int
		v int
	}
	arr := make([]kv, 0, len(m))
	for k, v := range m {
		arr = append(arr, kv{k, v})
	}
	sort.Slice(arr, func(i, j int) bool {
		if arr[i].v != arr[j].v {
			return arr[i].v > arr[j].v
		}
		return arr[i].k < arr[j].k
	})
	if len(arr) > limit {
		arr = arr[:limit]
	}
	out := make([]int, len(arr))
	for i, x := range arr {
		out[i] = x.k
	}
	return out
}
