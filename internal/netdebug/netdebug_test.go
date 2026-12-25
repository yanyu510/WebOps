package netdebug

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func execCommand(name string, args ...string) *exec.Cmd {
	return exec.Command(name, args...)
}

func base64Encode(s string) string {
	return base64.StdEncoding.EncodeToString([]byte(s))
}

// Helper builders for synthetic Ethernet / SLL / IPv4 / TCP / UDP / DNS / HTTP / TLS frames.
func buildEthIPv4TCP(srcIP, dstIP string, srcPort, dstPort uint16, seq, ack uint32, flags uint8, payload []byte) []byte {
	eth := make([]byte, 14)
	copy(eth[0:6], []byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55})
	copy(eth[6:12], []byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff})
	binary.BigEndian.PutUint16(eth[12:14], 0x0800)

	tcpLen := 20 + len(payload)
	ipTotal := 20 + tcpLen
	ip := make([]byte, 20)
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(ipTotal))
	ip[8] = 64
	ip[9] = 6 // TCP
	copy(ip[12:16], net.ParseIP(srcIP).To4())
	copy(ip[16:20], net.ParseIP(dstIP).To4())

	tcp := make([]byte, 20)
	binary.BigEndian.PutUint16(tcp[0:2], srcPort)
	binary.BigEndian.PutUint16(tcp[2:4], dstPort)
	binary.BigEndian.PutUint32(tcp[4:8], seq)
	binary.BigEndian.PutUint32(tcp[8:12], ack)
	tcp[12] = 0x50 // 20 bytes
	tcp[13] = flags
	binary.BigEndian.PutUint16(tcp[14:16], 65535)

	var out bytes.Buffer
	out.Write(eth)
	out.Write(ip)
	out.Write(tcp)
	out.Write(payload)
	return out.Bytes()
}

func buildSLLIPv4UDP(srcIP, dstIP string, srcPort, dstPort uint16, payload []byte) []byte {
	sll := make([]byte, 16)
	binary.BigEndian.PutUint16(sll[0:2], 0) // unicast
	binary.BigEndian.PutUint16(sll[2:4], 1) // Ethernet
	binary.BigEndian.PutUint16(sll[4:6], 6)
	binary.BigEndian.PutUint16(sll[14:16], 0x0800)

	udpLen := 8 + len(payload)
	ip := make([]byte, 20)
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(20+udpLen))
	ip[8] = 64
	ip[9] = 17 // UDP
	copy(ip[12:16], net.ParseIP(srcIP).To4())
	copy(ip[16:20], net.ParseIP(dstIP).To4())

	udp := make([]byte, 8)
	binary.BigEndian.PutUint16(udp[0:2], srcPort)
	binary.BigEndian.PutUint16(udp[2:4], dstPort)
	binary.BigEndian.PutUint16(udp[4:6], uint16(udpLen))

	var out bytes.Buffer
	out.Write(sll)
	out.Write(ip)
	out.Write(udp)
	out.Write(payload)
	return out.Bytes()
}

func buildDNSQueryPayload(domain string) []byte {
	var b bytes.Buffer
	b.Write([]byte{0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00})
	for _, lbl := range strings.Split(domain, ".") {
		b.WriteByte(byte(len(lbl)))
		b.WriteString(lbl)
	}
	b.WriteByte(0)
	b.Write([]byte{0x00, 0x01, 0x00, 0x01}) // A IN
	return b.Bytes()
}

func buildTLSClientHelloSNI(sni string) []byte {
	// SNI extension body: listLen(2) + type(1)=0 + nameLen(2) + name
	sniExt := new(bytes.Buffer)
	binary.Write(sniExt, binary.BigEndian, uint16(3+len(sni)))
	sniExt.WriteByte(0)
	binary.Write(sniExt, binary.BigEndian, uint16(len(sni)))
	sniExt.WriteString(sni)

	exts := new(bytes.Buffer)
	binary.Write(exts, binary.BigEndian, uint16(0)) // ext type SNI
	binary.Write(exts, binary.BigEndian, uint16(sniExt.Len()))
	exts.Write(sniExt.Bytes())

	body := new(bytes.Buffer)
	body.Write([]byte{0x03, 0x03}) // TLS 1.2
	body.Write(make([]byte, 32))   // random
	body.WriteByte(0)              // session id len
	body.Write([]byte{0x00, 0x02, 0x13, 0x01})
	body.Write([]byte{0x01, 0x00}) // compression
	binary.Write(body, binary.BigEndian, uint16(exts.Len()))
	body.Write(exts.Bytes())

	hs := new(bytes.Buffer)
	hs.WriteByte(0x01) // ClientHello
	bl := body.Len()
	hs.Write([]byte{byte(bl >> 16), byte(bl >> 8), byte(bl)})
	hs.Write(body.Bytes())

	rec := new(bytes.Buffer)
	rec.Write([]byte{0x16, 0x03, 0x01})
	binary.Write(rec, binary.BigEndian, uint16(hs.Len()))
	rec.Write(hs.Bytes())
	return rec.Bytes()
}

func TestPCAPRoundTripDissectFilterAndFollowStream(t *testing.T) {
	dir := t.TempDir()
	pcapPath := filepath.Join(dir, "sample.pcap")

	f, err := os.Create(pcapPath)
	if err != nil {
		t.Fatal(err)
	}
	pw := NewPCAPWriter(f, 65535, LinkTypeEthernet)
	t0 := time.Date(2026, 12, 24, 1, 0, 0, 0, time.UTC)

	// 1. TCP SYN + SYN-ACK + HTTP GET + HTTP 200 + Retransmission + RST
	_ = pw.WritePacket(t0, buildEthIPv4TCP("10.0.0.10", "10.0.0.20", 54321, 80, 100, 0, 0x02, nil), 0)
	_ = pw.WritePacket(t0.Add(12*time.Millisecond), buildEthIPv4TCP("10.0.0.20", "10.0.0.10", 80, 54321, 500, 101, 0x12, nil), 0)
	httpReq := []byte("GET /api/health HTTP/1.1\r\nHost: webops.local\r\n\r\n")
	_ = pw.WritePacket(t0.Add(20*time.Millisecond), buildEthIPv4TCP("10.0.0.10", "10.0.0.20", 54321, 80, 101, 501, 0x18, httpReq), 0)
	// Duplicate seq -> should flag retransmission
	_ = pw.WritePacket(t0.Add(25*time.Millisecond), buildEthIPv4TCP("10.0.0.10", "10.0.0.20", 54321, 80, 101, 501, 0x18, httpReq), 0)
	httpResp := []byte("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"status\":\"ok\"}")
	_ = pw.WritePacket(t0.Add(35*time.Millisecond), buildEthIPv4TCP("10.0.0.20", "10.0.0.10", 80, 54321, 501, 147, 0x18, httpResp), 0)
	// TLS ClientHello with SNI
	tlsHello := buildTLSClientHelloSNI("api.example.com")
	_ = pw.WritePacket(t0.Add(50*time.Millisecond), buildEthIPv4TCP("10.0.0.10", "93.184.216.34", 55000, 443, 1, 1, 0x18, tlsHello), 0)
	// TCP RST
	_ = pw.WritePacket(t0.Add(60*time.Millisecond), buildEthIPv4TCP("93.184.216.34", "10.0.0.10", 443, 55000, 1, 100, 0x04, nil), 0)
	_ = f.Close()

	pkts, matched, total, err := ReadCapturePackets(pcapPath, "", 0, 100)
	if err != nil {
		t.Fatalf("ReadCapturePackets: %v", err)
	}
	if total != 7 || matched != 7 || len(pkts) != 7 {
		t.Fatalf("expected 7 packets, got total=%d matched=%d len=%d", total, matched, len(pkts))
	}
	if pkts[2].Protocol != "HTTP" || !strings.Contains(pkts[2].Info, "GET /api/health") {
		t.Fatalf("expected HTTP GET at pkt #3, got proto=%s info=%q", pkts[2].Protocol, pkts[2].Info)
	}
	if pkts[3].Anomaly != "retransmission" {
		t.Fatalf("expected retransmission on pkt #4, got %q", pkts[3].Anomaly)
	}
	if !strings.HasPrefix(pkts[5].Protocol, "TLS") || !strings.Contains(pkts[5].Info, "api.example.com") {
		t.Fatalf("expected TLS SNI api.example.com at pkt #6, got proto=%s info=%q", pkts[5].Protocol, pkts[5].Info)
	}
	if pkts[6].Anomaly != "rst" {
		t.Fatalf("expected rst anomaly on pkt #7, got %q", pkts[6].Anomaly)
	}

	// Display filter tests
	httpPkts, httpMatched, _, err := ReadCapturePackets(pcapPath, "http && ip.src == 10.0.0.10", 0, 100)
	if err != nil || httpMatched != 2 || len(httpPkts) != 2 {
		t.Fatalf("expected 2 http client packets, got matched=%d err=%v", httpMatched, err)
	}
	rstPkts, rstMatched, _, err := ReadCapturePackets(pcapPath, "tcp.rst || tls", 0, 100)
	if err != nil || rstMatched != 2 || len(rstPkts) != 2 {
		t.Fatalf("expected 2 packets for 'tcp.rst || tls', got matched=%d", rstMatched)
	}

	// Detail inspection with byte offsets
	detail, err := ReadPacketDetail(pcapPath, 6)
	if err != nil {
		t.Fatalf("ReadPacketDetail: %v", err)
	}
	if len(detail.Layers) < 4 || detail.RawHex == "" {
		t.Fatalf("expected >=4 protocol layers and raw hex, got layers=%d", len(detail.Layers))
	}

	// Follow TCP stream
	stream, err := FollowTCPStream(pcapPath, 0, 65536)
	if err != nil {
		t.Fatalf("FollowTCPStream: %v", err)
	}
	if stream.PacketCount != 5 || len(stream.Segments) != 3 {
		t.Fatalf("expected 5 packets and 3 payload segments in stream 0, got pkts=%d segs=%d", stream.PacketCount, len(stream.Segments))
	}

	// Capture Stats
	stats, err := ComputeCaptureStats(pcapPath, "")
	if err != nil {
		t.Fatalf("ComputeCaptureStats: %v", err)
	}
	if stats.TCPAnomalies.Retransmissions != 1 || stats.TCPAnomalies.RSTCount != 1 || stats.TCPAnomalies.HandshakeCount != 1 {
		t.Fatalf("unexpected TCP anomalies: %+v", stats.TCPAnomalies)
	}
	if stats.TCPAnomalies.AvgHandshakeMs < 11 || stats.TCPAnomalies.AvgHandshakeMs > 13 {
		t.Fatalf("expected ~12ms handshake RTT, got %.2f", stats.TCPAnomalies.AvgHandshakeMs)
	}

	// Filtered Wireshark PCAP export
	var exported bytes.Buffer
	n, err := ExportFilteredPCAP(pcapPath, "tls", &exported)
	if err != nil || n != 1 {
		t.Fatalf("ExportFilteredPCAP expected 1 packet, got n=%d err=%v", n, err)
	}
	pr, err := NewPacketReader(bytes.NewReader(exported.Bytes()))
	if err != nil {
		t.Fatalf("re-read exported pcap: %v", err)
	}
	rp, err := pr.Next()
	if err != nil || len(rp.Data) == 0 {
		t.Fatalf("expected 1 valid packet in exported pcap, err=%v", err)
	}
}

func TestPCAPNGAndLinuxSLLDNS(t *testing.T) {
	// Build a minimal valid PCAPNG file (SHB + IDB(SLL=113) + EPB(DNS query))
	var buf bytes.Buffer
	writeBlock := func(btype uint32, body []byte) {
		pad := (4 - (len(body) % 4)) % 4
		totalLen := uint32(12 + len(body) + pad)
		_ = binary.Write(&buf, binary.LittleEndian, btype)
		_ = binary.Write(&buf, binary.LittleEndian, totalLen)
		buf.Write(body)
		buf.Write(make([]byte, pad))
		_ = binary.Write(&buf, binary.LittleEndian, totalLen)
	}

	// SHB
	var shb bytes.Buffer
	_ = binary.Write(&shb, binary.LittleEndian, uint32(pcapngBOM))
	_ = binary.Write(&shb, binary.LittleEndian, uint16(1))
	_ = binary.Write(&shb, binary.LittleEndian, uint16(0))
	_ = binary.Write(&shb, binary.LittleEndian, int64(-1))
	writeBlock(pcapngSHBType, shb.Bytes())

	// IDB (LinkTypeLinuxSLL = 113)
	var idb bytes.Buffer
	_ = binary.Write(&idb, binary.LittleEndian, uint16(LinkTypeLinuxSLL))
	_ = binary.Write(&idb, binary.LittleEndian, uint16(0))
	_ = binary.Write(&idb, binary.LittleEndian, uint32(65535))
	writeBlock(0x00000001, idb.Bytes())

	// EPB with DNS query
	frame := buildSLLIPv4UDP("192.168.1.5", "8.8.8.8", 41000, 53, buildDNSQueryPayload("github.com"))
	var epb bytes.Buffer
	_ = binary.Write(&epb, binary.LittleEndian, uint32(0)) // iface 0
	ts := uint64(1700000000) * 1_000_000
	_ = binary.Write(&epb, binary.LittleEndian, uint32(ts>>32))
	_ = binary.Write(&epb, binary.LittleEndian, uint32(ts&0xffffffff))
	_ = binary.Write(&epb, binary.LittleEndian, uint32(len(frame)))
	_ = binary.Write(&epb, binary.LittleEndian, uint32(len(frame)))
	epb.Write(frame)
	writeBlock(0x00000006, epb.Bytes())

	pr, err := NewPacketReader(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatalf("NewPacketReader pcapng: %v", err)
	}
	if pr.Format() != "pcapng" {
		t.Fatalf("expected pcapng format, got %s", pr.Format())
	}
	raw, err := pr.Next()
	if err != nil {
		t.Fatalf("pcapng Next: %v", err)
	}
	dis := NewDissector()
	pkt := dis.Dissect(raw, true)
	if pkt.Protocol != "DNS" || !strings.Contains(pkt.Info, "github.com") {
		t.Fatalf("expected DNS github.com from SLL pcapng, got proto=%s info=%q", pkt.Protocol, pkt.Info)
	}
}

func TestFallbackParsersAndValidators(t *testing.T) {
	// 1. /proc/net/tcp fallback parser
	procRaw := `ENGINE=procfs
===PROC_tcp===
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12345
   1: 0A00000A:0016 0B00000A:C350 01 00000001:00000002 00:00000000 00000000     0        0 12346
`
	sockRes := ParseSocketsOutput(procRaw)
	if sockRes.Engine != "procfs" || sockRes.Total != 2 {
		t.Fatalf("expected 2 procfs sockets, got engine=%s total=%d", sockRes.Engine, sockRes.Total)
	}
	if sockRes.Sockets[0].LocalAddr != "127.0.0.1" || sockRes.Sockets[0].LocalPort != 80 || sockRes.Sockets[0].State != "LISTEN" {
		t.Fatalf("unexpected socket[0]: %+v", sockRes.Sockets[0])
	}
	if sockRes.Sockets[1].State != "ESTABLISHED" || sockRes.Sockets[1].RemotePort != 50000 {
		t.Fatalf("unexpected socket[1]: %+v", sockRes.Sockets[1])
	}

	// 2. Kernel netstack procfs parser + alert generation
	kernRaw := `===PROC_DEV===
Inter-|   Receive |  Transmit
  eth0: 102400 500 2 1500 0 0 0 0 204800 600 0 0 0 0 0 0
===PROC_SNMP===
Tcp: RtoAlgorithm RtoMin RtoMax MaxConn ActiveOpens PassiveOpens AttemptFails EstabResets CurrEstab InSegs OutSegs RetransSegs
Tcp: 1 200 120000 -1 10 20 0 1 5 5000 2000 100
Udp: InDatagrams NoPorts InErrors OutDatagrams RcvbufErrors SndbufErrors
Udp: 100 0 0 100 3 0
===PROC_NETSTAT===
TcpExt: SyncookiesSent ListenOverflows ListenDrops
TcpExt: 0 5 12
===CONNTRACK===
COUNT=90000
MAX=100000
===SYSCTL===
net.core.somaxconn=4096
`
	kres := ParseKernelNetstack(kernRaw, "en")
	if len(kres.Interfaces) != 1 || kres.Interfaces[0].RxDrop != 1500 {
		t.Fatalf("unexpected NIC counters: %+v", kres.Interfaces)
	}
	if kres.ConntrackPct != 90 || kres.TCPStats["ListenOverflows"] != 5 {
		t.Fatalf("unexpected kernel stats: conntrack=%.1f tcp=%+v", kres.ConntrackPct, kres.TCPStats)
	}
	if len(kres.Alerts) < 4 {
		t.Fatalf("expected >=4 alerts (NIC errs/drops, conntrack, ListenOverflows, Retrans, UDP), got %d", len(kres.Alerts))
	}

	// 3. BPF & port validators (anti-injection)
	if _, err := ValidateBPF("tcp and port 443"); err != nil {
		t.Fatalf("valid BPF rejected: %v", err)
	}
	for _, bad := range []string{"port 80; rm -rf /", "port 80 | cat /etc/passwd", "$(whoami)", "tcp && id"} {
		if _, err := ValidateBPF(bad); err == nil {
			t.Fatalf("malicious BPF should be rejected: %q", bad)
		}
	}
	ports, err := ParsePortList("22,80,443,8000-8002", 64)
	if err != nil || len(ports) != 6 {
		t.Fatalf("ParsePortList failed: ports=%v err=%v", ports, err)
	}
}

func TestPythonFallbackScriptsRuntime(t *testing.T) {
	if _, err := os.Stat("/usr/bin/python3"); err != nil {
		t.Skip("python3 not available in test environment")
	}
	// 1. Verify all embedded Python scripts compile cleanly via python3 -c "compile(...)"
	scripts := map[string]string{
		"af_packet":  pythonAFPacketScript,
		"port_scan":  pythonPortScanScript,
		"echo":       pythonEchoServerScript,
		"http_probe": pythonHTTPProbeScript,
		"tls":        pythonTLSInspectScript,
		"dns":        pythonDNSProbeScript,
		"raw":        pythonRawProbeScript,
		"bw_sink":    pythonBWSinkScript,
		"bw_client":  pythonBWClientScript,
	}
	for name, src := range scripts {
		cmd := execCommand("python3", "-c", "import base64,sys; compile(base64.b64decode(sys.argv[1]), '<"+name+">', 'exec')", base64Encode(src))
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("python script %s failed to compile: %v\n%s", name, err, string(out))
		}
	}

	// 2. End-to-end test of pythonPortScanScript with the exact sys.argv.pop(1) wrapper against a real local listener
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen loopback: %v", err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err == nil {
			_, _ = conn.Write([]byte("SSH-2.0-WebOpsTest\r\n"))
			_ = conn.Close()
		}
	}()
	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	scanCmd := execCommand(
		"python3", "-c",
		`import base64,sys; c=base64.b64decode(sys.argv.pop(1)); exec(compile(c, '<scan>', 'exec'))`,
		base64Encode(pythonPortScanScript), "127.0.0.1", "tcp", portStr, "1500", "1", "4",
	)
	out, err := scanCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("pythonPortScanScript runtime failed: %v\n%s", err, string(out))
	}
	if !strings.Contains(string(out), `"open": true`) || !strings.Contains(string(out), "SSH-2.0-WebOpsTest") {
		t.Fatalf("unexpected port scan output: %s", string(out))
	}

	// 3. Verify pythonAFPacketScript parses all 6 positional arguments without ValueError
	// (In unprivileged test sandbox it should exit cleanly with Permission denied, NOT a ValueError!)
	capScript := buildRemoteCaptureScript("python3_af_packet", "any", 0, 1600, 10, 1, true, "tcp and port 80")
	if !strings.Contains(capScript, "sys.argv.pop(1)") {
		t.Fatalf("expected sys.argv.pop(1) in buildRemoteCaptureScript")
	}
	capCmd := execCommand("sh", "-c", capScript)
	capOut, _ := capCmd.CombinedOutput()
	if strings.Contains(string(capOut), "ValueError") || strings.Contains(string(capOut), "Traceback") {
		t.Fatalf("pythonAFPacketScript threw unexpected Python traceback:\n%s", string(capOut))
	}

	// 4. Verify tcpdump command wraps BPF in parens without '--'
	tdScript := buildRemoteCaptureScript("tcpdump", "eth0", 0, 1600, 100, 30, true, "tcp and port 443")
	if strings.Contains(tdScript, " -- ") || !strings.Contains(tdScript, `export PATH="$PATH:/usr/local/sbin:/usr/sbin:/sbin"`) {
		t.Fatalf("unexpected tcpdump script:\n%s", tdScript)
	}
}
