package netdebug

import (
	"bytes"
	"encoding/binary"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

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

	// Follow TCP stream (retransmission & -i any duplicates are automatically skipped like Wireshark)
	stream, err := FollowTCPStream(pcapPath, 0, 65536)
	if err != nil {
		t.Fatalf("FollowTCPStream: %v", err)
	}
	if stream.PacketCount != 4 || len(stream.Segments) != 2 {
		t.Fatalf("expected 4 unique packets and 2 deduplicated payload segments in stream 0, got pkts=%d segs=%d", stream.PacketCount, len(stream.Segments))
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

func TestBuildRemoteCaptureScriptGoHelperAndNetns(t *testing.T) {
	goScript := buildRemoteCaptureScript("go_af_packet", "/home/ops/.cache/webops/webops-nethelper-abc123", "eth0", 4242, 1600, 500, 60, true, "port 5060")
	if !strings.Contains(goScript, `exec '/home/ops/.cache/webops/webops-nethelper-abc123' capture --netns-pid 4242 'eth0' 1600 500 60 '1' 'port 5060'`) {
		t.Fatalf("unexpected go_af_packet container script:\n%s", goScript)
	}
	if strings.Contains(goScript, "nsenter") || strings.Contains(goScript, "python3") {
		t.Fatalf("go_af_packet script should not depend on nsenter or python3:\n%s", goScript)
	}
	hostScript := buildRemoteCaptureScript("go_af_packet", "/var/tmp/.webops-bin/webops-nethelper-abc123", "any", 0, 1600, 200, 30, true, "")
	if !strings.Contains(hostScript, `exec '/var/tmp/.webops-bin/webops-nethelper-abc123' capture 'any' 1600 200 30 '1' ''`) {
		t.Fatalf("unexpected go_af_packet host script:\n%s", hostScript)
	}
}

func TestSIPAndSDPDissectAndFilter(t *testing.T) {
	sipInvite := "INVITE sip:34020000001320000001@10.0.0.2:5060 SIP/2.0\r\n" +
		"Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK1234\r\n" +
		"From: <sip:34020000002000000001@10.0.0.1>;tag=a1\r\n" +
		"To: <sip:34020000001320000001@10.0.0.2>\r\n" +
		"Call-ID: gb28181-call-1@10.0.0.1\r\n" +
		"CSeq: 1 INVITE\r\n" +
		"Content-Type: application/sdp\r\n" +
		"Content-Length: 92\r\n\r\n" +
		"v=0\r\no=34020000002000000001 0 0 IN IP4 10.0.0.1\r\ns=Play\r\nc=IN IP4 10.0.0.1\r\nm=video 30000 RTP/AVP 96\r\n"

	sip401 := "SIP/2.0 401 Unauthorized\r\n" +
		"Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK9999\r\n" +
		"Call-ID: reg-1@10.0.0.1\r\n" +
		"CSeq: 1 REGISTER\r\n" +
		"WWW-Authenticate: Digest realm=\"3402000000\", nonce=\"abcd1234\"\r\n" +
		"Content-Length: 0\r\n\r\n"

	dis := NewDissector()
	rawInvite := &RawPacket{
		Timestamp:   time.Now().UTC(),
		LinkType:    LinkTypeLinuxSLL,
		Data:        buildSLLIPv4UDP("10.0.0.1", "10.0.0.2", 5060, 5060, []byte(sipInvite)),
		OriginalLen: uint32(len(sipInvite) + 44),
	}
	pkt1 := dis.Dissect(rawInvite, true)
	if pkt1.Protocol != "SIP" {
		t.Fatalf("expected SIP protocol, got %s", pkt1.Protocol)
	}
	if !strings.Contains(pkt1.Info, "INVITE") || !strings.Contains(pkt1.Info, "CSeq: 1 INVITE") {
		t.Fatalf("unexpected SIP info: %q", pkt1.Info)
	}
	hasSIP, hasSDP := false, false
	for _, l := range pkt1.Layers {
		if strings.Contains(l.Name, "(SIP)") {
			hasSIP = true
		}
		if strings.Contains(l.Name, "(SDP)") && strings.Contains(l.Summary, "m=video 30000") {
			hasSDP = true
		}
	}
	if !hasSIP || !hasSDP {
		t.Fatalf("expected both SIP and SDP layers, got layers=%+v", pkt1.Layers)
	}
	if !MatchDisplayFilter(pkt1, "sip") || !MatchDisplayFilter(pkt1, "sdp") {
		t.Fatalf("expected display filters 'sip' and 'sdp' to match INVITE+SDP")
	}

	raw401 := &RawPacket{
		Timestamp:   time.Now().UTC(),
		LinkType:    LinkTypeLinuxSLL,
		Data:        buildSLLIPv4UDP("10.0.0.2", "10.0.0.1", 5060, 5060, []byte(sip401)),
		OriginalLen: uint32(len(sip401) + 44),
	}
	pkt2 := dis.Dissect(raw401, false)
	if pkt2.Protocol != "SIP" || pkt2.Severity != "warn" {
		t.Fatalf("expected SIP 401 with warn severity, got proto=%s sev=%s", pkt2.Protocol, pkt2.Severity)
	}
	if !MatchDisplayFilter(pkt2, "sip") || MatchDisplayFilter(pkt2, "sdp") {
		t.Fatalf("expected 401 to match 'sip' but not 'sdp'")
	}
}

func TestDarwinNetDebugSupport(t *testing.T) {
	// 1. Darwin sockets fallback parser
	darwinSockOut := "ENGINE=darwin_netstat\n" +
		"Active Internet connections (including servers)\n" +
		"Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)          rxbytes      txbytes  rhiwat  shiwat          process:pid    state  options           gencnt    flags   flags1 usecnt rtncnt fltrs\n" +
		"tcp4       0      0  192.168.1.5.54001      1.1.1.1.443            ESTABLISHED          500          600  131072  131072 Google Chrome He:2048   00182 00000008 00000000000279b9 00000080 04000900      2      0 000000\n" +
		"udp46      0      0  *.5353                 *.*                                           0            0  786896    9216     mDNSResponder:210   00100 00000204 000000000000988a 00000000 00000800      1      0 000000\n"
	sres := ParseSocketsOutput(darwinSockOut)
	if sres.Engine != "darwin_netstat" || sres.Total != 2 {
		t.Fatalf("unexpected darwin sockets result: %+v", sres)
	}
	if sres.Sockets[0].Process != "Google Chrome He" || sres.Sockets[0].PID != 2048 || sres.Sockets[0].RemotePort != 443 {
		t.Fatalf("unexpected darwin tcp socket: %+v", sres.Sockets[0])
	}
	if sres.Sockets[1].Protocol != "udp" || sres.Sockets[1].LocalPort != 5353 || sres.Sockets[1].PID != 210 {
		t.Fatalf("unexpected darwin udp socket: %+v", sres.Sockets[1])
	}

	// 2. Darwin kernel netstack parser (`netstat -ibn`, `netstat -s`, `sysctl`)
	darwinKern := `===OS===
darwin
===DARWIN_IFACES===
Name       Mtu   Network       Address            Ipkts Ierrs     Ibytes    Opkts Oerrs     Obytes  Coll
lo0        16384 <Link#1>                         10968     0    8256690    10968     0    8256690     0
en0        1500  <Link#4>    aa:bb:cc:dd:ee:ff     5000     3    4000000     4500     0    3200000     0
en0        1500  192.168.1     192.168.1.5         5000     -    4000000     4500     -    3200000     -
===DARWIN_TCP_STATS===
tcp:
	5000 packets sent
		150 data packets (15000 bytes) retransmitted
	4800 packets received
	2 listen queue overflows
===DARWIN_UDP_STATS===
udp:
	1200 datagrams received
		4 dropped due to full socket buffers
	900 datagrams output
===SYSCTL===
kern.ipc.somaxconn=128
net.inet.ip.forwarding=0
`
	kres := ParseKernelNetstack(darwinKern, "en")
	if kres.Engine != "darwin_netstat+sysctl" || len(kres.Interfaces) != 2 {
		t.Fatalf("unexpected darwin kernel interfaces: engine=%s ifaces=%+v", kres.Engine, kres.Interfaces)
	}
	if kres.Interfaces[1].Name != "en0" || kres.Interfaces[1].RxErrs != 3 || kres.Interfaces[1].RxBytes != 4000000 {
		t.Fatalf("unexpected darwin en0 counters: %+v", kres.Interfaces[1])
	}
	if kres.TCPStats["OutSegs"] != 5000 || kres.TCPStats["RetransSegs"] != 150 || kres.TCPStats["ListenOverflows"] != 2 {
		t.Fatalf("unexpected darwin tcp stats: %+v", kres.TCPStats)
	}
	if kres.UDPStats["RcvbufErrors"] != 4 || kres.Sysctl["kern.ipc.somaxconn"] != "128" {
		t.Fatalf("unexpected darwin udp/sysctl: udp=%+v sysctl=%+v", kres.UDPStats, kres.Sysctl)
	}
	if len(kres.Alerts) < 4 {
		t.Fatalf("expected >=4 darwin kernel alerts (NIC errs, ListenOverflows, RetransRate, UDP RcvbufErrors), got %d: %+v", len(kres.Alerts), kres.Alerts)
	}

	// 3. Darwin capture script handles `go_bpf` and macOS `tcpdump -i any` auto-resolution
	bpfScript := buildRemoteCaptureScript("go_bpf", "/Users/ops/.cache/webops/webops-nethelper-abc123", "any", 0, 1600, 300, 30, true, "port 443")
	if !strings.Contains(bpfScript, `exec '/Users/ops/.cache/webops/webops-nethelper-abc123' capture 'any' 1600 300 30 '1' 'port 443'`) {
		t.Fatalf("unexpected go_bpf script:\n%s", bpfScript)
	}
	tcpdumpScript := buildRemoteCaptureScript("tcpdump", "", "any", 0, 1600, 300, 30, true, "")
	if !strings.Contains(tcpdumpScript, `route -n get default`) || !strings.Contains(tcpdumpScript, `gtimeout`) {
		t.Fatalf("expected Darwin tcpdump any-interface fallback & gtimeout support:\n%s", tcpdumpScript)
	}
}

func TestNormalizeProtoServerConfig(t *testing.T) {
	// Valid defaults across all 5 protocols
	cases := []struct {
		req       ProtoServerRequest
		wantProto string
		wantTrans string
		wantPort  int
	}{
		{ProtoServerRequest{Protocol: "http"}, "http", "http", 18080},
		{ProtoServerRequest{Protocol: "http", Transport: "https"}, "http", "https", 18443},
		{ProtoServerRequest{Protocol: "tls"}, "tls", "tls", 18443},
		{ProtoServerRequest{Protocol: "dns"}, "dns", "udp", 15353},
		{ProtoServerRequest{Protocol: "dns", Transport: "tcp"}, "dns", "tcp", 15353},
		{ProtoServerRequest{Protocol: "sip"}, "sip", "udp", 5060},
		{ProtoServerRequest{Protocol: "sip", Transport: "tcp", Port: 5070}, "sip", "tcp", 5070},
		{ProtoServerRequest{Protocol: "raw", Transport: "ws"}, "raw", "ws", 19090},
	}
	for _, tc := range cases {
		_, p, tr, _, port, _, err := normalizeProtoServerConfig(tc.req)
		if err != nil {
			t.Fatalf("normalizeProtoServerConfig(%+v) failed: %v", tc.req, err)
		}
		if p != tc.wantProto || tr != tc.wantTrans || port != tc.wantPort {
			t.Fatalf("got (%s,%s,%d) want (%s,%s,%d)", p, tr, port, tc.wantProto, tc.wantTrans, tc.wantPort)
		}
	}

	// Reject unsupported protocol, invalid port, and CRLF header injection
	if _, _, _, _, _, _, err := normalizeProtoServerConfig(ProtoServerRequest{Protocol: "ftp"}); err == nil {
		t.Fatal("expected unsupported protocol to fail")
	}
	if _, _, _, _, _, _, err := normalizeProtoServerConfig(ProtoServerRequest{Protocol: "http", Port: 70000}); err == nil {
		t.Fatal("expected out-of-range port to fail")
	}
	if _, _, _, _, _, _, err := normalizeProtoServerConfig(ProtoServerRequest{
		Protocol: "http",
		Headers:  map[string]string{"X-Test": "ok\r\nInjected: bad"},
	}); err == nil {
		t.Fatal("expected CRLF header injection to fail")
	}
}

func TestLiveCaptureFinishDeliversDoneEvenWhenSubscriberFull(t *testing.T) {
	rec := &CaptureRecord{
		ID:        "cap-burst",
		Name:      "burst-test",
		Status:    "running",
		CreatedAt: time.Now().UTC(),
	}
	lc := newLiveCapture(rec, func() {})
	ch, _, _, done := lc.Subscribe()
	if done {
		t.Fatal("expected live capture not done yet")
	}

	// Saturate subscriber channel far beyond its 1024-event capacity (simulating 20k burst)
	for i := 1; i <= 5000; i++ {
		lc.mu.Lock()
		lc.record.PacketCount = i
		lc.record.ByteCount = int64(i * 1200)
		lc.mu.Unlock()
		lc.publish(CaptureEvent{
			Type:   "packet",
			Packet: &DecodedPacket{Number: i},
		})
	}

	persistedBeforeDone := false
	lc.finish("completed", "", func(finalRec *CaptureRecord) {
		if finalRec.PacketCount != 5000 || finalRec.Status != "completed" {
			t.Errorf("expected persisted record count=5000 status=completed, got %+v", finalRec)
		}
		persistedBeforeDone = true
	})

	if !persistedBeforeDone {
		t.Fatal("expected persist callback to run before finish returned")
	}

	var sawDone *CaptureEvent
	for ev := range ch {
		if ev.Type == "done" {
			e := ev
			sawDone = &e
		}
	}
	if sawDone == nil || sawDone.Record == nil || sawDone.Record.PacketCount != 5000 || sawDone.Record.Status != "completed" {
		t.Fatalf("expected terminal done event with 5000 packets even when channel was full, got %+v", sawDone)
	}
}
