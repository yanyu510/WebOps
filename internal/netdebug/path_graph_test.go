package netdebug

import (
	"encoding/binary"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func buildTestEthIPv4TCP(srcIP, dstIP string, srcPort, dstPort uint16, seq, ack uint32, flags, ttl uint8, payload []byte) []byte {
	tcpLen := 20 + len(payload)
	ipLen := 20 + tcpLen
	buf := make([]byte, 14+ipLen)
	// Ethernet II IPv4
	buf[12] = 0x08
	buf[13] = 0x00
	// IPv4
	ip := buf[14:]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(ipLen))
	ip[8] = ttl
	ip[9] = 6 // TCP
	copy(ip[12:16], net.ParseIP(srcIP).To4())
	copy(ip[16:20], net.ParseIP(dstIP).To4())
	// TCP
	tcp := ip[20:]
	binary.BigEndian.PutUint16(tcp[0:2], srcPort)
	binary.BigEndian.PutUint16(tcp[2:4], dstPort)
	binary.BigEndian.PutUint32(tcp[4:8], seq)
	binary.BigEndian.PutUint32(tcp[8:12], ack)
	tcp[12] = 0x50 // 20-byte header
	tcp[13] = flags
	binary.BigEndian.PutUint16(tcp[14:16], 65535)
	copy(tcp[20:], payload)
	return buf
}

func buildTestEthIPv4UDP(srcIP, dstIP string, srcPort, dstPort uint16, ttl uint8, payload []byte) []byte {
	udpLen := 8 + len(payload)
	ipLen := 20 + udpLen
	buf := make([]byte, 14+ipLen)
	buf[12] = 0x08
	buf[13] = 0x00
	ip := buf[14:]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(ipLen))
	ip[8] = ttl
	ip[9] = 17 // UDP
	copy(ip[12:16], net.ParseIP(srcIP).To4())
	copy(ip[16:20], net.ParseIP(dstIP).To4())
	udp := ip[20:]
	binary.BigEndian.PutUint16(udp[0:2], srcPort)
	binary.BigEndian.PutUint16(udp[2:4], dstPort)
	binary.BigEndian.PutUint16(udp[4:6], uint16(udpLen))
	copy(udp[8:], payload)
	return buf
}

func TestBuildCapturePathGraph(t *testing.T) {
	dir := t.TempDir()
	pcapPath := filepath.Join(dir, "sample.pcap")
	f, err := os.Create(pcapPath)
	if err != nil {
		t.Fatal(err)
	}
	pw := NewPCAPWriter(f, 65535, LinkTypeEthernet)
	if err := pw.WriteHeader(); err != nil {
		t.Fatal(err)
	}

	t0 := time.Now().UTC()
	write := func(dtMs int, raw []byte) {
		if err := pw.WritePacket(t0.Add(time.Duration(dtMs)*time.Millisecond), raw, uint32(len(raw))); err != nil {
			t.Fatal(err)
		}
	}

	// 1. Healthy path: 10.0.0.10 -> 10.0.0.20:80 (SYN, SYN-ACK, ACK, HTTP 200)
	write(0, buildTestEthIPv4TCP("10.0.0.10", "10.0.0.20", 51000, 80, 100, 0, 0x02, 64, nil))
	write(12, buildTestEthIPv4TCP("10.0.0.20", "10.0.0.10", 80, 51000, 200, 101, 0x12, 63, nil))
	write(20, buildTestEthIPv4TCP("10.0.0.10", "10.0.0.20", 51000, 80, 101, 201, 0x10, 64, []byte("GET /health HTTP/1.1\r\nHost: svc\r\n\r\n")))
	write(30, buildTestEthIPv4TCP("10.0.0.20", "10.0.0.10", 80, 51000, 201, 136, 0x18, 63, []byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")))

	// 2. Unanswered SYN (firewall DROP blackhole): 10.0.0.10 -> 172.18.0.5:3306
	write(50, buildTestEthIPv4TCP("10.0.0.10", "172.18.0.5", 51001, 3306, 500, 0, 0x02, 64, nil))
	write(1050, buildTestEthIPv4TCP("10.0.0.10", "172.18.0.5", 51001, 3306, 500, 0, 0x02, 64, nil))

	// 3. Error path with RST + HTTP 502: 10.0.0.10 -> 1.1.1.1:443 (TTL=59 -> 5 hops)
	write(100, buildTestEthIPv4TCP("10.0.0.10", "1.1.1.1", 51002, 8080, 900, 0, 0x02, 64, nil))
	write(120, buildTestEthIPv4TCP("1.1.1.1", "10.0.0.10", 8080, 51002, 1200, 901, 0x12, 59, nil))
	write(130, buildTestEthIPv4TCP("1.1.1.1", "10.0.0.10", 8080, 51002, 1201, 901, 0x18, 59, []byte("HTTP/1.1 502 Bad Gateway\r\n\r\n")))
	write(140, buildTestEthIPv4TCP("1.1.1.1", "10.0.0.10", 8080, 51002, 1229, 901, 0x04, 59, nil))

	// 4. DNS NXDOMAIN error: 10.0.0.10 -> 8.8.8.8:53
	dnsResp := []byte{
		0x12, 0x34, // ID
		0x81, 0x83, // Flags: Response, NXDOMAIN (rcode=3)
		0x00, 0x01, // QDCOUNT=1
		0x00, 0x00, // ANCOUNT=0
		0x00, 0x00, 0x00, 0x00,
		0x03, 'b', 'a', 'd', 0x04, 'h', 'o', 's', 't', 0x00,
		0x00, 0x01, 0x00, 0x01,
	}
	write(150, buildTestEthIPv4UDP("8.8.8.8", "10.0.0.10", 53, 55000, 57, dnsResp))

	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	g, err := BuildCapturePathGraph(pcapPath, "", "10.0.0.10")
	if err != nil {
		t.Fatalf("BuildCapturePathGraph failed: %v", err)
	}

	if g.TotalEdges != 4 {
		t.Fatalf("expected 4 edges, got %d", g.TotalEdges)
	}
	if g.ErrorEdges != 3 || g.OkEdges != 1 {
		t.Fatalf("expected 3 error edges and 1 ok edge, got error=%d warn=%d ok=%d", g.ErrorEdges, g.WarnEdges, g.OkEdges)
	}
	if g.LocalIPHint != "10.0.0.10" {
		t.Fatalf("expected LocalIPHint 10.0.0.10, got %q", g.LocalIPHint)
	}

	edgeMap := map[string]PathGraphEdge{}
	for _, e := range g.Edges {
		edgeMap[e.ID] = e
	}

	eHealthy, ok := edgeMap["10.0.0.10->10.0.0.20"]
	if !ok || eHealthy.Status != "ok" {
		t.Fatalf("expected healthy edge 10.0.0.10->10.0.0.20 ok, got %+v", eHealthy)
	}

	eBlackhole, ok := edgeMap["10.0.0.10->172.18.0.5"]
	if !ok || eBlackhole.Status != "error" || eBlackhole.UnansweredSYNs != 1 {
		t.Fatalf("expected unanswered SYN error on 10.0.0.10->172.18.0.5, got %+v", eBlackhole)
	}

	eExt, ok := edgeMap["10.0.0.10->1.1.1.1"]
	if !ok || eExt.Status != "error" || eExt.EstHops != 5 || eExt.RSTCount != 1 {
		t.Fatalf("expected 10.0.0.10->1.1.1.1 error with 5 hops & 1 RST, got %+v", eExt)
	}

	eDNS, ok := edgeMap["10.0.0.10->8.8.8.8"]
	if !ok || eDNS.Status != "error" {
		t.Fatalf("expected DNS error on 10.0.0.10->8.8.8.8, got %+v", eDNS)
	}

	// Test Docker container IP enrichment
	ctrMap := ParseHostContainerIPOutput("RUNTIME=docker\nabcdef1234567890\t/mysql-primary\trunning\tmysql:8.0\tapp_net=172.18.0.5|;\n")
	if len(ctrMap) != 1 || ctrMap["172.18.0.5"] == nil || ctrMap["172.18.0.5"].Name != "mysql-primary" {
		t.Fatalf("unexpected container IP map: %+v", ctrMap)
	}
	g2, err := BuildCapturePathGraphWithOptions(pcapPath, "", PathGraphOptions{
		HostID:        "h1",
		HostName:      "node-1",
		LocalHostHint: "10.0.0.10",
		ContainerByIP: ctrMap,
	})
	if err != nil {
		t.Fatalf("BuildCapturePathGraphWithOptions failed: %v", err)
	}
	if g2.DockerNodes != 1 {
		t.Fatalf("expected 1 docker node, got %d", g2.DockerNodes)
	}
	foundMysqlNode := false
	for _, n := range g2.Nodes {
		if n.ID == "172.18.0.5" && n.Container != nil && n.Container.Name == "mysql-primary" && n.Label == "mysql-primary" {
			foundMysqlNode = true
		}
	}
	if !foundMysqlNode {
		t.Fatalf("expected mysql-primary container label on 172.18.0.5, got nodes: %+v", g2.Nodes)
	}
}

func TestBuildCapturePathGraphSeverityGrading(t *testing.T) {
	dir := t.TempDir()
	pcapPath := filepath.Join(dir, "grading.pcap")
	f, err := os.Create(pcapPath)
	if err != nil {
		t.Fatal(err)
	}
	pw := NewPCAPWriter(f, 65535, LinkTypeEthernet)
	if err := pw.WriteHeader(); err != nil {
		t.Fatal(err)
	}

	t0 := time.Now().UTC()
	stepMs := 0
	write := func(raw []byte) {
		stepMs += 2
		if err := pw.WritePacket(t0.Add(time.Duration(stepMs)*time.Millisecond), raw, uint32(len(raw))); err != nil {
			t.Fatal(err)
		}
	}

	// Case 1 (OK / Info): 250 packets with 1 occasional out-of-order (0.4% < 0.5%), no retrans/RTT issue -> edge stays "ok"
	var seq uint32 = 1000
	payload10 := []byte("0123456789")
	for i := 0; i < 248; i++ {
		write(buildTestEthIPv4TCP("10.0.1.1", "10.0.1.2", 40001, 80, seq, 1, 0x10, 64, payload10))
		seq += 10
	}
	// Send seq+10 first, then seq (1 out-of-order packet, not a retransmission)
	write(buildTestEthIPv4TCP("10.0.1.1", "10.0.1.2", 40001, 80, seq+10, 1, 0x10, 64, payload10))
	write(buildTestEthIPv4TCP("10.0.1.1", "10.0.1.2", 40001, 80, seq, 1, 0x10, 64, payload10))

	// Case 2 (Warning): 50 packets with 4 out-of-order (8% > 1% and >=30 samples) -> edge becomes "warn"
	seq = 2000
	for i := 0; i < 42; i++ {
		write(buildTestEthIPv4TCP("10.0.2.1", "10.0.2.2", 40002, 80, seq, 1, 0x10, 64, payload10))
		seq += 10
	}
	for i := 0; i < 4; i++ {
		write(buildTestEthIPv4TCP("10.0.2.1", "10.0.2.2", 40002, 80, seq+10, 1, 0x10, 64, payload10))
		write(buildTestEthIPv4TCP("10.0.2.1", "10.0.2.2", 40002, 80, seq, 1, 0x10, 64, payload10))
		seq += 20
	}

	// Case 3 (Error): 40 packets with 4 retransmissions (10% >= 5% and >=3) -> edge becomes "error"
	seq = 3000
	for i := 0; i < 36; i++ {
		write(buildTestEthIPv4TCP("10.0.3.1", "10.0.3.2", 40003, 80, seq, 1, 0x10, 64, payload10))
		seq += 10
	}
	for i := 0; i < 4; i++ {
		write(buildTestEthIPv4TCP("10.0.3.1", "10.0.3.2", 40003, 80, seq-10, 1, 0x10, 64, payload10))
	}

	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	g, err := BuildCapturePathGraph(pcapPath, "", "")
	if err != nil {
		t.Fatalf("BuildCapturePathGraph failed: %v", err)
	}
	edgeMap := map[string]PathGraphEdge{}
	for _, e := range g.Edges {
		edgeMap[e.ID] = e
	}

	e1 := edgeMap["10.0.1.1->10.0.1.2"]
	if e1.Status != "ok" || e1.OutOfOrderCount != 1 || len(e1.Issues) != 0 {
		t.Fatalf("expected Case 1 OK/Info (status=ok, ooo=1, issues=0), got status=%s ooo=%d pct=%.2f issues=%+v", e1.Status, e1.OutOfOrderCount, e1.OutOfOrderPct, e1.Issues)
	}

	e2 := edgeMap["10.0.2.1->10.0.2.2"]
	if e2.Status != "warn" || e2.OutOfOrderCount != 4 || len(e2.Issues) == 0 || e2.Issues[0].Code != "out_of_order" {
		t.Fatalf("expected Case 2 Warning (status=warn, ooo=4), got status=%s ooo=%d pct=%.2f issues=%+v", e2.Status, e2.OutOfOrderCount, e2.OutOfOrderPct, e2.Issues)
	}

	e3 := edgeMap["10.0.3.1->10.0.3.2"]
	if e3.Status != "error" || e3.RetransCount != 4 {
		t.Fatalf("expected Case 3 Error (status=error, retrans=4), got status=%s retrans=%d pct=%.2f issues=%+v", e3.Status, e3.RetransCount, e3.RetransPct, e3.Issues)
	}
}

func buildTestSLL2IPv4TCP(ifIndex uint32, pktType uint8, ipID uint16, srcIP, dstIP string, srcPort, dstPort uint16, seq, ack uint32, flags uint8, payload []byte) []byte {
	tcpLen := 20 + len(payload)
	ipLen := 20 + tcpLen
	buf := make([]byte, 20+ipLen)
	// SLL2 (DLT 276) 20-byte header
	binary.BigEndian.PutUint16(buf[0:2], 0x0800)
	binary.BigEndian.PutUint32(buf[4:8], ifIndex)
	buf[10] = pktType
	// IPv4
	ip := buf[20:]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(ipLen))
	binary.BigEndian.PutUint16(ip[4:6], ipID)
	ip[8] = 64
	ip[9] = 6
	copy(ip[12:16], net.ParseIP(srcIP).To4())
	copy(ip[16:20], net.ParseIP(dstIP).To4())
	// TCP
	tcp := ip[20:]
	binary.BigEndian.PutUint16(tcp[0:2], srcPort)
	binary.BigEndian.PutUint16(tcp[2:4], dstPort)
	binary.BigEndian.PutUint32(tcp[4:8], seq)
	binary.BigEndian.PutUint32(tcp[8:12], ack)
	tcp[12] = 0x50
	tcp[13] = flags
	binary.BigEndian.PutUint16(tcp[14:16], 65535)
	copy(tcp[20:], payload)
	return buf
}

func buildTestSLL1IPv4TCP(pktType uint16, ipID uint16, srcIP, dstIP string, srcPort, dstPort uint16, seq, ack uint32, flags uint8, payload []byte) []byte {
	tcpLen := 20 + len(payload)
	ipLen := 20 + tcpLen
	buf := make([]byte, 16+ipLen)
	// SLL1 (DLT 113) 16-byte header
	binary.BigEndian.PutUint16(buf[0:2], pktType)
	binary.BigEndian.PutUint16(buf[14:16], 0x0800)
	// IPv4
	ip := buf[16:]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(ipLen))
	binary.BigEndian.PutUint16(ip[4:6], ipID)
	ip[8] = 64
	ip[9] = 6
	copy(ip[12:16], net.ParseIP(srcIP).To4())
	copy(ip[16:20], net.ParseIP(dstIP).To4())
	// TCP
	tcp := ip[20:]
	binary.BigEndian.PutUint16(tcp[0:2], srcPort)
	binary.BigEndian.PutUint16(tcp[2:4], dstPort)
	binary.BigEndian.PutUint32(tcp[4:8], seq)
	binary.BigEndian.PutUint32(tcp[8:12], ack)
	tcp[12] = 0x50
	tcp[13] = flags
	binary.BigEndian.PutUint16(tcp[14:16], 65535)
	copy(tcp[20:], payload)
	return buf
}

func TestLinuxAnyBridgeAndGSODedup(t *testing.T) {
	dir := t.TempDir()

	// 1. SLL2 (-i any) host -> Docker container via br-xxxx (ifIndex=5) + veth (ifIndex=9):
	//    - Exact forwarded duplicates + GSO 3-way split on bridge->veth MUST NOT cause false retrans/ooo!
	//    - A genuine retransmission on the SAME interface (ifIndex=5, 25ms later, new ipID) MUST still be detected!
	sll2Path := filepath.Join(dir, "any_sll2.pcap")
	f, err := os.Create(sll2Path)
	if err != nil {
		t.Fatal(err)
	}
	pw := NewPCAPWriter(f, 65535, LinkTypeLinuxSLL2)
	if err := pw.WriteHeader(); err != nil {
		t.Fatal(err)
	}
	t0 := time.Now().UTC()
	writeAt := func(offsetUs int64, raw []byte) {
		if err := pw.WritePacket(t0.Add(time.Duration(offsetUs)*time.Microsecond), raw, uint32(len(raw))); err != nil {
			t.Fatal(err)
		}
	}

	bigPayload := make([]byte, 4344)
	segPayload := make([]byte, 1448)
	var seq uint32 = 10000
	var ipID uint16 = 100
	var tsUs int64 = 0

	// 20 GSO bursts from 192.168.110.40 -> 172.19.0.3:10002 (br-xxxx if5 + veth if9 split into 3 MSS segments each)
	for i := 0; i < 20; i++ {
		writeAt(tsUs, buildTestSLL2IPv4TCP(5, 4, ipID, "192.168.110.40", "172.19.0.3", 52000, 10002, seq, 1, 0x18, bigPayload))
		// 40us later on veth (if9): 3 GSO-split MSS frames
		writeAt(tsUs+40, buildTestSLL2IPv4TCP(9, 0, ipID, "192.168.110.40", "172.19.0.3", 52000, 10002, seq, 1, 0x10, segPayload))
		writeAt(tsUs+55, buildTestSLL2IPv4TCP(9, 0, ipID+1, "192.168.110.40", "172.19.0.3", 52000, 10002, seq+1448, 1, 0x10, segPayload))
		writeAt(tsUs+70, buildTestSLL2IPv4TCP(9, 0, ipID+2, "192.168.110.40", "172.19.0.3", 52000, 10002, seq+2896, 1, 0x18, segPayload))
		seq += 4344
		ipID += 3
		tsUs += 5000
	}

	// Second flow on SAME SLL2 if5 with a REAL TCP retransmission (25ms later, same if5, incremented ipID)
	writeAt(200_000, buildTestSLL2IPv4TCP(5, 4, 500, "192.168.110.40", "10.0.9.9", 53000, 443, 5000, 1, 0x18, segPayload))
	writeAt(225_000, buildTestSLL2IPv4TCP(5, 4, 501, "192.168.110.40", "10.0.9.9", 53000, 443, 5000, 1, 0x18, segPayload))

	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	g, err := BuildCapturePathGraph(sll2Path, "", "192.168.110.40")
	if err != nil {
		t.Fatalf("BuildCapturePathGraph(sll2) failed: %v", err)
	}
	if g.DedupedDuplicates != 60 {
		t.Fatalf("expected 60 deduped GSO veth copies, got %d", g.DedupedDuplicates)
	}
	edgeMap := map[string]PathGraphEdge{}
	for _, e := range g.Edges {
		edgeMap[e.ID] = e
	}
	eDocker := edgeMap["192.168.110.40->172.19.0.3"]
	if eDocker.Status != "ok" || eDocker.RetransCount != 0 || eDocker.OutOfOrderCount != 0 || eDocker.Packets != 20 {
		t.Fatalf("expected clean deduped docker path (status=ok, pkts=20, retrans=0, ooo=0), got %+v", eDocker)
	}
	eReal := edgeMap["192.168.110.40->10.0.9.9"]
	if eReal.RetransCount != 1 {
		t.Fatalf("expected real same-interface retransmission to be detected (retrans=1), got %+v", eReal)
	}

	// 2. Legacy SLL1 (DLT 113) -i any capture with identical bridge duplicate + GSO split
	sll1Path := filepath.Join(dir, "any_sll1.pcap")
	f1, err := os.Create(sll1Path)
	if err != nil {
		t.Fatal(err)
	}
	pw1 := NewPCAPWriter(f1, 65535, LinkTypeLinuxSLL)
	if err := pw1.WriteHeader(); err != nil {
		t.Fatal(err)
	}
	writeSLL1 := func(offsetUs int64, raw []byte) {
		if err := pw1.WritePacket(t0.Add(time.Duration(offsetUs)*time.Microsecond), raw, uint32(len(raw))); err != nil {
			t.Fatal(err)
		}
	}
	// Exact copy (same ipID, OUTGOING -> HOST) + GSO split within 100us
	writeSLL1(0, buildTestSLL1IPv4TCP(4, 700, "192.168.110.40", "172.19.0.3", 52001, 10002, 1000, 1, 0x18, segPayload))
	writeSLL1(30, buildTestSLL1IPv4TCP(0, 700, "192.168.110.40", "172.19.0.3", 52001, 10002, 1000, 1, 0x18, segPayload))
	writeSLL1(2000, buildTestSLL1IPv4TCP(4, 701, "192.168.110.40", "172.19.0.3", 52001, 10002, 2448, 1, 0x18, bigPayload))
	writeSLL1(2040, buildTestSLL1IPv4TCP(4, 701, "192.168.110.40", "172.19.0.3", 52001, 10002, 2448, 1, 0x10, segPayload))
	writeSLL1(2060, buildTestSLL1IPv4TCP(4, 702, "192.168.110.40", "172.19.0.3", 52001, 10002, 3896, 1, 0x10, segPayload))
	writeSLL1(2080, buildTestSLL1IPv4TCP(4, 703, "192.168.110.40", "172.19.0.3", 52001, 10002, 5344, 1, 0x18, segPayload))
	if err := f1.Close(); err != nil {
		t.Fatal(err)
	}

	g1, err := BuildCapturePathGraph(sll1Path, "", "192.168.110.40")
	if err != nil {
		t.Fatalf("BuildCapturePathGraph(sll1) failed: %v", err)
	}
	if g1.DedupedDuplicates != 4 {
		t.Fatalf("expected 4 deduped copies on SLL1, got %d", g1.DedupedDuplicates)
	}
	if len(g1.Edges) != 1 || g1.Edges[0].Status != "ok" || g1.Edges[0].RetransCount != 0 || g1.Edges[0].OutOfOrderCount != 0 {
		t.Fatalf("expected SLL1 bridge/GSO path to be clean ok, got %+v", g1.Edges)
	}
}

func TestHighBitISNAndTruncatedGSOWireLen(t *testing.T) {
	dir := t.TempDir()
	pcapPath := filepath.Join(dir, "high_isn_and_snaplen.pcap")
	f, err := os.Create(pcapPath)
	if err != nil {
		t.Fatal(err)
	}
	// Simulate default snaplen=1600
	pw := NewPCAPWriter(f, 1600, LinkTypeLinuxSLL2)
	if err := pw.WriteHeader(); err != nil {
		t.Fatal(err)
	}
	t0 := time.Now().UTC()

	// 1. High-bit ISN (>= 2^31) normal in-order stream (250 packets) + 32-bit wraparound -> MUST have 0 out_of_order!
	seg := make([]byte, 1000)
	var seq uint32 = 0xD0000000 // 3,489,660,928 (> 2^31)
	var tsUs int64
	for i := 0; i < 250; i++ {
		raw := buildTestSLL2IPv4TCP(5, 4, uint16(i+1), "192.168.110.40", "172.19.0.3", 54000, 10002, seq, 1, 0x18, seg)
		if err := pw.WritePacket(t0.Add(time.Duration(tsUs)*time.Microsecond), raw, uint32(len(raw))); err != nil {
			t.Fatal(err)
		}
		seq += 1000
		tsUs += 1000
	}

	// 2. Snaplen=1600 truncated GSO frame (OriginalLen = 20+20+20+4344 = 4404, Captured = 1600)
	//    followed 50us later by 3 veth MSS slices -> ALL 3 slices MUST be deduped, 0 retrans, 0 ooo!
	bigPayload := make([]byte, 4344)
	fullGSO := buildTestSLL2IPv4TCP(5, 4, 900, "192.168.110.40", "172.19.0.4", 54001, 10002, 0xE0000000, 1, 0x18, bigPayload)
	truncGSO := fullGSO[:1600]
	if err := pw.WritePacket(t0.Add(500*time.Millisecond), truncGSO, uint32(len(fullGSO))); err != nil {
		t.Fatal(err)
	}
	mss := make([]byte, 1448)
	for i := 0; i < 3; i++ {
		s := buildTestSLL2IPv4TCP(9, 0, uint16(900+i), "192.168.110.40", "172.19.0.4", 54001, 10002, 0xE0000000+uint32(i*1448), 1, 0x10, mss)
		if err := pw.WritePacket(t0.Add(500*time.Millisecond+time.Duration(40+i*10)*time.Microsecond), s, uint32(len(s))); err != nil {
			t.Fatal(err)
		}
	}

	// 3. Local Docker sustained out-of-order warning text must mention softirq/docker-proxy (NOT ECMP)
	var dseq uint32 = 0xC0000000
	for i := 0; i < 32; i++ {
		raw := buildTestSLL2IPv4TCP(5, 4, uint16(1000+i), "192.168.110.40", "172.19.0.5", 54002, 10002, dseq, 1, 0x10, seg)
		if err := pw.WritePacket(t0.Add(time.Duration(700+i)*time.Millisecond), raw, uint32(len(raw))); err != nil {
			t.Fatal(err)
		}
		dseq += 1000
	}
	for i := 0; i < 4; i++ {
		raw1 := buildTestSLL2IPv4TCP(5, 4, uint16(1100+i*2), "192.168.110.40", "172.19.0.5", 54002, 10002, dseq+1000, 1, 0x10, seg)
		raw2 := buildTestSLL2IPv4TCP(5, 4, uint16(1101+i*2), "192.168.110.40", "172.19.0.5", 54002, 10002, dseq, 1, 0x10, seg)
		if err := pw.WritePacket(t0.Add(time.Duration(750+i*10)*time.Millisecond), raw1, uint32(len(raw1))); err != nil {
			t.Fatal(err)
		}
		if err := pw.WritePacket(t0.Add(time.Duration(755+i*10)*time.Millisecond), raw2, uint32(len(raw2))); err != nil {
			t.Fatal(err)
		}
		dseq += 2000
	}

	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	g, err := BuildCapturePathGraph(pcapPath, "", "192.168.110.40")
	if err != nil {
		t.Fatalf("BuildCapturePathGraph failed: %v", err)
	}
	edges := map[string]PathGraphEdge{}
	for _, e := range g.Edges {
		edges[e.ID] = e
	}

	eHigh := edges["192.168.110.40->172.19.0.3"]
	if eHigh.Status != "ok" || eHigh.OutOfOrderCount != 0 || eHigh.RetransCount != 0 {
		t.Fatalf("high-bit ISN stream falsely flagged: %+v", eHigh)
	}

	eGSO := edges["192.168.110.40->172.19.0.4"]
	if eGSO.Status != "ok" || eGSO.OutOfOrderCount != 0 || eGSO.RetransCount != 0 || eGSO.Packets != 1 {
		t.Fatalf("snaplen-truncated GSO stream not cleanly deduped: %+v", eGSO)
	}

	eLocalOOO := edges["192.168.110.40->172.19.0.5"]
	if eLocalOOO.Status != "warn" || len(eLocalOOO.Issues) == 0 {
		t.Fatalf("expected local docker OOO warn, got %+v", eLocalOOO)
	}
	if strings.Contains(eLocalOOO.Issues[0].DetailZh, "ECMP") || !strings.Contains(eLocalOOO.Issues[0].DetailZh, "docker-proxy") {
		t.Fatalf("expected local/docker hint instead of ECMP, got: %s", eLocalOOO.Issues[0].DetailZh)
	}
}

func TestAuditFixesTLSReuseKeepAliveFollowStreamAndFilters(t *testing.T) {
	dir := t.TempDir()
	pcapPath := filepath.Join(dir, "audit_fixes.pcap")
	f, err := os.Create(pcapPath)
	if err != nil {
		t.Fatal(err)
	}
	pw := NewPCAPWriter(f, 65535, LinkTypeLinuxSLL2)
	if err := pw.WriteHeader(); err != nil {
		t.Fatal(err)
	}
	t0 := time.Now().UTC()
	writeAt := func(ms int64, raw []byte) {
		if err := pw.WritePacket(t0.Add(time.Duration(ms)*time.Millisecond), raw, uint32(len(raw))); err != nil {
			t.Fatal(err)
		}
	}

	// 1. TLSv1.2 Plaintext Fatal Alert (recLen=2, level=2, desc=40 handshake_failure) -> MUST trigger tls_alert error
	tlsFatal := []byte{21, 3, 3, 0, 2, 2, 40}
	writeAt(0, buildTestSLL2IPv4TCP(5, 4, 1, "10.0.0.1", "10.0.0.2", 50001, 443, 1000, 1, 0x18, tlsFatal))

	// 2. TLSv1.2 Encrypted Alert (recLen=26, normal close_notify) -> MUST NOT trigger tls_alert error
	tlsEncAlert := make([]byte, 5+26)
	tlsEncAlert[0], tlsEncAlert[1], tlsEncAlert[2], tlsEncAlert[3], tlsEncAlert[4] = 21, 3, 3, 0, 26
	writeAt(10, buildTestSLL2IPv4TCP(5, 4, 2, "10.0.0.1", "10.0.0.3", 50002, 443, 1000, 1, 0x18, tlsEncAlert))

	// 3. Port reuse (new SYN with lower ISN) + 1-byte TCP Keep-Alive probe -> MUST have 0 ooo & 0 retrans!
	seg := []byte("HELLO_WORLD_12345")
	writeAt(20, buildTestSLL2IPv4TCP(5, 4, 10, "10.0.0.1", "10.0.0.4", 50003, 80, 900000, 0, 0x02, nil))
	writeAt(25, buildTestSLL2IPv4TCP(5, 0, 11, "10.0.0.4", "10.0.0.1", 80, 50003, 800000, 900001, 0x12, nil))
	writeAt(30, buildTestSLL2IPv4TCP(5, 4, 12, "10.0.0.1", "10.0.0.4", 50003, 80, 900001, 800001, 0x18, seg))
	// 1-byte Keep-Alive probe (seq == maxEndSeq - 1 = 900001 + 17 - 1 = 900017)
	writeAt(40, buildTestSLL2IPv4TCP(5, 4, 13, "10.0.0.1", "10.0.0.4", 50003, 80, 900017, 800001, 0x10, []byte{0x00}))
	// Port reuse: brand new SYN with much smaller ISN=10000 on same 4-tuple
	writeAt(100, buildTestSLL2IPv4TCP(5, 4, 14, "10.0.0.1", "10.0.0.4", 50003, 80, 10000, 0, 0x02, nil))
	writeAt(105, buildTestSLL2IPv4TCP(5, 0, 15, "10.0.0.4", "10.0.0.1", 80, 50003, 20000, 10001, 0x12, nil))
	writeAt(110, buildTestSLL2IPv4TCP(5, 4, 16, "10.0.0.1", "10.0.0.4", 50003, 80, 10001, 20001, 0x18, seg))

	// 4. FollowTCPStream with -i any duplicate + retransmitted HTTP 500 -> stream should NOT duplicate payload & HTTP 500 keeps [RETRANSMISSION]
	http500 := []byte("HTTP/1.1 500 Internal Server Error\r\nContent-Length: 4\r\n\r\nFAIL")
	writeAt(200, buildTestSLL2IPv4TCP(5, 4, 20, "10.0.0.5", "10.0.0.1", 8080, 50004, 100, 1, 0x18, http500))
	// Cross-interface -i any duplicate (if9, 1ms later)
	writeAt(201, buildTestSLL2IPv4TCP(9, 0, 20, "10.0.0.5", "10.0.0.1", 8080, 50004, 100, 1, 0x18, http500))
	// Same-interface real retransmission (if5, 50ms later)
	writeAt(250, buildTestSLL2IPv4TCP(5, 4, 21, "10.0.0.5", "10.0.0.1", 8080, 50004, 100, 1, 0x18, http500))

	// 5. Tail-cutoff SYN sent at t=1400ms (only 100ms before lastCaptureTS=1500ms) -> MUST NOT trigger syn_no_reply!
	writeAt(1400, buildTestSLL2IPv4TCP(5, 4, 30, "10.0.0.1", "10.0.0.6", 50005, 80, 7777, 0, 0x02, nil))
	// Last packet at t=1500ms to establish capture end time
	writeAt(1500, buildTestSLL2IPv4TCP(5, 4, 31, "10.0.0.1", "10.0.0.4", 50003, 80, 10001+uint32(len(seg)), 20001, 0x18, seg))

	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	g, err := BuildCapturePathGraph(pcapPath, "", "10.0.0.1")
	if err != nil {
		t.Fatalf("BuildCapturePathGraph failed: %v", err)
	}
	edges := map[string]PathGraphEdge{}
	for _, e := range g.Edges {
		edges[e.ID] = e
	}

	if e := edges["10.0.0.1->10.0.0.2"]; e.Status != "error" || len(e.Issues) == 0 || e.Issues[0].Code != "tls_alert" {
		t.Fatalf("expected TLSv1.2 Fatal Alert error on 10.0.0.1->10.0.0.2, got %+v", e)
	}
	if e := edges["10.0.0.1->10.0.0.3"]; e.Status != "ok" {
		t.Fatalf("expected TLS Encrypted Alert close_notify to stay ok, got %+v", e)
	}
	if e := edges["10.0.0.1->10.0.0.4"]; e.Status != "ok" || e.OutOfOrderCount != 0 || e.RetransCount != 0 {
		t.Fatalf("expected port-reuse + keep-alive path to stay ok with 0 ooo/retrans, got %+v", e)
	}
	if e := edges["10.0.0.1->10.0.0.6"]; e.Status != "ok" || e.UnansweredSYNs != 0 {
		t.Fatalf("expected tail-cutoff single SYN (<1s) not to false-alarm syn_no_reply, got %+v", e)
	}

	// Verify HTTP 500 severity, [RETRANSMISSION] prefix preservation, dup filter, and FollowTCPStream dedup
	pkts, _, _, err := ReadCapturePackets(pcapPath, "ip == 10.0.0.5", 0, 50)
	if err != nil || len(pkts) != 3 {
		t.Fatalf("expected 3 raw packets on 10.0.0.5, got %d err=%v", len(pkts), err)
	}
	if pkts[0].Severity != "error" {
		t.Fatalf("expected HTTP 500 packet severity=error, got %q", pkts[0].Severity)
	}
	if !pkts[1].Duplicate {
		t.Fatalf("expected second packet (if9 copy) to be marked Duplicate=true")
	}
	if pkts[2].Anomaly != "retransmission" || !strings.HasPrefix(pkts[2].Info, "[RETRANSMISSION] HTTP/1.1 500") {
		t.Fatalf("expected retransmitted HTTP 500 to preserve [RETRANSMISSION] prefix, got anomaly=%q info=%q", pkts[2].Anomaly, pkts[2].Info)
	}
	dupMatched, _, _, _ := ReadCapturePackets(pcapPath, "dup", 0, 50)
	if len(dupMatched) != 1 {
		t.Fatalf("expected 'dup' filter to match 1 packet, got %d", len(dupMatched))
	}
	streamRes, err := FollowTCPStream(pcapPath, pkts[0].StreamID, 64*1024)
	if err != nil {
		t.Fatalf("FollowTCPStream failed: %v", err)
	}
	if len(streamRes.Segments) != 1 {
		t.Fatalf("expected FollowTCPStream to dedup -i any copy & retransmission into 1 segment, got %d", len(streamRes.Segments))
	}
}

func TestDockerDNATAndBridgeGatewayDetection(t *testing.T) {
	// 1. Parse docker inspect output containing container IP, gateway IP, and published ports
	rawInspect := strings.Join([]string{
		"RUNTIME=docker",
		"1111222233334444\t/hp-kafka\trunning\tbitnami/kafka:3.7\thp-net=172.18.0.3||172.18.0.1;\t9092/tcp=19092;",
		"5555666677778888\t/hypt-storm-dev\trunning\tstorm:latest\thypt-net=192.168.0.2||192.168.0.1;\t",
	}, "\n")
	topo := ParseHostDockerTopologyOutput(rawInspect)
	if topo == nil {
		t.Fatalf("expected non-nil topology")
	}
	if topo.ContainerByIP["172.18.0.3"] == nil || topo.ContainerByIP["172.18.0.3"].Name != "hp-kafka" {
		t.Fatalf("expected hp-kafka container on 172.18.0.3, got %+v", topo.ContainerByIP)
	}
	if len(topo.ContainerByIP["172.18.0.3"].Ports) != 1 || topo.ContainerByIP["172.18.0.3"].Ports[0] != "19092->9092/tcp" {
		t.Fatalf("expected published port 19092->9092/tcp, got %+v", topo.ContainerByIP["172.18.0.3"].Ports)
	}
	if topo.GatewayByIP["172.18.0.1"] != "hp-net" {
		t.Fatalf("expected bridge gateway 172.18.0.1 -> hp-net, got %+v", topo.GatewayByIP)
	}

	// 2. Build a PCAP capturing:
	//    a) Pre-DNAT (eth0): 192.168.110.97:54321 -> 192.168.110.40:19092 (seq=1000)
	//    b) Post-DNAT (br-hp 50µs later): 192.168.110.97:54321 -> 172.18.0.3:9092 (same seq=1000)
	//    c) Hairpin SNAT / bridge gateway: 172.18.0.1:41234 -> 172.18.0.3:9092
	dir := t.TempDir()
	pcapPath := filepath.Join(dir, "dnat.pcap")
	f, err := os.Create(pcapPath)
	if err != nil {
		t.Fatal(err)
	}
	pw := NewPCAPWriter(f, 65535, LinkTypeLinuxSLL2)
	if err := pw.WriteHeader(); err != nil {
		t.Fatal(err)
	}
	t0 := time.Now().UTC()
	writeAt := func(us int64, raw []byte) {
		if err := pw.WritePacket(t0.Add(time.Duration(us)*time.Microsecond), raw, uint32(len(raw))); err != nil {
			t.Fatal(err)
		}
	}

	payload := []byte("KAFKA_PRODUCE_REQ")
	// Pre-DNAT on eth0 (ifIndex=2)
	writeAt(0, buildTestSLL2IPv4TCP(2, 0, 100, "192.168.110.97", "192.168.110.40", 54321, 19092, 1000, 1, 0x18, payload))
	// Post-DNAT on docker bridge (ifIndex=8, 50us later, same srcIP/srcPort/seq, rewritten dstIP/dstPort)
	writeAt(50, buildTestSLL2IPv4TCP(8, 4, 100, "192.168.110.97", "172.18.0.3", 54321, 9092, 1000, 1, 0x18, payload))
	// Bridge Gateway / Hairpin SNAT leg
	writeAt(2000, buildTestSLL2IPv4TCP(8, 4, 200, "172.18.0.1", "172.18.0.3", 41234, 9092, 5000, 1, 0x18, payload))

	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	g, err := BuildCapturePathGraphWithOptions(pcapPath, "", PathGraphOptions{
		HostID:        "h1",
		HostName:      "hw",
		LocalHostHint: "192.168.110.40",
		ContainerByIP: topo.ContainerByIP,
		GatewayByIP:   topo.GatewayByIP,
	})
	if err != nil {
		t.Fatalf("BuildCapturePathGraphWithOptions failed: %v", err)
	}

	nodes := map[string]PathGraphNode{}
	for _, n := range g.Nodes {
		nodes[n.ID] = n
	}
	edges := map[string]PathGraphEdge{}
	for _, e := range g.Edges {
		edges[e.ID] = e
	}

	// Verify 172.18.0.1 is classified as gateway ("hp-net"), NOT docker container
	gwNode, ok := nodes["172.18.0.1"]
	if !ok || gwNode.Zone != "gateway" || gwNode.BridgeNetwork != "hp-net" {
		t.Fatalf("expected 172.18.0.1 to be zone=gateway bridgeNetwork=hp-net, got %+v", gwNode)
	}

	// Verify pre-DNAT ingress edge 192.168.110.97 -> 192.168.110.40
	preEdge, ok := edges["192.168.110.97->192.168.110.40"]
	if !ok || preEdge.NAT == nil || preEdge.NAT.Type != "dnat" || preEdge.NAT.ViaHostIP != "192.168.110.40" || preEdge.NAT.HostPort != 19092 || preEdge.NAT.TargetPort != 9092 || preEdge.NAT.TargetIP != "172.18.0.3" {
		t.Fatalf("expected dnat on 192.168.110.97->192.168.110.40, got %+v (nat=%+v)", preEdge, preEdge.NAT)
	}

	// Verify post-DNAT edge 192.168.110.97 -> 172.18.0.3 carries viaHostIp=192.168.110.40
	postEdge, ok := edges["192.168.110.97->172.18.0.3"]
	if !ok || postEdge.NAT == nil || postEdge.NAT.Type != "dnat" || postEdge.NAT.ViaHostIP != "192.168.110.40" || postEdge.NAT.HostPort != 19092 || postEdge.NAT.TargetPort != 9092 {
		t.Fatalf("expected dnat with viaHostIp=192.168.110.40 on 192.168.110.97->172.18.0.3, got %+v", postEdge)
	}

	// Verify bridge gateway SNAT edge 172.18.0.1 -> 172.18.0.3
	snatEdge, ok := edges["172.18.0.1->172.18.0.3"]
	if !ok || snatEdge.NAT == nil || snatEdge.NAT.Type != "snat" || snatEdge.NAT.BridgeNetwork != "hp-net" {
		t.Fatalf("expected snat with bridgeNetwork=hp-net on 172.18.0.1->172.18.0.3, got %+v", snatEdge)
	}
}
