package main

import (
	"encoding/binary"
	"net"
	"strings"
	"testing"
	"time"
)

func buildTestEthUDPPkt(srcIP, dstIP string, srcPort, dstPort uint16) []byte {
	pkt := make([]byte, 14+20+8)
	binary.BigEndian.PutUint16(pkt[12:14], 0x0800)
	pkt[14] = 0x45
	pkt[23] = 17 // UDP
	copy(pkt[26:30], net.ParseIP(srcIP).To4())
	copy(pkt[30:34], net.ParseIP(dstIP).To4())
	binary.BigEndian.PutUint16(pkt[34:36], srcPort)
	binary.BigEndian.PutUint16(pkt[36:38], dstPort)
	return pkt
}

func TestCaptureFilter(t *testing.T) {
	f := newCaptureFilter(true, "10.0.0.1 55555 10.0.0.2 22", "udp and net 10.0.0.0/24 and portrange 5060-5061")
	if !f.allow(buildTestEthUDPPkt("10.0.0.10", "10.0.0.20", 12345, 5060), false) {
		t.Fatal("expected UDP 5060 in 10.0.0.0/24 to match")
	}
	if f.allow(buildTestEthUDPPkt("192.168.1.10", "192.168.1.20", 12345, 5060), false) {
		t.Fatal("expected 192.168.1.0/24 to be filtered out")
	}
	if f.allow(buildTestEthUDPPkt("10.0.0.10", "10.0.0.20", 12345, 8080), false) {
		t.Fatal("expected port 8080 outside 5060-5061 to be filtered out")
	}
}

func TestSIPDigestAuthAndUDPExchange(t *testing.T) {
	// Spin up local mock SIP UDP server requiring RFC 2617 Digest MD5 on REGISTER
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()

	srvAddr := pc.LocalAddr().(*net.UDPAddr)
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 8192)
		for i := 0; i < 2; i++ {
			_ = pc.SetReadDeadline(time.Now().Add(3 * time.Second))
			n, from, rerr := pc.ReadFrom(buf)
			if rerr != nil {
				return
			}
			msg := string(buf[:n])
			if !strings.Contains(msg, "Authorization: Digest") {
				resp := "SIP/2.0 401 Unauthorized\r\n" +
					"Call-ID: test-call\r\n" +
					"CSeq: 1 REGISTER\r\n" +
					"WWW-Authenticate: Digest realm=\"3402000000\", nonce=\"deadbeef01\", qop=\"auth\"\r\n" +
					"Content-Length: 0\r\n\r\n"
				_, _ = pc.WriteTo([]byte(resp), from)
			} else {
				resp := "SIP/2.0 200 OK\r\n" +
					"Server: WVP-Pro-Mock/1.0\r\n" +
					"Call-ID: test-call\r\n" +
					"CSeq: 2 REGISTER\r\n" +
					"Expires: 3600\r\n" +
					"Content-Length: 0\r\n\r\n"
				_, _ = pc.WriteTo([]byte(resp), from)
			}
		}
	}()

	conn, err := dialSIP("udp", srvAddr.String(), "127.0.0.1", false, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	cfg := sipProbeCfg{
		Transport: "udp",
		Target:    "127.0.0.1",
		Port:      srvAddr.Port,
		Method:    "REGISTER",
		FromUser:  "34020000001320000001",
		Username:  "34020000001320000001",
		Password:  "12345678",
	}
	reqURI := "sip:127.0.0.1"
	req1 := buildSIPRequest(&cfg, "udp", "REGISTER", reqURI, "127.0.0.1", "127.0.0.1", "5060", "test-call", "tag1", 1, "", "")
	r1, err := exchangeSIP(conn, "udp", req1, 2*time.Second)
	if err != nil {
		t.Fatalf("exchange 1 failed: %v", err)
	}
	p1 := parseSIPResponse(r1)
	if p1.statusCode != 401 {
		t.Fatalf("expected 401, got %d", p1.statusCode)
	}
	authHdr := buildSIPDigestHeader(p1.headerCI("WWW-Authenticate"), cfg.Username, cfg.Password, "REGISTER", reqURI)
	if !strings.Contains(authHdr, `realm="3402000000"`) || !strings.Contains(authHdr, `qop=auth`) {
		t.Fatalf("unexpected digest header: %s", authHdr)
	}
	req2 := buildSIPRequest(&cfg, "udp", "REGISTER", reqURI, "127.0.0.1", "127.0.0.1", "5060", "test-call", "tag1", 2, "Authorization", authHdr)
	r2, err := exchangeSIP(conn, "udp", req2, 2*time.Second)
	if err != nil {
		t.Fatalf("exchange 2 failed: %v", err)
	}
	p2 := parseSIPResponse(r2)
	if p2.statusCode != 200 || p2.headerCI("Server") != "WVP-Pro-Mock/1.0" {
		t.Fatalf("expected 200 OK from mock server, got %+v", p2)
	}
	<-done
}
