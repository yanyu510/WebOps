//go:build darwin

package main

import (
	"encoding/binary"
	"net"
	"testing"
)

func TestDarwinBPFNullLinkFilter(t *testing.T) {
	// Build a BSD Loopback (DLT_NULL=0) IPv4 UDP packet on port 5060
	pkt := make([]byte, 4+20+8)
	binary.LittleEndian.PutUint32(pkt[0:4], 2) // AF_INET
	pkt[4] = 0x45
	pkt[13] = 17 // UDP
	copy(pkt[16:20], net.ParseIP("127.0.0.1").To4())
	copy(pkt[20:24], net.ParseIP("127.0.0.1").To4())
	binary.BigEndian.PutUint16(pkt[24:26], 12345)
	binary.BigEndian.PutUint16(pkt[26:28], 5060)

	f := newCaptureFilter(false, "", "udp and port 5060")
	if !f.allowLinkType(pkt, 0) {
		t.Fatal("expected DLT_NULL UDP 5060 packet to match")
	}
	f2 := newCaptureFilter(false, "", "tcp and port 443")
	if f2.allowLinkType(pkt, 0) {
		t.Fatal("expected DLT_NULL UDP 5060 packet to be filtered out by tcp and port 443")
	}
}

func TestDarwinNetstatVAndTracerouteParsers(t *testing.T) {
	sample := `Active Internet connections (including servers)
Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)          rxbytes      txbytes  rhiwat  shiwat          process:pid    state  options           gencnt    flags   flags1 usecnt rtncnt fltrs
tcp4       0      0  192.168.1.10.54049     10.0.0.1.443           ESTABLISHED          502          577  131584  131768 Google Chrome He:1775   00182 00000008 00000000000279b9 00000080 04000900      2      0 000000
tcp4       0      0  127.0.0.1.8080         *.*                    LISTEN                 0            0  131072  131072          webops:9912   00100 00000000 0000000000010000 00000000 00000000      1      0 000000
udp46      0      0  *.5353                 *.*                                           0            0  786896    9216     mDNSResponder:210   00100 00000204 000000000000988a 00000000 00000800      1      0 000000
`
	entries := parseDarwinNetstatV(sample)
	if len(entries) != 3 {
		t.Fatalf("expected 3 sockets, got %d: %+v", len(entries), entries)
	}
	if entries[0].Process != "Google Chrome He" || entries[0].PID != 1775 || entries[0].RemotePort != 443 || entries[0].State != "ESTABLISHED" {
		t.Fatalf("unexpected tcp4 entry[0]: %+v", entries[0])
	}
	if entries[1].LocalAddr != "127.0.0.1" || entries[1].LocalPort != 8080 || entries[1].State != "LISTEN" || entries[1].Process != "webops" {
		t.Fatalf("unexpected tcp4 listen entry[1]: %+v", entries[1])
	}
	if entries[2].Protocol != "udp" || entries[2].LocalPort != 5353 || entries[2].PID != 210 {
		t.Fatalf("unexpected udp entry[2]: %+v", entries[2])
	}

	traceSample := `traceroute to 1.1.1.1 (1.1.1.1), 20 hops max, 52 byte packets
 1  192.168.1.1  1.201 ms  1.150 ms  1.300 ms
 2  * * *
 3  1.1.1.1  12.400 ms  12.200 ms  12.600 ms
`
	hops := parseDarwinTraceroute(traceSample, 3)
	if len(hops) != 3 || hops[0].Host != "192.168.1.1" || hops[1].LossPct != 100 || hops[2].Host != "1.1.1.1" || hops[2].AvgMs != 12.4 {
		t.Fatalf("unexpected darwin traceroute hops: %+v", hops)
	}
}
