package main

import (
	"encoding/binary"
	"net"
	"strings"
	"testing"
)

func TestCTNetlinkRoundTripCodecAndCanonicalFormat(t *testing.T) {
	// Build a synthetic kernel ctnetlink message for a Docker DNAT TCP ESTABLISHED flow + counters + mark + zone + id
	origAttr, err := encodeTupleAttr(ctaTupleOrig, ctAFInet, 6, net.ParseIP("10.0.0.8"), net.ParseIP("192.168.1.10"), 52344, 8080, false, 0, 0, 0)
	if err != nil {
		t.Fatalf("encode orig tuple: %v", err)
	}
	replyAttr, err := encodeTupleAttr(ctaTupleReply, ctAFInet, 6, net.ParseIP("172.17.0.3"), net.ParseIP("10.0.0.8"), 80, 52344, false, 0, 0, 0)
	if err != nil {
		t.Fatalf("encode reply tuple: %v", err)
	}

	var cntOrig []byte
	var u64 [8]byte
	binary.BigEndian.PutUint64(u64[:], 15)
	cntOrig = appendNLA(cntOrig, ctaCountersPackets, u64[:])
	binary.BigEndian.PutUint64(u64[:], 2400)
	cntOrig = appendNLA(cntOrig, ctaCountersBytes, u64[:])

	tcpInfo := appendNLAU8(nil, ctaProtoInfoTCPState, 3) // ESTABLISHED
	protoInfo := appendNLA(nil, nlaFNested|ctaProtoInfoTCP, tcpInfo)

	var attrs []byte
	attrs = append(attrs, origAttr...)
	attrs = append(attrs, replyAttr...)
	attrs = appendNLAU32BE(attrs, ctaStatus, ipsSeenReply|ipsAssured|ipsConfirmed)
	attrs = appendNLAU32BE(attrs, ctaTimeout, 431990)
	attrs = appendNLAU32BE(attrs, ctaMark, 7)
	attrs = appendNLAU16BE(attrs, ctaZone, 2)
	attrs = appendNLAU32BE(attrs, ctaUse, 3)
	attrs = appendNLAU32BE(attrs, ctaID, 987654)
	attrs = appendNLA(attrs, nlaFNested|ctaProtoInfo, protoInfo)
	attrs = appendNLA(attrs, nlaFNested|ctaCountersOrig, cntOrig)

	msg := buildNFNetlinkMessage(ipctnlMsgCTNew, 0, 1, ctAFInet, attrs)
	entry, ok := decodeCTNetlinkPayload(msg[16:])
	if !ok {
		t.Fatalf("decodeCTNetlinkPayload returned false")
	}
	line := formatCTCanonicalLine(entry)
	for _, want := range []string{
		"ipv4 2 tcp 6 431990 ESTABLISHED",
		"src=10.0.0.8 dst=192.168.1.10 sport=52344 dport=8080",
		"packets=15 bytes=2400",
		"src=172.17.0.3 dst=10.0.0.8 sport=80 dport=52344",
		"[ASSURED]",
		"mark=7",
		"zone=2",
		"use=3",
		"id=987654",
	} {
		if !strings.Contains(line, want) {
			t.Fatalf("canonical line missing %q:\n%s", want, line)
		}
	}
	if strings.Contains(line, "[UNREPLIED]") {
		t.Fatalf("expected SEEN_REPLY entry not to have [UNREPLIED]: %s", line)
	}

	// Verify UNREPLIED UDP entry (no ipsSeenReply bit)
	udpOrig, _ := encodeTupleAttr(ctaTupleOrig, ctAFInet, 17, net.ParseIP("10.0.0.50"), net.ParseIP("192.168.1.10"), 5060, 5060, false, 0, 0, 0)
	udpReply, _ := encodeTupleAttr(ctaTupleReply, ctAFInet, 17, net.ParseIP("172.20.0.99"), net.ParseIP("10.0.0.50"), 5060, 5060, false, 0, 0, 0)
	var udpAttrs []byte
	udpAttrs = append(udpAttrs, udpOrig...)
	udpAttrs = append(udpAttrs, udpReply...)
	udpAttrs = appendNLAU32BE(udpAttrs, ctaStatus, ipsConfirmed) // no ipsSeenReply!
	udpAttrs = appendNLAU32BE(udpAttrs, ctaTimeout, 28)
	udpMsg := buildNFNetlinkMessage(ipctnlMsgCTNew, 0, 2, ctAFInet, udpAttrs)
	udpEntry, ok := decodeCTNetlinkPayload(udpMsg[16:])
	if !ok {
		t.Fatalf("decode UDP entry failed")
	}
	udpLine := formatCTCanonicalLine(udpEntry)
	if !strings.Contains(udpLine, "[UNREPLIED]") || !strings.Contains(udpLine, "src=172.20.0.99 dst=10.0.0.50 sport=5060 dport=5060") {
		t.Fatalf("unexpected UDP UNREPLIED line: %s", udpLine)
	}
}

func TestCTNetlinkMutateMessageBuilders(t *testing.T) {
	delMsg, err := buildCTDeleteMessage(1, ctHelperTuple{
		Protocol:  "udp",
		OrigSrc:   "10.0.0.50",
		OrigDst:   "192.168.1.10",
		OrigSport: 5060,
		OrigDport: 5060,
		Zone:      1,
	})
	if err != nil {
		t.Fatalf("buildCTDeleteMessage failed: %v", err)
	}
	if gotType := binary.NativeEndian.Uint16(delMsg[4:6]); gotType != (nfnlSubsysCTNetlink<<8)|ipctnlMsgCTDelete {
		t.Fatalf("unexpected delete msg type: 0x%x", gotType)
	}
	if gotFlags := binary.NativeEndian.Uint16(delMsg[6:8]); gotFlags != nlFlagRequest|nlFlagAck {
		t.Fatalf("unexpected delete flags: 0x%x", gotFlags)
	}

	ttl := 45
	updMsg, err := buildCTUpdateMessage(2, ctHelperRequest{
		Target: &ctHelperTuple{
			Protocol:  "tcp",
			OrigSrc:   "10.0.0.8",
			OrigDst:   "192.168.1.10",
			OrigSport: 52344,
			OrigDport: 8080,
		},
		Timeout: &ttl,
		Mark:    "0x10/0xff",
		State:   "CLOSE",
		Status:  "ASSURED",
	})
	if err != nil {
		t.Fatalf("buildCTUpdateMessage failed: %v", err)
	}
	if gotFlags := binary.NativeEndian.Uint16(updMsg[6:8]); gotFlags != nlFlagRequest|nlFlagAck {
		t.Fatalf("update must not set NLM_F_CREATE: 0x%x", gotFlags)
	}

	repMsg, err := buildCTCreateMessage(3, ctHelperRequest{
		Target: &ctHelperTuple{
			Protocol:  "udp",
			OrigSrc:   "10.0.0.50",
			OrigDst:   "192.168.1.10",
			OrigSport: 5060,
			OrigDport: 5060,
		},
		Timeout:   &ttl,
		NewDstNAT: "172.20.0.5:5060",
	})
	if err != nil {
		t.Fatalf("buildCTCreateMessage failed: %v", err)
	}
	if gotFlags := binary.NativeEndian.Uint16(repMsg[6:8]); gotFlags != nlFlagRequest|nlFlagAck|nlFlagCreate|nlFlagReplace {
		t.Fatalf("unexpected create flags: 0x%x", gotFlags)
	}
	// Decode the create message payload and verify reply tuple reflects the new DNAT target 172.20.0.5:5060
	dec, ok := decodeCTNetlinkPayload(repMsg[16:])
	if !ok || dec.reply.srcIP.String() != "172.20.0.5" || dec.reply.sport != 5060 || dec.timeout != 45 {
		t.Fatalf("unexpected decoded create message: %+v", dec)
	}
}
