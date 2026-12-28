package firewall

import (
	"strings"
	"testing"

	"webops/internal/model"
)

func TestParseConntrackLineAndDockerZombieAnalysis(t *testing.T) {
	sec := map[string]string{
		"WEBOPS_CT_META": strings.Join([]string{
			"OS=Linux",
			"CT_TOOL=1",
			"CT_COUNT=42",
			"CT_MAX=65536",
			"DOCKER_RUNNING=1",
		}, "\n"),
		"WEBOPS_CT_DOCKER_NETS": strings.Join([]string{
			"bridge\tbridge\t172.17.0.0/16|172.17.0.1,\taabbccdd11223344|nginx|172.17.0.3/16|,",
			"app_net\tbridge\t172.20.0.0/16|172.20.0.1,\teeff001122334455|sip-gw|172.20.0.5/16|,",
		}, "\n"),
		"WEBOPS_CT_DOCKER_PS": strings.Join([]string{
			"aabbccdd1122\tnginx\tnginx:latest\t0.0.0.0:8080->80/tcp\tUp 2 hours",
			"eeff00112233\tsip-gw\twvp:latest\t0.0.0.0:5060->5060/udp\tUp 1 hour",
		}, "\n"),
		"WEBOPS_CT_ENTRIES": strings.Join([]string{
			"SRC=conntrack",
			// 1. Healthy DNAT to live nginx container
			"ipv4     2 tcp      6 431990 ESTABLISHED src=10.0.0.8 dst=192.168.1.10 sport=52344 dport=8080 packets=15 bytes=2400 src=172.17.0.3 dst=10.0.0.8 sport=80 dport=52344 packets=12 bytes=8192 [ASSURED] mark=0 zone=0 use=2 id=1001",
			// 2. Critical zombie: UDP DNAT pointing to a dead container IP (172.20.0.99) + UNREPLIED
			"ipv4     2 udp      17 28 src=10.0.0.50 dst=192.168.1.10 sport=5060 dport=5060 packets=4 bytes=1920 [UNREPLIED] src=172.20.0.99 dst=10.0.0.50 sport=5060 dport=5060 packets=0 bytes=0 mark=0x1 use=1 id=1002",
			// 3. Stale TCP SYN_SENT inside Docker network
			"ipv4     2 tcp      6 112 SYN_SENT src=172.17.0.3 dst=172.17.0.1 sport=44112 dport=5432 src=172.17.0.1 dst=172.17.0.3 sport=5432 dport=44112 mark=0 use=1 id=1003",
			// 4. Non-Docker host traffic (filtered out when dockerOnly=true)
			"ipv4     2 tcp      6 431999 ESTABLISHED src=10.0.0.1 dst=192.168.1.10 sport=55555 dport=22 src=192.168.1.10 dst=10.0.0.1 sport=22 dport=55555 [ASSURED] mark=0 use=1 id=1004",
			// 5. ICMP conntrack with both ICMP id and trailing ct id
			"ipv4     2 icmp     1 25 src=172.17.0.3 dst=8.8.8.8 type=8 code=0 id=4321 src=8.8.8.8 dst=192.168.1.10 type=0 code=0 id=4321 [ASSURED] mark=0 use=1 id=1005",
		}, "\n"),
	}

	res := BuildConntrackListResult("h1", sec, true, "en", true, "root")
	if res.Source != "conntrack" || !res.ToolAvailable || !res.DockerRunning {
		t.Fatalf("unexpected header state: %+v", res)
	}
	if res.Summary.DockerCount != 4 || res.Summary.ReturnedCount != 4 {
		t.Fatalf("expected 4 docker entries, got docker=%d returned=%d", res.Summary.DockerCount, res.Summary.ReturnedCount)
	}
	if res.Summary.ZombieCount != 2 || res.Summary.DeadIPCount != 1 || res.Summary.UnrepliedCount != 1 || res.Summary.StaleTCPCount != 1 {
		t.Fatalf("unexpected zombie summary: %+v", res.Summary)
	}
	// Critical dead-IP zombie must be sorted first
	first := res.Entries[0]
	if first.CTID != "1002" || !first.IsZombie || first.ZombieLevel != "critical" || first.NATType != "DNAT" {
		t.Fatalf("expected critical dead-IP zombie first, got %+v", first)
	}
	if len(first.DeadIPs) != 1 || first.DeadIPs[0] != "172.20.0.99" || first.Mark != "0x1" {
		t.Fatalf("expected dead IP 172.20.0.99 and mark 0x1, got %+v", first)
	}

	// Verify ICMP parsing kept ICMPID=4321 and CTID=1005 distinct
	var icmpEntry *model.ConntrackEntry
	for i := range res.Entries {
		if res.Entries[i].Protocol == "icmp" {
			icmpEntry = &res.Entries[i]
			break
		}
	}
	if icmpEntry == nil || !icmpEntry.HasICMP || icmpEntry.ICMPType != 8 || icmpEntry.ICMPID != 4321 || icmpEntry.CTID != "1005" || icmpEntry.NATType != "SNAT" {
		t.Fatalf("unexpected ICMP entry parsing: %+v", icmpEntry)
	}

	// Verify dockerOnly=false includes the host SSH entry too
	allRes := BuildConntrackListResult("h1", sec, false, "en", true, "root")
	if allRes.Summary.ReturnedCount != 5 {
		t.Fatalf("expected 5 total entries when dockerOnly=false, got %d", allRes.Summary.ReturnedCount)
	}
}

func TestConntrackCommandBuildersAndSecurityValidation(t *testing.T) {
	delCmd, err := BuildConntrackDeleteCommand(model.ConntrackTuple{
		Family:    "ipv4",
		Protocol:  "udp",
		OrigSrc:   "10.0.0.50",
		OrigDst:   "192.168.1.10",
		OrigSport: 5060,
		OrigDport: 5060,
		Zone:      2,
	})
	if err != nil {
		t.Fatalf("BuildConntrackDeleteCommand failed: %v", err)
	}
	wantDel := "conntrack -D -f ipv4 -p udp -s '10.0.0.50' -d '192.168.1.10' --sport 5060 --dport 5060 -w 2"
	if delCmd != wantDel {
		t.Fatalf("unexpected delete cmd:\ngot:  %s\nwant: %s", delCmd, wantDel)
	}

	ttl := 15
	updCmd, err := BuildConntrackUpdateCommand(model.ConntrackUpdateRequest{
		Mode: "update",
		Target: model.ConntrackTuple{
			Protocol:  "tcp",
			OrigSrc:   "10.0.0.8",
			OrigDst:   "192.168.1.10",
			OrigSport: 52344,
			OrigDport: 8080,
		},
		Timeout: &ttl,
		Mark:    "0x2a",
		State:   "CLOSE",
		Status:  "ASSURED,SEEN_REPLY",
	})
	if err != nil {
		t.Fatalf("BuildConntrackUpdateCommand(update) failed: %v", err)
	}
	if !strings.Contains(updCmd, "conntrack -U -f ipv4 -p tcp") ||
		!strings.Contains(updCmd, "--state CLOSE") ||
		!strings.Contains(updCmd, "-t 15") ||
		!strings.Contains(updCmd, "-m '0x2a'") ||
		!strings.Contains(updCmd, "-u ASSURED,SEEN_REPLY") {
		t.Fatalf("unexpected update cmd: %s", updCmd)
	}

	ttlRep := 180
	repCmd, err := BuildConntrackUpdateCommand(model.ConntrackUpdateRequest{
		Mode: "replace",
		Target: model.ConntrackTuple{
			Protocol:  "udp",
			OrigSrc:   "10.0.0.50",
			OrigDst:   "192.168.1.10",
			OrigSport: 5060,
			OrigDport: 5060,
		},
		Timeout:   &ttlRep,
		NewDstNAT: "172.20.0.5:5060",
	})
	if err != nil {
		t.Fatalf("BuildConntrackUpdateCommand(replace) failed: %v", err)
	}
	if !strings.Contains(repCmd, "conntrack -D ") ||
		!strings.Contains(repCmd, " && conntrack -I ") ||
		!strings.Contains(repCmd, "--dst-nat '172.20.0.5:5060'") ||
		!strings.Contains(repCmd, "-t 180") {
		t.Fatalf("unexpected replace cmd: %s", repCmd)
	}

	// Reject injection attempts in IP, protocol, mark, NAT spec, and state
	if _, err := BuildConntrackDeleteCommand(model.ConntrackTuple{
		Protocol: "udp; rm -rf /",
		OrigSrc:  "10.0.0.1",
		OrigDst:  "10.0.0.2",
	}); err == nil {
		t.Fatalf("expected error on malicious protocol")
	}
	if _, err := BuildConntrackDeleteCommand(model.ConntrackTuple{
		Protocol: "tcp",
		OrigSrc:  "10.0.0.1; id",
		OrigDst:  "10.0.0.2",
	}); err == nil {
		t.Fatalf("expected error on malicious IP")
	}
	if _, err := BuildConntrackUpdateCommand(model.ConntrackUpdateRequest{
		Mode: "update",
		Target: model.ConntrackTuple{
			Protocol: "udp",
			OrigSrc:  "10.0.0.1",
			OrigDst:  "10.0.0.2",
		},
		Mark: "0;id",
	}); err == nil {
		t.Fatalf("expected error on malicious mark")
	}
	if _, err := BuildConntrackUpdateCommand(model.ConntrackUpdateRequest{
		Mode: "replace",
		Target: model.ConntrackTuple{
			Protocol: "udp",
			OrigSrc:  "10.0.0.1",
			OrigDst:  "10.0.0.2",
		},
		NewDstNAT: "172.17.0.5:80;whoami",
	}); err == nil {
		t.Fatalf("expected error on malicious dst-nat")
	}
}
