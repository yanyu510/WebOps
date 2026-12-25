package api

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"webops/internal/netdebug"
)

func buildTestPCAPBytes() []byte {
	var buf bytes.Buffer
	pw := netdebug.NewPCAPWriter(&buf, 65535, netdebug.LinkTypeEthernet)

	// Construct one Ethernet + IPv4 + TCP + HTTP GET packet
	eth := make([]byte, 14)
	binary.BigEndian.PutUint16(eth[12:14], 0x0800)
	payload := []byte("GET /ping HTTP/1.1\r\nHost: test.local\r\n\r\n")
	ip := make([]byte, 20)
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(40+len(payload)))
	ip[8] = 64
	ip[9] = 6
	copy(ip[12:16], net.ParseIP("10.1.1.1").To4())
	copy(ip[16:20], net.ParseIP("10.1.1.2").To4())
	tcp := make([]byte, 20)
	binary.BigEndian.PutUint16(tcp[0:2], 50000)
	binary.BigEndian.PutUint16(tcp[2:4], 80)
	tcp[12] = 0x50
	tcp[13] = 0x18
	binary.BigEndian.PutUint16(tcp[14:16], 4096)

	var frame bytes.Buffer
	frame.Write(eth)
	frame.Write(ip)
	frame.Write(tcp)
	frame.Write(payload)
	_ = pw.WritePacket(time.Now().UTC(), frame.Bytes(), 0)
	return buf.Bytes()
}

func TestNetDebugCaptureUploadAnalyzeDownloadAndSavedProbes(t *testing.T) {
	_, router := setupTestServer(t)

	// Initialize admin account
	rr := doJSON(t, router, http.MethodPost, "/api/setup/init", "", map[string]any{
		"username":    "admin",
		"password":    "StrongOps#2026!",
		"clusterName": "default",
	})
	if rr.Code != http.StatusOK && rr.Code != http.StatusCreated {
		t.Fatalf("setup init failed: %d %s", rr.Code, rr.Body.String())
	}
	var initResp struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &initResp)
	token := initResp.Token

	// 1. Upload Wireshark .pcap file
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	fw, err := mw.CreateFormFile("file", "wireshark-sample.pcap")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fw.Write(buildTestPCAPBytes())
	_ = mw.Close()

	req := httptest.NewRequest(http.MethodPost, "/api/netdebug/captures/upload", &body)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("Authorization", "Bearer "+token)
	upRR := httptest.NewRecorder()
	router.ServeHTTP(upRR, req)
	if upRR.Code != http.StatusCreated {
		t.Fatalf("upload capture failed: %d %s", upRR.Code, upRR.Body.String())
	}
	var capRec netdebug.CaptureRecord
	if err := json.Unmarshal(upRR.Body.Bytes(), &capRec); err != nil {
		t.Fatal(err)
	}
	if capRec.PacketCount != 1 || capRec.Source != "upload" || capRec.FileFormat != "pcap" {
		t.Fatalf("unexpected uploaded capture metadata: %+v", capRec)
	}

	// 2. List captures
	listRR := doJSON(t, router, http.MethodGet, "/api/netdebug/captures", token, nil)
	if listRR.Code != http.StatusOK {
		t.Fatalf("list captures expected 200, got %d", listRR.Code)
	}

	// 3. Query packets with display filter
	pktRR := doJSON(t, router, http.MethodGet, "/api/netdebug/captures/"+capRec.ID+"/packets?filter=http", token, nil)
	if pktRR.Code != http.StatusOK {
		t.Fatalf("capture packets failed: %d %s", pktRR.Code, pktRR.Body.String())
	}
	var pktList struct {
		Matched int `json:"matched"`
		Total   int `json:"total"`
	}
	_ = json.Unmarshal(pktRR.Body.Bytes(), &pktList)
	if pktList.Matched != 1 || pktList.Total != 1 {
		t.Fatalf("expected matched=1 total=1, got %+v", pktList)
	}

	// 4. Packet detail + Follow TCP stream + Stats
	detRR := doJSON(t, router, http.MethodGet, "/api/netdebug/captures/"+capRec.ID+"/packets/1", token, nil)
	if detRR.Code != http.StatusOK {
		t.Fatalf("packet detail failed: %d %s", detRR.Code, detRR.Body.String())
	}
	stRR := doJSON(t, router, http.MethodGet, "/api/netdebug/captures/"+capRec.ID+"/streams/0", token, nil)
	if stRR.Code != http.StatusOK {
		t.Fatalf("follow stream failed: %d %s", stRR.Code, stRR.Body.String())
	}
	statRR := doJSON(t, router, http.MethodGet, "/api/netdebug/captures/"+capRec.ID+"/stats", token, nil)
	if statRR.Code != http.StatusOK {
		t.Fatalf("capture stats failed: %d %s", statRR.Code, statRR.Body.String())
	}

	// 5. Download full & filtered .pcap (Wireshark compatible)
	dlRR := doJSON(t, router, http.MethodGet, "/api/netdebug/captures/"+capRec.ID+"/download?filter=http", token, nil)
	if dlRR.Code != http.StatusOK || dlRR.Body.Len() < 24 {
		t.Fatalf("download filtered pcap failed: %d len=%d", dlRR.Code, dlRR.Body.Len())
	}

	// 6. Saved probes CRUD
	spRR := doJSON(t, router, http.MethodPost, "/api/netdebug/saved-probes", token, map[string]any{
		"name":       "Health Check",
		"kind":       "http",
		"configJson": `{"method":"GET","url":"https://example.com/health"}`,
	})
	if spRR.Code != http.StatusCreated {
		t.Fatalf("create saved probe failed: %d %s", spRR.Code, spRR.Body.String())
	}
	var sp struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(spRR.Body.Bytes(), &sp)

	delProbeRR := doJSON(t, router, http.MethodDelete, "/api/netdebug/saved-probes/"+sp.ID, token, nil)
	if delProbeRR.Code != http.StatusOK {
		t.Fatalf("delete saved probe failed: %d", delProbeRR.Code)
	}

	// 7. Delete capture
	delCapRR := doJSON(t, router, http.MethodDelete, "/api/netdebug/captures/"+capRec.ID, token, nil)
	if delCapRR.Code != http.StatusOK {
		t.Fatalf("delete capture failed: %d", delCapRR.Code)
	}
}
