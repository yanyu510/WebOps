package api

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"webops/internal/config"
	"webops/internal/crypto"
	"webops/internal/db"
	"webops/internal/embed"
	"webops/internal/model"
	"webops/internal/monitor"
	"webops/internal/sshmgr"
)

func setupTestServer(t *testing.T) (*Server, http.Handler) {
	t.Helper()
	dir := t.TempDir()
	cfg, err := config.Load(":0", dir, true)
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	vault, err := crypto.NewVault(cfg.MasterKey)
	if err != nil {
		t.Fatalf("NewVault: %v", err)
	}
	store, err := db.Open(dir)
	if err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	mgr := sshmgr.NewManager(store, vault)
	t.Cleanup(mgr.Close)

	collector := monitor.NewSSHCollector(mgr)
	sched := monitor.NewScheduler(store, collector, time.Minute, time.Hour)
	srv := NewServer(cfg, store, vault, mgr, sched)
	return srv, srv.Router()
}

func doJSON(t *testing.T, h http.Handler, method, path, token string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatalf("encode body: %v", err)
		}
	}
	req := httptest.NewRequest(method, path, &buf)
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	return rr
}

func TestSetupAuthAndInventoryFlow(t *testing.T) {
	srv, router := setupTestServer(t)

	// 1. Fresh instance should report initialized=false
	rr := doJSON(t, router, http.MethodGet, "/api/setup/status", "", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("setup status expected 200, got %d", rr.Code)
	}
	var st struct {
		Initialized bool `json:"initialized"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &st)
	if st.Initialized {
		t.Fatal("expected initialized=false on empty db")
	}

	// 2. Unauthenticated access to protected route must fail with 401
	rr = doJSON(t, router, http.MethodGet, "/api/hosts", "", nil)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated /api/hosts, got %d", rr.Code)
	}

	// 3. Initialize admin via Web setup wizard endpoint
	rr = doJSON(t, router, http.MethodPost, "/api/setup/init", "", map[string]any{
		"username":           "admin",
		"password":           "Str0ngPass!99",
		"generateDefaultKey": true,
		"defaultClusterName": "AI-Cluster",
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("setup init failed (%d): %s", rr.Code, rr.Body.String())
	}
	var initResp struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &initResp)
	if initResp.Token == "" {
		t.Fatal("expected JWT token from setup init")
	}

	// 4. Re-init must be rejected with 409
	rr = doJSON(t, router, http.MethodPost, "/api/setup/init", "", map[string]any{
		"username": "admin2",
		"password": "Str0ngPass!99",
	})
	if rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on double init, got %d", rr.Code)
	}

	// 5. Verify default cluster and default SSH key were created
	rr = doJSON(t, router, http.MethodGet, "/api/clusters", initResp.Token, nil)
	if rr.Code != http.StatusOK || !bytes.Contains(rr.Body.Bytes(), []byte("AI-Cluster")) {
		t.Fatalf("expected AI-Cluster in clusters list: %s", rr.Body.String())
	}
	rr = doJSON(t, router, http.MethodGet, "/api/ssh-keys", initResp.Token, nil)
	if rr.Code != http.StatusOK || !bytes.Contains(rr.Body.Bytes(), []byte("webops-default-ed25519")) {
		t.Fatalf("expected default SSH key in list: %s", rr.Body.String())
	}

	// 6. Batch import 3 hosts
	rr = doJSON(t, router, http.MethodPost, "/api/hosts/batch-import", initResp.Token, map[string]any{
		"defaultUsername": "root",
		"defaultPassword": "secret",
		"lines":           "node-1,10.0.0.1,22\nnode-2,10.0.0.2:2222\nnode-3,10.0.0.3",
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("batch import failed (%d): %s", rr.Code, rr.Body.String())
	}

	rr = doJSON(t, router, http.MethodGet, "/api/hosts", initResp.Token, nil)
	var hosts []map[string]any
	_ = json.Unmarshal(rr.Body.Bytes(), &hosts)
	if len(hosts) != 3 {
		t.Fatalf("expected 3 hosts, got %d", len(hosts))
	}
	// Ensure password is never exposed in API JSON
	if bytes.Contains(rr.Body.Bytes(), []byte("secret")) {
		t.Fatal("host password must never be leaked in /api/hosts response")
	}

	// 7. Verify built-in playbooks and audit logs exist
	rr = doJSON(t, router, http.MethodGet, "/api/playbooks", initResp.Token, nil)
	var pbs []map[string]any
	_ = json.Unmarshal(rr.Body.Bytes(), &pbs)
	if len(pbs) < 4 {
		t.Fatalf("expected builtin playbooks, got %d", len(pbs))
	}

	rr = doJSON(t, router, http.MethodGet, "/api/audit-logs", initResp.Token, nil)
	var audits []map[string]any
	_ = json.Unmarshal(rr.Body.Bytes(), &audits)
	if len(audits) < 2 {
		t.Fatalf("expected audit logs recorded, got %d", len(audits))
	}

	// 8. Verify single delete and clear all for task runs
	for _, tid := range []string{"task-1", "task-2", "task-3"} {
		if err := srv.store.CreateTaskRun(&model.TaskRun{
			ID:         tid,
			Name:       "run-" + tid,
			Command:    "uptime",
			CreatedBy:  "admin",
			Status:     "completed",
			TotalHosts: 1,
			StartedAt:  time.Now().UTC(),
		}); err != nil {
			t.Fatalf("CreateTaskRun %s: %v", tid, err)
		}
	}
	rr = doJSON(t, router, http.MethodDelete, "/api/tasks/task-2", initResp.Token, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("delete single task expected 200, got %d: %s", rr.Code, rr.Body.String())
	}
	rr = doJSON(t, router, http.MethodGet, "/api/tasks", initResp.Token, nil)
	var remaining []map[string]any
	_ = json.Unmarshal(rr.Body.Bytes(), &remaining)
	if len(remaining) != 2 {
		t.Fatalf("expected 2 tasks after single delete, got %d", len(remaining))
	}

	rr = doJSON(t, router, http.MethodDelete, "/api/tasks", initResp.Token, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("clear tasks expected 200, got %d: %s", rr.Code, rr.Body.String())
	}
	rr = doJSON(t, router, http.MethodGet, "/api/tasks", initResp.Token, nil)
	remaining = nil
	_ = json.Unmarshal(rr.Body.Bytes(), &remaining)
	if len(remaining) != 0 {
		t.Fatalf("expected 0 tasks after clear, got %d", len(remaining))
	}

	// 9. Verify terminal history add, bare-Enter rejection, duplicate skip, keyword filter, and AI chat
	rr = doJSON(t, router, http.MethodPost, "/api/terminal/history", initResp.Token, map[string]any{
		"hostId":   "h1",
		"hostName": "node-1",
		"command":  "\r\n",
	})
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("bare CR/LF terminal history expected 400, got %d: %s", rr.Code, rr.Body.String())
	}
	rr = doJSON(t, router, http.MethodPost, "/api/terminal/history", initResp.Token, map[string]any{
		"hostId":   "h1",
		"hostName": "node-1",
		"command":  "   \r  ",
	})
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("whitespace-only terminal history expected 400, got %d: %s", rr.Code, rr.Body.String())
	}
	rr = doJSON(t, router, http.MethodPost, "/api/terminal/history", initResp.Token, map[string]any{
		"hostId":   "h1",
		"hostName": "node-1",
		"command":  "docker ps -a",
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("add terminal history expected 201, got %d: %s", rr.Code, rr.Body.String())
	}
	var firstHist struct {
		ID      int64  `json:"id"`
		Command string `json:"command"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &firstHist); err != nil || firstHist.ID == 0 {
		t.Fatalf("decode first terminal history failed: %v body=%s", err, rr.Body.String())
	}
	// Duplicate command must NOT be recorded again
	rr = doJSON(t, router, http.MethodPost, "/api/terminal/history", initResp.Token, map[string]any{
		"hostId":   "h2",
		"hostName": "node-2",
		"command":  "docker ps -a\r\n",
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("duplicate terminal history expected 200, got %d: %s", rr.Code, rr.Body.String())
	}
	var dupHist struct {
		ID        int64 `json:"id"`
		Duplicate bool  `json:"duplicate"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &dupHist); err != nil || !dupHist.Duplicate || dupHist.ID != firstHist.ID {
		t.Fatalf("expected duplicate=true with original id %d, got: %s", firstHist.ID, rr.Body.String())
	}
	rr = doJSON(t, router, http.MethodGet, "/api/terminal/history?q=docker", initResp.Token, nil)
	if rr.Code != http.StatusOK || !bytes.Contains(rr.Body.Bytes(), []byte("docker ps -a")) {
		t.Fatalf("filter terminal history failed: %s", rr.Body.String())
	}
	var histList []map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &histList); err != nil || len(histList) != 1 {
		t.Fatalf("expected exactly 1 deduplicated history item, got %d: %s", len(histList), rr.Body.String())
	}

	// Verify AI config update (OpenAI-compatible & Ollama)
	rr = doJSON(t, router, http.MethodPut, "/api/ai/config", initResp.Token, map[string]any{
		"provider":        "ollama",
		"baseUrl":         "http://127.0.0.1:11434",
		"model":           "qwen3:1.7b",
		"enableThinking":  false,
		"autoStartOllama": true,
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("update ai config expected 200, got %d: %s", rr.Code, rr.Body.String())
	}
	if !bytes.Contains(rr.Body.Bytes(), []byte("qwen3:1.7b")) {
		t.Fatalf("expected qwen3:1.7b in ai status: %s", rr.Body.String())
	}

	// 10. Verify chunked resumable upload + pause/resume/stop + single-host relay selection
	rr = doJSON(t, router, http.MethodPost, "/api/hosts", initResp.Token, map[string]any{
		"name":     "gpu-node-02",
		"host":     "10.0.0.2",
		"port":     22,
		"username": "root",
		"authType": "password",
		"password": "secret-password-2",
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("create second host expected 201, got %d: %s", rr.Code, rr.Body.String())
	}
	rr = doJSON(t, router, http.MethodGet, "/api/hosts", initResp.Token, nil)
	var allHosts []model.Host
	_ = json.Unmarshal(rr.Body.Bytes(), &allHosts)
	if len(allHosts) < 2 {
		t.Fatalf("expected at least 2 hosts, got %d", len(allHosts))
	}

	payload := []byte("HELLO-WEBOPS-RESUMABLE-CHUNK-DATA-1234567890")
	half := len(payload) / 2

	rr = doJSON(t, router, http.MethodPost, "/api/transfers/init", initResp.Token, map[string]any{
		"hostIds":   []string{allHosts[0].ID, allHosts[1].ID},
		"targetDir": "/tmp/resumable-test",
		"relayMode": "relay",
		"files": []map[string]any{
			{"name": "app/sub/release.bin", "size": len(payload)},
			{"name": "app/.gitkeep", "size": 0},
		},
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("init transfer expected 201, got %d: %s", rr.Code, rr.Body.String())
	}
	var initTransfer struct {
		Job       model.TransferJob `json:"job"`
		ChunkSize int64             `json:"chunkSize"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &initTransfer)
	if initTransfer.Job.RelayMode != "relay" || initTransfer.Job.RelayHostID == "" {
		t.Fatalf("expected relay mode with auto-selected relay host, got %+v", initTransfer.Job)
	}
	jobID := initTransfer.Job.ID

	// Upload first half chunk
	reqChunk1 := httptest.NewRequest(http.MethodPut, "/api/transfers/"+jobID+"/chunk?fileIndex=0&offset=0", bytes.NewReader(payload[:half]))
	reqChunk1.Header.Set("Authorization", "Bearer "+initResp.Token)
	rr = httptest.NewRecorder()
	router.ServeHTTP(rr, reqChunk1)
	if rr.Code != http.StatusOK {
		t.Fatalf("chunk 1 expected 200, got %d: %s", rr.Code, rr.Body.String())
	}

	// Pause transfer mid-upload
	rr = doJSON(t, router, http.MethodPost, "/api/transfers/"+jobID+"/pause", initResp.Token, nil)
	if rr.Code != http.StatusOK || !bytes.Contains(rr.Body.Bytes(), []byte(`"paused"`)) {
		t.Fatalf("pause expected 200 paused, got %d: %s", rr.Code, rr.Body.String())
	}

	// Uploading while paused should be rejected with 409
	reqWhilePaused := httptest.NewRequest(http.MethodPut, "/api/transfers/"+jobID+"/chunk?fileIndex=0&offset=0", bytes.NewReader(payload[:half]))
	reqWhilePaused.Header.Set("Authorization", "Bearer "+initResp.Token)
	rr = httptest.NewRecorder()
	router.ServeHTTP(rr, reqWhilePaused)
	if rr.Code != http.StatusConflict {
		t.Fatalf("chunk while paused expected 409, got %d", rr.Code)
	}

	// Resume transfer -> should request remaining client chunks from exact breakpoint
	rr = doJSON(t, router, http.MethodPost, "/api/transfers/"+jobID+"/resume", initResp.Token, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("resume expected 200, got %d: %s", rr.Code, rr.Body.String())
	}
	var resumeResp struct {
		NeedClientUpload bool              `json:"needClientUpload"`
		Job              model.TransferJob `json:"job"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &resumeResp)
	if !resumeResp.NeedClientUpload || resumeResp.Job.UploadedBytes != int64(half) {
		t.Fatalf("expected needClientUpload=true and uploadedBytes=%d, got %+v", half, resumeResp)
	}

	// Upload second half chunk from breakpoint + 0-byte file
	reqChunk2 := httptest.NewRequest(http.MethodPut, fmt.Sprintf("/api/transfers/%s/chunk?fileIndex=0&offset=%d", jobID, half), bytes.NewReader(payload[half:]))
	reqChunk2.Header.Set("Authorization", "Bearer "+initResp.Token)
	rr = httptest.NewRecorder()
	router.ServeHTTP(rr, reqChunk2)
	if rr.Code != http.StatusOK {
		t.Fatalf("chunk 2 expected 200, got %d: %s", rr.Code, rr.Body.String())
	}
	reqEmpty := httptest.NewRequest(http.MethodPut, fmt.Sprintf("/api/transfers/%s/chunk?fileIndex=1&offset=0", jobID), bytes.NewReader(nil))
	reqEmpty.Header.Set("Authorization", "Bearer "+initResp.Token)
	rr = httptest.NewRecorder()
	router.ServeHTTP(rr, reqEmpty)
	if rr.Code != http.StatusOK {
		t.Fatalf("empty file chunk expected 200, got %d: %s", rr.Code, rr.Body.String())
	}

	// Check upload-state reports complete=true for nested folder paths + 0-byte file
	rr = doJSON(t, router, http.MethodGet, "/api/transfers/"+jobID+"/upload-state", initResp.Token, nil)
	if rr.Code != http.StatusOK || !bytes.Contains(rr.Body.Bytes(), []byte(`"complete":true`)) {
		t.Fatalf("upload-state expected complete=true, got %d: %s", rr.Code, rr.Body.String())
	}

	// Stop & delete transfer job cleanly
	rr = doJSON(t, router, http.MethodPost, "/api/transfers/"+jobID+"/stop", initResp.Token, nil)
	if rr.Code != http.StatusOK || !bytes.Contains(rr.Body.Bytes(), []byte(`"stopped"`)) {
		t.Fatalf("stop expected 200 stopped, got %d: %s", rr.Code, rr.Body.String())
	}
	rr = doJSON(t, router, http.MethodDelete, "/api/transfers/"+jobID, initResp.Token, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("delete transfer expected 200, got %d: %s", rr.Code, rr.Body.String())
	}
}

func TestSecurityHardening(t *testing.T) {
	srv, router := setupTestServer(t)

	// 1. Security headers must be present on all responses
	rr := doJSON(t, router, http.MethodGet, "/api/health", "", nil)
	if rr.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("missing X-Content-Type-Options: nosniff, got %q", rr.Header().Get("X-Content-Type-Options"))
	}
	if rr.Header().Get("X-Frame-Options") != "DENY" {
		t.Fatalf("missing X-Frame-Options: DENY, got %q", rr.Header().Get("X-Frame-Options"))
	}
	if rr.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("missing Referrer-Policy: no-referrer, got %q", rr.Header().Get("Referrer-Policy"))
	}
	if !bytes.Contains([]byte(rr.Header().Get("Content-Security-Policy")), []byte("script-src 'self'")) {
		t.Fatalf("missing strict Content-Security-Policy, got %q", rr.Header().Get("Content-Security-Policy"))
	}
	if rr.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected Cache-Control: no-store on /api response, got %q", rr.Header().Get("Cache-Control"))
	}

	// Initialize admin
	rr = doJSON(t, router, http.MethodPost, "/api/setup/init", "", map[string]any{
		"username": "admin",
		"password": "Str0ngPass!99",
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("setup init failed: %d %s", rr.Code, rr.Body.String())
	}
	var adminInit struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &adminInit)

	// 2. Role validation & RBAC enforcement
	rr = doJSON(t, router, http.MethodPost, "/api/users", adminInit.Token, map[string]any{
		"username": "badrole",
		"password": "Str0ngPass!99",
		"role":     "superadmin",
	})
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid user role, got %d: %s", rr.Code, rr.Body.String())
	}

	for _, u := range []struct {
		name string
		role string
	}{
		{"bob-viewer", "viewer"},
		{"alice-op", "operator"},
	} {
		rr = doJSON(t, router, http.MethodPost, "/api/users", adminInit.Token, map[string]any{
			"username": u.name,
			"password": "Str0ngPass!99",
			"role":     u.role,
		})
		if rr.Code != http.StatusCreated {
			t.Fatalf("create %s expected 201, got %d: %s", u.name, rr.Code, rr.Body.String())
		}
	}

	loginAs := func(username, password string) string {
		t.Helper()
		res := doJSON(t, router, http.MethodPost, "/api/auth/login", "", map[string]any{
			"username": username,
			"password": password,
		})
		if res.Code != http.StatusOK {
			t.Fatalf("login %s failed: %d %s", username, res.Code, res.Body.String())
		}
		var out struct {
			Token string `json:"token"`
		}
		_ = json.Unmarshal(res.Body.Bytes(), &out)
		return out.Token
	}

	viewerToken := loginAs("bob-viewer", "Str0ngPass!99")
	opToken := loginAs("alice-op", "Str0ngPass!99")

	// Viewer: read allowed, mutations & exec forbidden (403)
	if rr := doJSON(t, router, http.MethodGet, "/api/hosts", viewerToken, nil); rr.Code != http.StatusOK {
		t.Fatalf("viewer GET /api/hosts expected 200, got %d", rr.Code)
	}
	for _, tc := range []struct {
		method string
		path   string
		body   any
	}{
		{http.MethodPost, "/api/hosts", map[string]any{"name": "h1", "host": "10.0.0.1", "username": "root", "authType": "password", "password": "pw"}},
		{http.MethodPost, "/api/tasks/exec", map[string]any{"hostIds": []string{"x"}, "command": "id"}},
		{http.MethodGet, "/api/users", nil},
		{http.MethodGet, "/api/audit-logs", nil},
		{http.MethodGet, "/api/terminal/history", nil},
		{http.MethodGet, "/api/files/h1/read?path=/etc/passwd", nil},
		{http.MethodGet, "/api/docker/h1/containers/c1/files/read?path=/etc/passwd", nil},
		{http.MethodPost, "/api/users", map[string]any{"username": "u2", "password": "Str0ngPass!99", "role": "viewer"}},
		{http.MethodPut, "/api/ai/config", map[string]any{"provider": "ollama", "baseUrl": "http://127.0.0.1:11434"}},
		{http.MethodPost, "/api/ssh-keys/generate", map[string]any{"name": "k1", "keyType": "ed25519"}},
	} {
		rr := doJSON(t, router, tc.method, tc.path, viewerToken, tc.body)
		if rr.Code != http.StatusForbidden {
			t.Fatalf("viewer %s %s expected 403, got %d: %s", tc.method, tc.path, rr.Code, rr.Body.String())
		}
	}

	// Operator: host creation allowed, admin-only routes forbidden (403)
	rr = doJSON(t, router, http.MethodPost, "/api/hosts", opToken, map[string]any{
		"name":     "op-node-1",
		"host":     "10.0.0.10",
		"port":     22,
		"username": "ubuntu",
		"authType": "password",
		"password": "secret",
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("operator POST /api/hosts expected 201, got %d: %s", rr.Code, rr.Body.String())
	}
	var createdHost model.Host
	_ = json.Unmarshal(rr.Body.Bytes(), &createdHost)

	for _, tc := range []struct {
		method string
		path   string
		body   any
	}{
		{http.MethodPost, "/api/users", map[string]any{"username": "u3", "password": "Str0ngPass!99", "role": "viewer"}},
		{http.MethodPut, "/api/ai/config", map[string]any{"provider": "ollama", "baseUrl": "http://127.0.0.1:11434"}},
		{http.MethodPost, "/api/ssh-keys/generate", map[string]any{"name": "k2", "keyType": "ed25519"}},
		{http.MethodPost, "/api/hosts/" + createdHost.ID + "/trust-hostkey", nil},
	} {
		rr := doJSON(t, router, tc.method, tc.path, opToken, tc.body)
		if rr.Code != http.StatusForbidden {
			t.Fatalf("operator %s %s expected 403, got %d: %s", tc.method, tc.path, rr.Code, rr.Body.String())
		}
	}

	// 3. Host / Username / Port injection rejection
	badHostPayloads := []map[string]any{
		{"name": "inj1", "host": "10.0.0.1\nProxyCommand id", "port": 22, "username": "root", "authType": "password", "password": "x"},
		{"name": "inj2", "host": "-oProxyCommand=id", "port": 22, "username": "root", "authType": "password", "password": "x"},
		{"name": "inj3", "host": "10.0.0.2", "port": 22, "username": "root\nForwardAgent yes", "authType": "password", "password": "x"},
		{"name": "inj4", "host": "10.0.0.3", "port": 70000, "username": "root", "authType": "password", "password": "x"},
	}
	for i, payload := range badHostPayloads {
		rr := doJSON(t, router, http.MethodPost, "/api/hosts", adminInit.Token, payload)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("badHostPayloads[%d] expected 400, got %d: %s", i, rr.Code, rr.Body.String())
		}
	}

	// 4. AI baseUrl scheme validation
	for _, badURL := range []string{"file:///etc/passwd", "ftp://10.0.0.1:21", "javascript:alert(1)"} {
		rr := doJSON(t, router, http.MethodPut, "/api/ai/config", adminInit.Token, map[string]any{
			"provider": "openai",
			"baseUrl":  badURL,
			"model":    "gpt-4o-mini",
		})
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("AI baseUrl %q expected 400, got %d: %s", badURL, rr.Code, rr.Body.String())
		}
	}

	// 5. Same-origin / AllowedOrigins check in production mode
	srv.cfg.DevMode = false
	srv.cfg.AllowedOrigins = []string{"https://console.example.com"}
	reqSame := httptest.NewRequest(http.MethodGet, "https://ops.local:8080/api/ws/monitor", nil)
	reqSame.Host = "ops.local:8080"
	reqSame.Header.Set("Origin", "https://ops.local:8080")
	if !srv.isAllowedOrigin(reqSame) {
		t.Fatal("expected same-origin request to be allowed")
	}
	reqAllowed := httptest.NewRequest(http.MethodGet, "https://ops.local:8080/api/ws/monitor", nil)
	reqAllowed.Host = "ops.local:8080"
	reqAllowed.Header.Set("Origin", "https://console.example.com")
	if !srv.isAllowedOrigin(reqAllowed) {
		t.Fatal("expected whitelisted origin to be allowed")
	}
	reqEvil := httptest.NewRequest(http.MethodGet, "https://ops.local:8080/api/ws/monitor", nil)
	reqEvil.Host = "ops.local:8080"
	reqEvil.Header.Set("Origin", "https://evil.attacker")
	if srv.isAllowedOrigin(reqEvil) {
		t.Fatal("expected cross-origin request to be rejected in production mode")
	}

	// 6. Login brute-force rate limit (10 failed attempts -> 11th returns 429)
	for i := 0; i < 10; i++ {
		rr := doJSON(t, router, http.MethodPost, "/api/auth/login", "", map[string]any{
			"username": "admin",
			"password": "wrong-password",
		})
		if rr.Code != http.StatusUnauthorized {
			t.Fatalf("failed login attempt %d expected 401, got %d", i+1, rr.Code)
		}
	}
	rr = doJSON(t, router, http.MethodPost, "/api/auth/login", "", map[string]any{
		"username": "admin",
		"password": "Str0ngPass!99",
	})
	if rr.Code != http.StatusTooManyRequests {
		t.Fatalf("11th login attempt expected 429 Too Many Requests, got %d: %s", rr.Code, rr.Body.String())
	}
}

func doJSONWithLang(t *testing.T, h http.Handler, method, path, token, acceptLang string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatalf("encode body: %v", err)
		}
	}
	req := httptest.NewRequest(method, path, &buf)
	req.Header.Set("Content-Type", "application/json")
	if acceptLang != "" {
		req.Header.Set("Accept-Language", acceptLang)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	return rr
}

func TestBackendI18nFollowsLanguageHeader(t *testing.T) {
	_, router := setupTestServer(t)

	// Unauthenticated error switches between zh-CN and en
	rrZH := doJSONWithLang(t, router, http.MethodGet, "/api/hosts", "", "zh-CN", nil)
	if rrZH.Code != http.StatusUnauthorized || !bytes.Contains(rrZH.Body.Bytes(), []byte("缺少认证令牌")) {
		t.Fatalf("expected zh missing token error, got %d: %s", rrZH.Code, rrZH.Body.String())
	}
	rrEN := doJSONWithLang(t, router, http.MethodGet, "/api/hosts", "", "en", nil)
	if rrEN.Code != http.StatusUnauthorized || !bytes.Contains(rrEN.Body.Bytes(), []byte("Missing authorization token")) {
		t.Fatalf("expected en missing token error, got %d: %s", rrEN.Code, rrEN.Body.String())
	}

	// Setup with Accept-Language: en creates English default cluster name
	rr := doJSONWithLang(t, router, http.MethodPost, "/api/setup/init", "", "en", map[string]any{
		"username": "admin",
		"password": "Str0ngPass!99",
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("setup init failed: %d %s", rr.Code, rr.Body.String())
	}
	var initResp struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &initResp)

	rr = doJSONWithLang(t, router, http.MethodGet, "/api/clusters", initResp.Token, "en", nil)
	if !bytes.Contains(rr.Body.Bytes(), []byte("Default Cluster")) {
		t.Fatalf("expected English default cluster name, got: %s", rr.Body.String())
	}

	// Login failure follows Accept-Language
	rr = doJSONWithLang(t, router, http.MethodPost, "/api/auth/login", "", "en-US,en;q=0.9", map[string]any{
		"username": "admin",
		"password": "wrong",
	})
	if rr.Code != http.StatusUnauthorized || !bytes.Contains(rr.Body.Bytes(), []byte("Invalid username or password")) {
		t.Fatalf("expected en login error, got %d: %s", rr.Code, rr.Body.String())
	}
	rr = doJSONWithLang(t, router, http.MethodPost, "/api/auth/login", "", "zh-CN", map[string]any{
		"username": "admin",
		"password": "wrong",
	})
	if rr.Code != http.StatusUnauthorized || !bytes.Contains(rr.Body.Bytes(), []byte("用户名或密码错误")) {
		t.Fatalf("expected zh login error, got %d: %s", rr.Code, rr.Body.String())
	}

	// Built-in playbooks dynamically follow Accept-Language / ?lang=
	rr = doJSONWithLang(t, router, http.MethodGet, "/api/playbooks", initResp.Token, "en", nil)
	var enPbs []model.Playbook
	_ = json.Unmarshal(rr.Body.Bytes(), &enPbs)
	if rr.Code != http.StatusOK || len(enPbs) == 0 || enPbs[0].Name != "System Health & Environment Inspection" {
		t.Fatalf("expected English built-in playbooks, got %d: %+v", rr.Code, enPbs)
	}
	rr = doJSONWithLang(t, router, http.MethodGet, "/api/playbooks", initResp.Token, "zh-CN", nil)
	var zhPbs []model.Playbook
	_ = json.Unmarshal(rr.Body.Bytes(), &zhPbs)
	if rr.Code != http.StatusOK || len(zhPbs) == 0 || zhPbs[0].Name != "系统健康与环境巡检" {
		t.Fatalf("expected Chinese built-in playbooks, got %d: %+v", rr.Code, zhPbs)
	}

	// Host validation error follows Accept-Language
	badHost := map[string]any{
		"name":     "bad",
		"host":     "10.0.0.1",
		"port":     70000,
		"username": "root",
		"authType": "password",
		"password": "pw",
	}
	rr = doJSONWithLang(t, router, http.MethodPost, "/api/hosts", initResp.Token, "en", badHost)
	if rr.Code != http.StatusBadRequest || !bytes.Contains(rr.Body.Bytes(), []byte("SSH port must be between 1 and 65535")) {
		t.Fatalf("expected en port error, got %d: %s", rr.Code, rr.Body.String())
	}
	rr = doJSONWithLang(t, router, http.MethodPost, "/api/hosts", initResp.Token, "zh-CN", badHost)
	if rr.Code != http.StatusBadRequest || !bytes.Contains(rr.Body.Bytes(), []byte("SSH 端口必须在 1 到 65535 之间")) {
		t.Fatalf("expected zh port error, got %d: %s", rr.Code, rr.Body.String())
	}
}

func TestFirewallVersioningAndRBAC(t *testing.T) {
	srv, router := setupTestServer(t)

	rr := doJSON(t, router, http.MethodPost, "/api/setup/init", "", map[string]any{
		"username": "admin",
		"password": "Str0ngPass!99",
	})
	var adminInit struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &adminInit)

	// Create viewer user
	_ = doJSON(t, router, http.MethodPost, "/api/users", adminInit.Token, map[string]any{
		"username": "net-viewer",
		"password": "Str0ngPass!99",
		"role":     "viewer",
	})
	rr = doJSON(t, router, http.MethodPost, "/api/auth/login", "", map[string]any{
		"username": "net-viewer",
		"password": "Str0ngPass!99",
	})
	var viewerLogin struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &viewerLogin)

	// Create host
	rr = doJSON(t, router, http.MethodPost, "/api/hosts", adminInit.Token, map[string]any{
		"name":     "fw-node-1",
		"host":     "10.1.0.10",
		"port":     22,
		"username": "root",
		"authType": "password",
		"password": "pw",
	})
	var host model.Host
	_ = json.Unmarshal(rr.Body.Bytes(), &host)

	// Seed two snapshots in SQLite and verify list, diff, delete, and viewer RBAC
	snap1 := &model.FirewallSnapshot{
		ID:         "snap-v1",
		HostID:     host.ID,
		Label:      "Baseline",
		Engine:     "iptables",
		IsActive:   false,
		ConfigHash: "hash1",
		RawBackup:  "*filter\n:INPUT DROP [0:0]\n-A INPUT -p tcp --dport 22 -j ACCEPT\nCOMMIT\n",
		Source:     "auto_capture",
		CreatedBy:  "admin",
	}
	snap2 := &model.FirewallSnapshot{
		ID:         "snap-v2",
		HostID:     host.ID,
		Label:      "Open 443",
		Engine:     "iptables",
		IsActive:   true,
		ConfigHash: "hash2",
		RawBackup:  "*filter\n:INPUT DROP [0:0]\n-A INPUT -p tcp --dport 22 -j ACCEPT\n-A INPUT -p tcp --dport 443 -j ACCEPT\nCOMMIT\n",
		Source:     "apply",
		CreatedBy:  "admin",
	}
	if err := srv.store.CreateFirewallSnapshot(snap1); err != nil {
		t.Fatalf("CreateFirewallSnapshot 1: %v", err)
	}
	if err := srv.store.CreateFirewallSnapshot(snap2); err != nil {
		t.Fatalf("CreateFirewallSnapshot 2: %v", err)
	}

	// Viewer can list versions & diff them
	rr = doJSON(t, router, http.MethodGet, "/api/network/"+host.ID+"/firewall/versions", viewerLogin.Token, nil)
	if rr.Code != http.StatusOK || !bytes.Contains(rr.Body.Bytes(), []byte("Open 443")) {
		t.Fatalf("viewer list versions expected 200, got %d: %s", rr.Code, rr.Body.String())
	}
	rr = doJSON(t, router, http.MethodGet, "/api/network/"+host.ID+"/firewall/diff?from=snap-v1&to=snap-v2", viewerLogin.Token, nil)
	if rr.Code != http.StatusOK || !bytes.Contains(rr.Body.Bytes(), []byte(`"added":1`)) {
		t.Fatalf("viewer diff expected added=1, got %d: %s", rr.Code, rr.Body.String())
	}

	// Viewer is forbidden (403) from applying or switching firewall versions
	for _, tc := range []struct {
		method string
		path   string
		body   any
	}{
		{http.MethodPost, "/api/network/" + host.ID + "/firewall/apply", map[string]any{"plane": "iptables", "action": "zero_counters"}},
		{http.MethodPost, "/api/network/" + host.ID + "/firewall/versions/snap-v1/switch", map[string]any{}},
		{http.MethodDelete, "/api/network/" + host.ID + "/firewall/versions/snap-v1", nil},
		{http.MethodPost, "/api/network/connectivity-matrix", map[string]any{"hostIds": []string{host.ID, host.ID}, "port": 22}},
	} {
		rr := doJSON(t, router, tc.method, tc.path, viewerLogin.Token, tc.body)
		if rr.Code != http.StatusForbidden {
			t.Fatalf("viewer %s %s expected 403, got %d: %s", tc.method, tc.path, rr.Code, rr.Body.String())
		}
	}

	// Admin can delete inactive snapshot
	rr = doJSON(t, router, http.MethodDelete, "/api/network/"+host.ID+"/firewall/versions/snap-v1", adminInit.Token, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("admin delete snapshot expected 200, got %d: %s", rr.Code, rr.Body.String())
	}
}

func TestReverseProxyBasePathAndRelativeAssets(t *testing.T) {
	// 1. SanitizeBasePath validation
	if got := SanitizeBasePath("/webops/"); got != "/webops" {
		t.Fatalf("expected /webops, got %q", got)
	}
	if got := SanitizeBasePath("/ops/webops/"); got != "/ops/webops" {
		t.Fatalf("expected /ops/webops, got %q", got)
	}
	if got := SanitizeBasePath("/"); got != "" {
		t.Fatalf("expected empty for root, got %q", got)
	}
	for _, bad := range []string{"/a/../b", "//evil", "/a;b", "/a\nb", "/a?x=1"} {
		if got := SanitizeBasePath(bad); got != "" {
			t.Fatalf("expected %q rejected as empty, got %q", bad, got)
		}
	}

	// 2. Server with explicit BasePath="/webops" and embedded SPA enabled (DevMode=false)
	srv, _ := setupTestServer(t)
	srv.cfg.DevMode = false
	srv.cfg.BasePath = "/webops"
	h := srv.Handler()

	// Bare /webops redirects to /webops/ so relative ./assets resolve inside the prefix
	req := httptest.NewRequest(http.MethodGet, "/webops", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusPermanentRedirect || w.Header().Get("Location") != "/webops/" {
		t.Fatalf("expected 308 -> /webops/, got %d loc=%q", w.Code, w.Header().Get("Location"))
	}

	// Prefixed API request (Nginx proxy_pass without trailing slash)
	req = httptest.NewRequest(http.MethodGet, "/webops/api/health", nil)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusOK || !bytes.Contains(w.Body.Bytes(), []byte(`"status":"ok"`)) {
		t.Fatalf("prefixed /webops/api/health failed: %d %s", w.Code, w.Body.String())
	}

	// Proxy-stripped API request (Nginx `location /webops/ { proxy_pass http://upstream/; }`)
	req = httptest.NewRequest(http.MethodGet, "/api/health", nil)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("stripped /api/health failed: %d %s", w.Code, w.Body.String())
	}

	// Embedded index.html uses relative ./assets/ and injects <base href="/webops/" />
	req = httptest.NewRequest(http.MethodGet, "/webops/", nil)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusOK ||
		!bytes.Contains(w.Body.Bytes(), []byte(`<base href="/webops/" />`)) ||
		!bytes.Contains(w.Body.Bytes(), []byte(`src="./theme-init.js"`)) ||
		!bytes.Contains(w.Body.Bytes(), []byte(`src="./assets/`)) {
		t.Fatalf("unexpected index.html under /webops/: code=%d body=%s", w.Code, w.Body.String())
	}

	// Relative asset fallback when a nested SPA route is opened with a trailing slash (/hosts/theme-init.js)
	req = httptest.NewRequest(http.MethodGet, "/webops/hosts/theme-init.js", nil)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusOK || !bytes.Contains(w.Body.Bytes(), []byte("webops_theme")) {
		t.Fatalf("expected nested relative theme-init.js to serve JS, got %d %s", w.Code, w.Body.String())
	}

	// Cookies issued on setup/login must be scoped to /webops/ and /webops/api/auth
	setupBody := `{"username":"admin","password":"Str0ngPass!99","generateDefaultKey":false}`
	req = httptest.NewRequest(http.MethodPost, "/webops/api/setup/init", bytes.NewBufferString(setupBody))
	req.Header.Set("Content-Type", "application/json")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("prefixed setup init failed: %d %s", w.Code, w.Body.String())
	}
	var gotAccessPath, gotRefreshPath string
	for _, ck := range w.Result().Cookies() {
		if ck.Name == accessCookieName {
			gotAccessPath = ck.Path
		} else if ck.Name == refreshCookieName {
			gotRefreshPath = ck.Path
		}
	}
	if gotAccessPath != "/webops/" || gotRefreshPath != "/webops/api/auth" {
		t.Fatalf("unexpected cookie paths under BasePath=/webops: access=%q refresh=%q", gotAccessPath, gotRefreshPath)
	}

	// 3. Proxy header trust: untrusted external peer must NOT spoof X-Forwarded-Prefix or X-WebOps-Base-Path
	srv2, _ := setupTestServer(t)
	srv2.cfg.DevMode = false
	h2 := srv2.Handler()

	reqUntrusted := httptest.NewRequest(http.MethodGet, "/", nil)
	reqUntrusted.RemoteAddr = "203.0.113.55:44444"
	reqUntrusted.Header.Set("X-Forwarded-Prefix", "/spoofed/")
	w = httptest.NewRecorder()
	h2.ServeHTTP(w, reqUntrusted)
	if w.Code != http.StatusOK || bytes.Contains(w.Body.Bytes(), []byte(`/spoofed/`)) {
		t.Fatalf("untrusted external peer must NOT inject X-Forwarded-Prefix base tag: %d %s", w.Code, w.Body.String())
	}

	// Trusted local reverse proxy (127.0.0.1) works cleanly in zero-config mode
	req = httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "127.0.0.1:54321"
	req.Header.Set("X-Forwarded-Prefix", "/proxy/ops/")
	w = httptest.NewRecorder()
	h2.ServeHTTP(w, req)
	if w.Code != http.StatusOK || !bytes.Contains(w.Body.Bytes(), []byte(`<base href="/proxy/ops/" />`)) {
		t.Fatalf("expected X-Forwarded-Prefix base tag injection from trusted loopback proxy, got %d %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Header().Get("Vary"), "X-Forwarded-Prefix") || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected Vary: X-Forwarded-Prefix and Cache-Control: no-store on index.html, got Vary=%q Cache-Control=%q", w.Header().Get("Vary"), w.Header().Get("Cache-Control"))
	}

	req = httptest.NewRequest(http.MethodPost, "/api/setup/init", bytes.NewBufferString(setupBody))
	req.RemoteAddr = "127.0.0.1:54322"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-WebOps-Base-Path", "/nginx-sub")
	w = httptest.NewRecorder()
	h2.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("setup init with X-WebOps-Base-Path failed: %d %s", w.Code, w.Body.String())
	}
	gotAccessPath, gotRefreshPath = "", ""
	for _, ck := range w.Result().Cookies() {
		if ck.Name == accessCookieName {
			gotAccessPath = ck.Path
		} else if ck.Name == refreshCookieName {
			gotRefreshPath = ck.Path
		}
	}
	if gotAccessPath != "/nginx-sub/" || gotRefreshPath != "/nginx-sub/api/auth" {
		t.Fatalf("unexpected cookie paths with X-WebOps-Base-Path: access=%q refresh=%q", gotAccessPath, gotRefreshPath)
	}
}

func TestEmbeddedGzipStaticAssetServing(t *testing.T) {
	distFS, err := embed.DistFS()
	if err != nil {
		t.Fatalf("DistFS: %v", err)
	}
	entries, err := fs.ReadDir(distFS, "assets")
	if err != nil {
		t.Skip("no embedded assets directory present")
	}
	var jsAsset string
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".js.gz") {
			jsAsset = "/assets/" + strings.TrimSuffix(e.Name(), ".gz")
			break
		}
	}
	if jsAsset == "" {
		t.Skip("no pre-gzipped .js.gz asset embedded")
	}

	srv, _ := setupTestServer(t)
	srv.cfg.DevMode = false
	h := srv.Handler()

	// 1. Client accepting gzip receives raw pre-compressed bytes + Content-Encoding: gzip
	req := httptest.NewRequest(http.MethodGet, jsAsset, nil)
	req.Header.Set("Accept-Encoding", "gzip, deflate, br")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("gzip asset request failed: %d", w.Code)
	}
	if w.Header().Get("Content-Encoding") != "gzip" {
		t.Fatalf("expected Content-Encoding: gzip, got %q", w.Header().Get("Content-Encoding"))
	}
	if !strings.Contains(w.Header().Get("Content-Type"), "javascript") {
		t.Fatalf("expected javascript Content-Type, got %q", w.Header().Get("Content-Type"))
	}
	gr, err := gzip.NewReader(bytes.NewReader(w.Body.Bytes()))
	if err != nil {
		t.Fatalf("gzip body invalid: %v", err)
	}
	decompressed, err := io.ReadAll(gr)
	_ = gr.Close()
	if err != nil || len(decompressed) < 100 {
		t.Fatalf("decompressed js body too small or invalid: len=%d err=%v", len(decompressed), err)
	}

	// 2. Client NOT accepting gzip receives transparently gunzipped plain bytes
	req2 := httptest.NewRequest(http.MethodGet, jsAsset, nil)
	w2 := httptest.NewRecorder()
	h.ServeHTTP(w2, req2)
	if w2.Code != http.StatusOK || w2.Header().Get("Content-Encoding") != "" {
		t.Fatalf("plain fallback failed: code=%d enc=%q", w2.Code, w2.Header().Get("Content-Encoding"))
	}
	if !bytes.Equal(w2.Body.Bytes(), decompressed) {
		t.Fatalf("plain fallback body mismatch: got %d bytes, want %d bytes", w2.Body.Len(), len(decompressed))
	}
}

func TestFirewallVersionsLayeredAPI(t *testing.T) {
	srv, router := setupTestServer(t)

	// Setup admin user
	rr := doJSON(t, router, http.MethodPost, "/api/setup/init", "", map[string]any{
		"username":           "admin",
		"password":           "Str0ngPass!99",
		"generateDefaultKey": false,
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("setup init failed: %d %s", rr.Code, rr.Body.String())
	}
	var initResp struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &initResp)

	// Create two hosts to verify cross-host isolation as well
	createHost := func(name, ip string) string {
		r := doJSON(t, router, http.MethodPost, "/api/hosts", initResp.Token, map[string]any{
			"name":     name,
			"host":     ip,
			"port":     22,
			"username": "root",
			"authType": "password",
			"password": "secret",
		})
		if r.Code != http.StatusCreated {
			t.Fatalf("create host %s failed: %d %s", name, r.Code, r.Body.String())
		}
		var h model.Host
		_ = json.Unmarshal(r.Body.Bytes(), &h)
		return h.ID
	}
	host1 := createHost("fw-node-1", "10.0.0.11")
	host2 := createHost("fw-node-2", "10.0.0.12")

	rawPayload := strings.Repeat("-A INPUT -p tcp --dport 443 -j ACCEPT\n", 100)
	snap := &model.FirewallSnapshot{
		ID:             "snap-layered-1",
		HostID:         host1,
		Version:        1,
		Label:          "Baseline",
		Engine:         "iptables",
		HasDocker:      true,
		IsActive:       true,
		ConfigHash:     "abc12345",
		RawBackup:      rawPayload,
		ParsedJSON:     `{"iptablesChains":[{"name":"INPUT"}]}`,
		DockerUserJSON: `[{"target":"RETURN"}]`,
		Source:         "manual",
		CreatedBy:      "admin",
		CreatedAt:      time.Now().UTC(),
	}
	if err := srv.store.CreateFirewallSnapshot(snap); err != nil {
		t.Fatalf("CreateFirewallSnapshot failed: %v", err)
	}

	// 1. Lightweight list endpoint must omit heavy blobs and include rawSize
	rr = doJSON(t, router, http.MethodGet, "/api/network/"+host1+"/firewall/versions", initResp.Token, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("list versions expected 200, got %d: %s", rr.Code, rr.Body.String())
	}
	var summaries []model.FirewallSnapshot
	if err := json.Unmarshal(rr.Body.Bytes(), &summaries); err != nil || len(summaries) != 1 {
		t.Fatalf("unexpected summaries: err=%v body=%s", err, rr.Body.String())
	}
	if summaries[0].RawBackup != "" || summaries[0].ParsedJSON != "" || summaries[0].DockerUserJSON != "" {
		t.Fatalf("expected lightweight summary without blobs, got: %+v", summaries[0])
	}
	if summaries[0].RawSize != len(rawPayload) {
		t.Fatalf("expected rawSize=%d, got %d", len(rawPayload), summaries[0].RawSize)
	}

	// 2. Single-version detail endpoint must return full payload
	rr = doJSON(t, router, http.MethodGet, "/api/network/"+host1+"/firewall/versions/"+snap.ID, initResp.Token, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("get version detail expected 200, got %d: %s", rr.Code, rr.Body.String())
	}
	var detail model.FirewallSnapshot
	if err := json.Unmarshal(rr.Body.Bytes(), &detail); err != nil {
		t.Fatalf("unmarshal detail: %v", err)
	}
	if detail.RawBackup != rawPayload || detail.ParsedJSON == "" || detail.DockerUserJSON == "" {
		t.Fatalf("expected full snapshot detail, got rawLen=%d parsed=%q du=%q", len(detail.RawBackup), detail.ParsedJSON, detail.DockerUserJSON)
	}

	// 3. Cross-host IDOR check: host2 must NOT read host1's snapshot
	rr = doJSON(t, router, http.MethodGet, "/api/network/"+host2+"/firewall/versions/"+snap.ID, initResp.Token, nil)
	if rr.Code != http.StatusNotFound {
		t.Fatalf("cross-host snapshot detail expected 404, got %d: %s", rr.Code, rr.Body.String())
	}
}
