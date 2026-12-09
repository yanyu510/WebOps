package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"webops/internal/config"
	"webops/internal/crypto"
	"webops/internal/db"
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
		"password":           "admin1234",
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
		"password": "password123",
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

	// 9. Verify terminal history add, keyword filter, and AI chat (builtin CPU ops engine)
	rr = doJSON(t, router, http.MethodPost, "/api/terminal/history", initResp.Token, map[string]any{
		"hostId":   "h1",
		"hostName": "node-1",
		"command":  "docker ps -a",
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("add terminal history expected 201, got %d: %s", rr.Code, rr.Body.String())
	}
	rr = doJSON(t, router, http.MethodGet, "/api/terminal/history?q=docker", initResp.Token, nil)
	if rr.Code != http.StatusOK || !bytes.Contains(rr.Body.Bytes(), []byte("docker ps -a")) {
		t.Fatalf("filter terminal history failed: %s", rr.Body.String())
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
			{"name": "release.bin", "size": len(payload)},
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

	// Upload second half chunk from breakpoint
	reqChunk2 := httptest.NewRequest(http.MethodPut, fmt.Sprintf("/api/transfers/%s/chunk?fileIndex=0&offset=%d", jobID, half), bytes.NewReader(payload[half:]))
	reqChunk2.Header.Set("Authorization", "Bearer "+initResp.Token)
	rr = httptest.NewRecorder()
	router.ServeHTTP(rr, reqChunk2)
	if rr.Code != http.StatusOK {
		t.Fatalf("chunk 2 expected 200, got %d: %s", rr.Code, rr.Body.String())
	}

	// Check upload-state reports complete=true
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
