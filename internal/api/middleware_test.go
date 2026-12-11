package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"webops/internal/config"
	"webops/internal/crypto"
	"webops/internal/db"
	"webops/internal/model"
	"webops/internal/monitor"
	"webops/internal/sshmgr"
)

func TestMiddlewareConnectionsAPIAndSecretIsolation(t *testing.T) {
	dir := t.TempDir()
	cfg := &config.Config{
		ListenAddr: ":0",
		DataDir:    dir,
		DevMode:    true,
		JWTSecret:  []byte("test-jwt-secret-32-bytes-long!!!"),
		MasterKey:  bytes.Repeat([]byte{7}, 32),
	}
	vault, err := crypto.NewVault(cfg.MasterKey)
	if err != nil {
		t.Fatalf("vault: %v", err)
	}
	store, err := db.Open(dir)
	if err != nil {
		t.Fatalf("db open: %v", err)
	}
	defer store.Close()

	sshM := sshmgr.NewManager(store, vault)
	defer sshM.Close()
	mon := monitor.NewScheduler(store, monitor.NewSSHCollector(sshM), 0, 0)
	srv := NewServer(cfg, store, vault, sshM, mon)
	router := srv.Router()

	// Initialize admin user
	initBody := `{"username":"admin","password":"password123","defaultCluster":"default","generateDefaultKey":false}`
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/setup/init", strings.NewReader(initBody))
	req.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("setup init failed: %d %s", w.Code, w.Body.String())
	}
	var initResp struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &initResp)
	authHdr := "Bearer " + initResp.Token

	// Create a middleware connection with password and multi-version CLI paths
	createPayload := `{
		"name": "Prod MySQL",
		"category": "database",
		"engine": "mysql",
		"execMode": "docker",
		"containerName": "mysql-8",
		"cliPath": "/usr/bin/mysql",
		"cliCandidates": ["/usr/bin/mysql", "/opt/mysql-8.0/bin/mysql"],
		"targetHost": "127.0.0.1",
		"targetPort": 3306,
		"username": "root",
		"password": "SuperSecretDBPassword!"
	}`
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/mw/connections", strings.NewReader(createPayload))
	req.Header.Set("Authorization", authHdr)
	req.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(w, req)
	if w.Code != http.StatusCreated {
		t.Fatalf("create mw conn failed: %d %s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), "SuperSecretDBPassword!") {
		t.Fatal("plaintext password MUST NEVER be returned in API response")
	}
	var created model.MiddlewareConnection
	if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil {
		t.Fatalf("unmarshal created: %v", err)
	}
	if !created.HasPassword || created.ExecMode != "docker" || created.ContainerName != "mysql-8" {
		t.Fatalf("unexpected created conn: %+v", created)
	}

	// Patch active CLI path & add a new custom candidate path
	patchBody := `{"cliPath":"/opt/mysql-8.4/bin/mysql","cliCandidates":["/opt/mysql-8.4/bin/mysql","/usr/bin/mysql","/opt/mysql-8.0/bin/mysql"]}`
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPatch, "/api/mw/connections/"+created.ID+"/cli-path", strings.NewReader(patchBody))
	req.Header.Set("Authorization", authHdr)
	req.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("patch cli-path failed: %d %s", w.Code, w.Body.String())
	}
	var patched model.MiddlewareConnection
	_ = json.Unmarshal(w.Body.Bytes(), &patched)
	if patched.CLIPath != "/opt/mysql-8.4/bin/mysql" || len(patched.CLICandidates) != 3 {
		t.Fatalf("unexpected patched conn: %+v", patched)
	}

	// Reject shell injection in CLI path
	badPatch := `{"cliPath":"/usr/bin/mysql; id"}`
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPatch, "/api/mw/connections/"+created.ID+"/cli-path", strings.NewReader(badPatch))
	req.Header.Set("Authorization", authHdr)
	req.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for injected CLI path, got %d", w.Code)
	}

	// List connections
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/mw/connections?category=database", nil)
	req.Header.Set("Authorization", authHdr)
	router.ServeHTTP(w, req)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "Prod MySQL") {
		t.Fatalf("list connections failed: %d %s", w.Code, w.Body.String())
	}

	// Delete connection
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodDelete, "/api/mw/connections/"+created.ID, nil)
	req.Header.Set("Authorization", authHdr)
	router.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("delete connection failed: %d %s", w.Code, w.Body.String())
	}

	// Verify discovery cache round-trip: initially empty -> run local discover -> cached=1 returns saved result
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/mw/discover?hostId=local&cached=1", nil)
	req.Header.Set("Authorization", authHdr)
	router.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("cached discover before scan failed: %d %s", w.Code, w.Body.String())
	}
	var emptyCache model.MWDiscoveryResult
	_ = json.Unmarshal(w.Body.Bytes(), &emptyCache)
	if emptyCache.Cached {
		t.Fatal("expected cached=false before first scan")
	}

	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/mw/discover?hostId=local", nil)
	req.Header.Set("Authorization", authHdr)
	router.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("live local discover failed: %d %s", w.Code, w.Body.String())
	}

	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/mw/discover?hostId=local&cached=1", nil)
	req.Header.Set("Authorization", authHdr)
	router.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("cached discover after scan failed: %d %s", w.Code, w.Body.String())
	}
	var loadedCache model.MWDiscoveryResult
	_ = json.Unmarshal(w.Body.Bytes(), &loadedCache)
	if !loadedCache.Cached || loadedCache.DiscoveredAt == "" {
		t.Fatalf("expected persisted discovery cache with timestamp, got %+v", loadedCache)
	}

	// Verify discovery rules config GET / PUT / Reset
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/mw/discovery-config", nil)
	req.Header.Set("Authorization", authHdr)
	router.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("get discovery-config failed: %d %s", w.Code, w.Body.String())
	}
	var cfgResp model.MWDiscoveryConfig
	_ = json.Unmarshal(w.Body.Bytes(), &cfgResp)
	if len(cfgResp.Rules) < 7 {
		t.Fatalf("expected 7 default discovery rules, got %d", len(cfgResp.Rules))
	}

	cfgResp.Rules[0].MatchMode = "keyword"
	cfgResp.Rules[0].Keywords = append(cfgResp.Rules[0].Keywords, "corp-mysql")
	cfgBytes, _ := json.Marshal(cfgResp)
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPut, "/api/mw/discovery-config", bytes.NewReader(cfgBytes))
	req.Header.Set("Authorization", authHdr)
	req.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(w, req)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "corp-mysql") {
		t.Fatalf("put discovery-config failed: %d %s", w.Code, w.Body.String())
	}

	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/mw/discovery-config/reset", strings.NewReader(`{}`))
	req.Header.Set("Authorization", authHdr)
	req.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(w, req)
	if w.Code != http.StatusOK || strings.Contains(w.Body.String(), "corp-mysql") {
		t.Fatalf("reset discovery-config failed: %d %s", w.Code, w.Body.String())
	}
}
