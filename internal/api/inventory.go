package api

import (
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"webops/internal/crypto"
	"webops/internal/i18n"
	"webops/internal/model"
	"webops/internal/sshmgr"
)

// ---- Clusters ----

func (s *Server) handleListClusters(c *gin.Context) {
	list, err := s.store.ListClusters()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, list)
}

func (s *Server) handleCreateCluster(c *gin.Context) {
	var req struct {
		Name        string   `json:"name" binding:"required"`
		Description string   `json:"description"`
		Tags        []string `json:"tags"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	cl := &model.Cluster{
		ID:          uuid.NewString(),
		Name:        strings.TrimSpace(req.Name),
		Description: strings.TrimSpace(req.Description),
		Tags:        req.Tags,
		CreatedAt:   time.Now().UTC(),
	}
	if err := s.store.CreateCluster(cl); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	s.recordAudit(c, "cluster.create", "cluster", cl.Name, nil, "success")
	c.JSON(http.StatusCreated, cl)
}

func (s *Server) handleUpdateCluster(c *gin.Context) {
	var req struct {
		Name        string   `json:"name" binding:"required"`
		Description string   `json:"description"`
		Tags        []string `json:"tags"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	cl := &model.Cluster{
		ID:          c.Param("id"),
		Name:        strings.TrimSpace(req.Name),
		Description: strings.TrimSpace(req.Description),
		Tags:        req.Tags,
	}
	if err := s.store.UpdateCluster(cl); err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	s.recordAudit(c, "cluster.update", "cluster", cl.Name, nil, "success")
	c.JSON(http.StatusOK, cl)
}

func (s *Server) handleDeleteCluster(c *gin.Context) {
	id := c.Param("id")
	if err := s.store.DeleteCluster(id); err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	s.recordAudit(c, "cluster.delete", "cluster", id, nil, "success")
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// ---- Hosts ----

func (s *Server) handleListHosts(c *gin.Context) {
	list, err := s.store.ListHosts(c.Query("clusterId"))
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, list)
}

func (s *Server) handleGetHost(c *gin.Context) {
	h, err := s.store.GetHost(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": tr(c, "host.not_found")})
		return
	}
	c.JSON(http.StatusOK, h)
}

type hostUpsertReq struct {
	ClusterID string   `json:"clusterId"`
	Name      string   `json:"name" binding:"required"`
	Host      string   `json:"host" binding:"required"`
	Port      int      `json:"port"`
	Username  string   `json:"username"`
	AuthType  string   `json:"authType"` // password, key
	Password  string   `json:"password"`
	SSHKeyID  string   `json:"sshKeyId"`
	Tags      []string `json:"tags"`
}

func validateHostInput(lang, host, username string, port int) error {
	host = strings.TrimSpace(host)
	username = strings.TrimSpace(username)
	if host == "" || len(host) > 253 {
		return fmt.Errorf("%s", i18n.T(lang, "host.invalid_addr"))
	}
	if strings.HasPrefix(host, "-") {
		return fmt.Errorf("%s", i18n.T(lang, "host.addr_leading_dash"))
	}
	// Accept valid IPv4/IPv6 (with optional brackets) or strict DNS hostname characters.
	unbracketed := strings.TrimPrefix(strings.TrimSuffix(host, "]"), "[")
	if net.ParseIP(unbracketed) == nil {
		for _, r := range host {
			if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '-' || r == '_') {
				return fmt.Errorf("%s", i18n.T(lang, "host.addr_invalid_char"))
			}
		}
	}
	if username == "" || len(username) > 64 || strings.HasPrefix(username, "-") {
		return fmt.Errorf("%s", i18n.T(lang, "host.invalid_username"))
	}
	for _, r := range username {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '-' || r == '_') {
			return fmt.Errorf("%s", i18n.T(lang, "host.username_invalid_char"))
		}
	}
	if port < 1 || port > 65535 {
		return fmt.Errorf("%s", i18n.T(lang, "host.invalid_port"))
	}
	return nil
}

func (s *Server) handleCreateHost(c *gin.Context) {
	var req hostUpsertReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if req.Port <= 0 {
		req.Port = 22
	}
	if req.Username == "" {
		req.Username = "root"
	}
	if err := validateHostInput(reqLang(c), req.Host, req.Username, req.Port); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if req.AuthType == "" {
		if req.SSHKeyID != "" {
			req.AuthType = "key"
		} else {
			req.AuthType = "password"
		}
	}
	pwEnc, err := s.vault.Encrypt(req.Password)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	h := &model.Host{
		ID:          uuid.NewString(),
		ClusterID:   req.ClusterID,
		Name:        strings.TrimSpace(req.Name),
		Host:        strings.TrimSpace(req.Host),
		Port:        req.Port,
		Username:    strings.TrimSpace(req.Username),
		AuthType:    req.AuthType,
		PasswordEnc: pwEnc,
		HasPassword: pwEnc != "",
		SSHKeyID:    req.SSHKeyID,
		Tags:        req.Tags,
		Status:      "unknown",
		CreatedAt:   time.Now().UTC(),
	}
	if err := s.store.CreateHost(h); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	s.monitor.TriggerNow()
	s.recordAudit(c, "host.create", "host", fmt.Sprintf("%s (%s:%d)", h.Name, h.Host, h.Port), nil, "success")
	created, _ := s.store.GetHost(h.ID)
	c.JSON(http.StatusCreated, created)
}

func (s *Server) handleUpdateHost(c *gin.Context) {
	existing, err := s.store.GetHost(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": tr(c, "host.not_found")})
		return
	}
	var req hostUpsertReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if req.Port <= 0 {
		req.Port = 22
	}
	if req.Username == "" {
		req.Username = "root"
	}
	if err := validateHostInput(reqLang(c), req.Host, req.Username, req.Port); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	pwEnc := existing.PasswordEnc
	if req.Password != "" {
		pwEnc, err = s.vault.Encrypt(req.Password)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
	}
	updated := &model.Host{
		ID:          existing.ID,
		ClusterID:   req.ClusterID,
		Name:        strings.TrimSpace(req.Name),
		Host:        strings.TrimSpace(req.Host),
		Port:        req.Port,
		Username:    strings.TrimSpace(req.Username),
		AuthType:    req.AuthType,
		PasswordEnc: pwEnc,
		SSHKeyID:    req.SSHKeyID,
		Tags:        req.Tags,
	}
	if err := s.store.UpdateHost(updated); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	s.sshMgr.Invalidate(existing.ID)
	s.monitor.TriggerNow()
	s.recordAudit(c, "host.update", "host", fmt.Sprintf("%s (%s:%d)", updated.Name, updated.Host, updated.Port), nil, "success")
	out, _ := s.store.GetHost(existing.ID)
	c.JSON(http.StatusOK, out)
}

func (s *Server) handleDeleteHost(c *gin.Context) {
	id := c.Param("id")
	h, _ := s.store.GetHost(id)
	if err := s.store.DeleteHost(id); err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	s.sshMgr.Invalidate(id)
	summary := id
	if h != nil {
		summary = fmt.Sprintf("%s (%s)", h.Name, h.Host)
	}
	s.recordAudit(c, "host.delete", "host", summary, nil, "success")
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (s *Server) handleBatchImportHosts(c *gin.Context) {
	var req struct {
		ClusterID       string `json:"clusterId"`
		DefaultPort     int    `json:"defaultPort"`
		DefaultUsername string `json:"defaultUsername"`
		DefaultPassword string `json:"defaultPassword"`
		DefaultSSHKeyID string `json:"defaultSshKeyId"`
		Lines           string `json:"lines" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if req.DefaultPort <= 0 {
		req.DefaultPort = 22
	}
	if req.DefaultUsername == "" {
		req.DefaultUsername = "root"
	}

	created := make([]*model.Host, 0)
	var errs []string
	for lineNo, rawLine := range strings.Split(req.Lines, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// Supported formats:
		// 1) host
		// 2) name,host
		// 3) name,host,port,user,password
		parts := strings.Split(line, ",")
		for i := range parts {
			parts[i] = strings.TrimSpace(parts[i])
		}
		var name, hostAddr, user, pw string
		port := req.DefaultPort
		user = req.DefaultUsername
		pw = req.DefaultPassword

		switch len(parts) {
		case 1:
			hostAddr = parts[0]
			name = parts[0]
		case 2:
			name = parts[0]
			hostAddr = parts[1]
		case 3:
			name = parts[0]
			hostAddr = parts[1]
			if p, err := strconv.Atoi(parts[2]); err == nil && p > 0 {
				port = p
			}
		case 4:
			name = parts[0]
			hostAddr = parts[1]
			if p, err := strconv.Atoi(parts[2]); err == nil && p > 0 {
				port = p
			}
			if parts[3] != "" {
				user = parts[3]
			}
		default:
			name = parts[0]
			hostAddr = parts[1]
			if p, err := strconv.Atoi(parts[2]); err == nil && p > 0 {
				port = p
			}
			if parts[3] != "" {
				user = parts[3]
			}
			if parts[4] != "" {
				pw = parts[4]
			}
		}

		// Support host:port inline syntax
		if strings.Contains(hostAddr, ":") && !strings.Contains(hostAddr, "]") {
			hp := strings.SplitN(hostAddr, ":", 2)
			if p, err := strconv.Atoi(hp[1]); err == nil && p > 0 {
				hostAddr = hp[0]
				port = p
			}
		}

		if err := validateHostInput(reqLang(c), hostAddr, user, port); err != nil {
			errs = append(errs, fmt.Sprintf("line %d (%s): %v", lineNo+1, hostAddr, err))
			continue
		}

		authType := "password"
		sshKeyID := req.DefaultSSHKeyID
		if sshKeyID != "" && pw == "" {
			authType = "key"
		}
		pwEnc, err := s.vault.Encrypt(pw)
		if err != nil {
			errs = append(errs, fmt.Sprintf("line %d: %v", lineNo+1, err))
			continue
		}
		h := &model.Host{
			ID:          uuid.NewString(),
			ClusterID:   req.ClusterID,
			Name:        name,
			Host:        hostAddr,
			Port:        port,
			Username:    user,
			AuthType:    authType,
			PasswordEnc: pwEnc,
			SSHKeyID:    sshKeyID,
			Tags:        []string{},
			Status:      "unknown",
			CreatedAt:   time.Now().UTC(),
		}
		if err := s.store.CreateHost(h); err != nil {
			errs = append(errs, fmt.Sprintf("line %d (%s): %v", lineNo+1, hostAddr, err))
			continue
		}
		created = append(created, h)
	}

	if len(created) > 0 {
		s.monitor.TriggerNow()
	}
	s.recordAudit(c, "host.batch_import", "host", tr(c, "host.batch_import_summary", len(created)), gin.H{"errors": errs}, "success")
	c.JSON(http.StatusOK, gin.H{
		"created": created,
		"errors":  errs,
	})
}

func (s *Server) handleTestHost(c *gin.Context) {
	h, err := s.store.GetHost(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": tr(c, "host.not_found")})
		return
	}
	res := s.sshMgr.TestConnection(c.Request.Context(), h)
	c.JSON(http.StatusOK, res)
}

func (s *Server) handleTestAdHocHost(c *gin.Context) {
	var req struct {
		ID       string `json:"id"`
		Host     string `json:"host" binding:"required"`
		Port     int    `json:"port"`
		Username string `json:"username"`
		AuthType string `json:"authType"`
		Password string `json:"password"`
		SSHKeyID string `json:"sshKeyId"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if req.Port <= 0 {
		req.Port = 22
	}
	if strings.TrimSpace(req.Username) == "" {
		req.Username = "root"
	}
	if err := validateHostInput(reqLang(c), req.Host, req.Username, req.Port); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if req.AuthType == "" {
		if req.SSHKeyID != "" {
			req.AuthType = "key"
		} else {
			req.AuthType = "password"
		}
	}

	var pwEnc string
	var existingFP string
	if req.Password != "" {
		var err error
		pwEnc, err = s.vault.Encrypt(req.Password)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
	} else if req.ID != "" {
		if existing, err := s.store.GetHost(req.ID); err == nil {
			pwEnc = existing.PasswordEnc
			if existing.Host == strings.TrimSpace(req.Host) && existing.Port == req.Port {
				existingFP = existing.HostKeyFingerprint
			}
		}
	}

	probe := &model.Host{
		Host:               strings.TrimSpace(req.Host),
		Port:               req.Port,
		Username:           strings.TrimSpace(req.Username),
		AuthType:           req.AuthType,
		PasswordEnc:        pwEnc,
		SSHKeyID:           req.SSHKeyID,
		HostKeyFingerprint: existingFP,
	}
	res := s.sshMgr.TestAdHocConnection(c.Request.Context(), probe)
	c.JSON(http.StatusOK, res)
}

func (s *Server) handleTrustHostKey(c *gin.Context) {
	id := c.Param("id")
	if err := s.store.UpdateHostFingerprint(id, ""); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	s.sshMgr.Invalidate(id)
	s.recordAudit(c, "host.trust_hostkey", "host", id, nil, "success")
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (s *Server) handleListServices(c *gin.Context) {
	h, err := s.store.GetHost(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": tr(c, "host.not_found")})
		return
	}
	svcs, err := s.sshMgr.ListSystemdServices(c.Request.Context(), h)
	if err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, svcs)
}

func (s *Server) handleControlService(c *gin.Context) {
	h, err := s.store.GetHost(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": tr(c, "host.not_found")})
		return
	}
	svcName := c.Param("name")
	action := c.Param("action")
	out, err := s.sshMgr.ControlSystemdService(c.Request.Context(), h, svcName, action)
	status := "success"
	if err != nil {
		status = "failed"
	}
	s.recordAudit(c, "service."+action, "host", fmt.Sprintf("%s:%s", h.Name, svcName), gin.H{"output": out}, status)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error(), "output": out})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "output": out})
}

// ---- SSH Keys & Cluster Mesh ----

func (s *Server) handleListSSHKeys(c *gin.Context) {
	keys, err := s.store.ListSSHKeys()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, keys)
}

func (s *Server) handleGenerateSSHKey(c *gin.Context) {
	var req struct {
		Name    string `json:"name" binding:"required"`
		KeyType string `json:"keyType"` // ed25519, rsa
		Comment string `json:"comment"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	comment := strings.TrimSpace(req.Comment)
	if comment == "" {
		comment = strings.TrimSpace(req.Name) + "@webops"
	}
	kp, err := crypto.GenerateSSHKeyPair(req.KeyType, comment)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	privEnc, err := s.vault.Encrypt(kp.PrivateKey)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	key := &model.SSHKey{
		ID:            uuid.NewString(),
		Name:          strings.TrimSpace(req.Name),
		KeyType:       kp.KeyType,
		PublicKey:     kp.PublicKey,
		PrivateKeyEnc: privEnc,
		Fingerprint:   kp.Fingerprint,
		CreatedAt:     time.Now().UTC(),
	}
	if err := s.store.CreateSSHKey(key); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	s.recordAudit(c, "sshkey.generate", "ssh_key", key.Name, gin.H{"type": key.KeyType, "fingerprint": key.Fingerprint}, "success")
	c.JSON(http.StatusCreated, key)
}

func (s *Server) handleImportSSHKey(c *gin.Context) {
	var req struct {
		Name       string `json:"name" binding:"required"`
		PrivateKey string `json:"privateKey" binding:"required"`
		Passphrase string `json:"passphrase"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	keyType, pubKey, fp, err := crypto.ParsePrivateKeyInfo(req.PrivateKey, req.Passphrase)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	privEnc, err := s.vault.Encrypt(req.PrivateKey)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	passEnc, err := s.vault.Encrypt(req.Passphrase)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	key := &model.SSHKey{
		ID:            uuid.NewString(),
		Name:          strings.TrimSpace(req.Name),
		KeyType:       keyType,
		PublicKey:     pubKey,
		PrivateKeyEnc: privEnc,
		PassphraseEnc: passEnc,
		HasPassphrase: passEnc != "",
		Fingerprint:   fp,
		CreatedAt:     time.Now().UTC(),
	}
	if err := s.store.CreateSSHKey(key); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	s.recordAudit(c, "sshkey.import", "ssh_key", key.Name, gin.H{"type": key.KeyType, "fingerprint": key.Fingerprint}, "success")
	c.JSON(http.StatusCreated, key)
}

func (s *Server) handleDeleteSSHKey(c *gin.Context) {
	id := c.Param("id")
	if err := s.store.DeleteSSHKey(id); err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	s.recordAudit(c, "sshkey.delete", "ssh_key", id, nil, "success")
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (s *Server) handleDistributeSSHKey(c *gin.Context) {
	key, err := s.store.GetSSHKey(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": tr(c, "sshkey.not_found")})
		return
	}
	var req struct {
		HostIDs        []string `json:"hostIds" binding:"required"`
		SwitchHostAuth bool     `json:"switchHostAuth"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	hosts, err := s.store.GetHostsByIDs(req.HostIDs)
	if err != nil || len(hosts) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": tr(c, "host.no_valid_selected")})
		return
	}
	results := s.sshMgr.DistributePublicKey(c.Request.Context(), key, hosts, req.SwitchHostAuth)
	s.recordAudit(c, "sshkey.distribute", "ssh_key", fmt.Sprintf("%s -> %d hosts", key.Name, len(hosts)), gin.H{"switchAuth": req.SwitchHostAuth}, "success")
	c.JSON(http.StatusOK, gin.H{"results": results})
}

func (s *Server) handleClusterMesh(c *gin.Context) {
	var req struct {
		HostIDs        []string `json:"hostIds" binding:"required"`
		SyncEtcHosts   bool     `json:"syncEtcHosts"`
		ConfigureSSH   bool     `json:"configureSsh"`
		VerifyPairwise bool     `json:"verifyPairwise"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	hosts, err := s.store.GetHostsByIDs(req.HostIDs)
	if err != nil || len(hosts) < 2 {
		c.JSON(http.StatusBadRequest, gin.H{"error": tr(c, "sshkey.mesh_min_hosts")})
		return
	}
	res, err := s.sshMgr.SetupClusterMesh(c.Request.Context(), hosts, sshmgr.ClusterMeshOptions{
		SyncEtcHosts:   req.SyncEtcHosts,
		ConfigureSSH:   req.ConfigureSSH,
		VerifyPairwise: req.VerifyPairwise,
	})
	if err != nil {
		s.recordAudit(c, "sshkey.cluster_mesh", "cluster", fmt.Sprintf("%d hosts", len(hosts)), gin.H{"error": err.Error()}, "failed")
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	s.recordAudit(c, "sshkey.cluster_mesh", "cluster", fmt.Sprintf("%d hosts mesh", len(hosts)), gin.H{"fingerprint": res.KeyFingerprint}, "success")
	c.JSON(http.StatusOK, res)
}
