package middleware

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"webops/internal/model"
)

const DiscoveryConfigSettingKey = "mw_discovery_config"

// DefaultDiscoveryConfig returns the transparent, customizable default discovery rules.
func DefaultDiscoveryConfig() model.MWDiscoveryConfig {
	return model.MWDiscoveryConfig{
		ScanHost:       true,
		ScanContainers: true,
		MaxContainers:  40,
		Rules: []model.MWDiscoveryRule{
			{
				Engine:      "mysql",
				Category:    "database",
				Enabled:     true,
				MatchMode:   "any",
				Binaries:    []string{"mysql", "mariadb"},
				SearchDirs:  []string{"/usr/local/mysql/bin", "/opt/mysql/bin"},
				Keywords:    []string{"mysql", "mariadb", "percona"},
				Ports:       []int{3306, 3307},
				DefaultPort: 3306,
			},
			{
				Engine:      "starrocks",
				Category:    "database",
				Enabled:     true,
				MatchMode:   "any",
				Binaries:    []string{"mysql"},
				SearchDirs:  []string{"/usr/local/mysql/bin"},
				Keywords:    []string{"starrocks", "doris"},
				Ports:       []int{9030},
				DefaultPort: 9030,
			},
			{
				Engine:      "postgres",
				Category:    "database",
				Enabled:     true,
				MatchMode:   "any",
				Binaries:    []string{"psql"},
				SearchDirs:  []string{"/usr/lib/postgresql/*/bin", "/usr/pgsql-*/bin"},
				Keywords:    []string{"postgres", "postgresql", "timescale", "postgis"},
				Ports:       []int{5432, 5433},
				DefaultPort: 5432,
			},
			{
				Engine:      "sqlite",
				Category:    "database",
				Enabled:     true,
				MatchMode:   "cli",
				Binaries:    []string{"sqlite3"},
				SearchDirs:  []string{},
				Keywords:    []string{"sqlite"},
				Ports:       []int{},
				DefaultPort: 0,
			},
			{
				Engine:      "clickhouse",
				Category:    "database",
				Enabled:     true,
				MatchMode:   "any",
				Binaries:    []string{"clickhouse-client"},
				SearchDirs:  []string{"/opt/clickhouse/bin"},
				Keywords:    []string{"clickhouse"},
				Ports:       []int{9000, 8123, 8443},
				DefaultPort: 9000,
			},
			{
				Engine:      "redis",
				Category:    "redis",
				Enabled:     true,
				MatchMode:   "any",
				Binaries:    []string{"redis-cli", "valkey-cli"},
				SearchDirs:  []string{"/usr/local/redis/bin"},
				Keywords:    []string{"redis", "valkey", "keydb"},
				Ports:       []int{6379, 6380},
				DefaultPort: 6379,
			},
			{
				Engine:      "kafka",
				Category:    "kafka",
				Enabled:     true,
				MatchMode:   "any",
				Binaries:    []string{"kafka-topics.sh", "kafka-topics"},
				SearchDirs:  []string{"/opt/kafka/bin", "/opt/kafka*/bin", "/opt/bitnami/kafka/bin", "/usr/local/kafka/bin", "/usr/local/kafka*/bin", "/app/kafka/bin"},
				Keywords:    []string{"kafka", "confluent", "redpanda"},
				Ports:       []int{9092, 9093, 29092},
				DefaultPort: 9092,
			},
		},
	}
}

// NormalizeDiscoveryConfig validates and fills safe defaults for a user-supplied discovery config.
func NormalizeDiscoveryConfig(cfg model.MWDiscoveryConfig) (model.MWDiscoveryConfig, error) {
	if cfg.MaxContainers <= 0 {
		cfg.MaxContainers = 40
	}
	if cfg.MaxContainers > 200 {
		cfg.MaxContainers = 200
	}
	if len(cfg.Rules) == 0 {
		return DefaultDiscoveryConfig(), nil
	}
	validEngines := map[string]bool{
		"mysql": true, "starrocks": true, "postgres": true,
		"sqlite": true, "clickhouse": true, "redis": true, "kafka": true,
	}
	validModes := map[string]bool{"any": true, "cli": true, "keyword": true, "port": true}
	for i := range cfg.Rules {
		r := &cfg.Rules[i]
		r.Engine = strings.ToLower(strings.TrimSpace(r.Engine))
		if !validEngines[r.Engine] {
			return cfg, fmt.Errorf("unsupported engine in discovery rule: %q", r.Engine)
		}
		if r.Category == "" {
			switch r.Engine {
			case "redis":
				r.Category = "redis"
			case "kafka":
				r.Category = "kafka"
			default:
				r.Category = "database"
			}
		}
		if !validModes[r.MatchMode] {
			r.MatchMode = "any"
		}
		var cleanBins []string
		for _, b := range r.Binaries {
			b = strings.TrimSpace(b)
			if b == "" {
				continue
			}
			if err := ValidateDiscoveryBinaryName(r.Engine, b); err != nil {
				return cfg, fmt.Errorf("invalid binary %q in rule %s: %w", b, r.Engine, err)
			}
			cleanBins = append(cleanBins, b)
		}
		r.Binaries = cleanBins

		var cleanDirs []string
		for _, d := range r.SearchDirs {
			d = strings.TrimSpace(d)
			if d == "" {
				continue
			}
			if err := ValidateDiscoverySearchDir(d); err != nil {
				return cfg, fmt.Errorf("invalid search dir %q in rule %s: %w", d, r.Engine, err)
			}
			cleanDirs = append(cleanDirs, d)
		}
		r.SearchDirs = cleanDirs

		var cleanKw []string
		for _, kw := range r.Keywords {
			kw = strings.ToLower(strings.TrimSpace(kw))
			if kw == "" {
				continue
			}
			if strings.ContainsAny(kw, "\r\n\x00;`$|&<>()\\\"' \t") {
				return cfg, fmt.Errorf("invalid keyword %q in rule %s", kw, r.Engine)
			}
			cleanKw = append(cleanKw, kw)
		}
		r.Keywords = cleanKw

		var cleanPorts []int
		for _, p := range r.Ports {
			if p > 0 && p <= 65535 {
				cleanPorts = append(cleanPorts, p)
			}
		}
		r.Ports = cleanPorts
	}
	return cfg, nil
}

// GetDiscoveryConfig loads saved discovery rules from SQLite settings or returns defaults.
func (m *Manager) GetDiscoveryConfig() model.MWDiscoveryConfig {
	raw := m.store.GetSetting(DiscoveryConfigSettingKey, "")
	if strings.TrimSpace(raw) == "" {
		return DefaultDiscoveryConfig()
	}
	var cfg model.MWDiscoveryConfig
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil || len(cfg.Rules) == 0 {
		return DefaultDiscoveryConfig()
	}
	norm, err := NormalizeDiscoveryConfig(cfg)
	if err != nil {
		return DefaultDiscoveryConfig()
	}
	return norm
}

// SaveDiscoveryConfig validates and persists discovery rules into SQLite settings.
func (m *Manager) SaveDiscoveryConfig(cfg model.MWDiscoveryConfig) (model.MWDiscoveryConfig, error) {
	norm, err := NormalizeDiscoveryConfig(cfg)
	if err != nil {
		return norm, err
	}
	b, err := json.Marshal(norm)
	if err != nil {
		return norm, err
	}
	if err := m.store.SetSetting(DiscoveryConfigSettingKey, string(b)); err != nil {
		return norm, err
	}
	return norm, nil
}

// buildDiscoveryScript dynamically builds a safe, rule-driven POSIX probe script from MWDiscoveryConfig.
func buildDiscoveryScript(cfg model.MWDiscoveryConfig) string {
	var sb strings.Builder
	sb.WriteString("echo \"===PORTS===\"\n")
	if cfg.ScanHost {
		sb.WriteString("(ss -tln 2>/dev/null || netstat -tln 2>/dev/null) | awk '{print $4}' | sed -n 's/.*:\\([0-9][0-9]*\\)$/\\1/p' | sort -nu\n")
	}

	sb.WriteString("echo \"===HOST_CLI===\"\n")
	if cfg.ScanHost {
		sb.WriteString(`
emit_host_rule() {
  eng="$1"
  is_kafka="$2"
  bins="$3"
  extra_dirs="$4"
  seen=""
  kcat_p=$(command -v kcat 2>/dev/null || command -v kafkacat 2>/dev/null || true)
  for name in $bins; do
    p=$(command -v "$name" 2>/dev/null || true)
    if [ -n "$p" ] && [ -x "$p" ]; then
      target="$p"
      if [ "$is_kafka" = "1" ]; then target=$(dirname "$p"); fi
      case "$seen" in *"|$target|"*) ;; *)
        seen="$seen|$target|"
        ver=""
        if [ "$is_kafka" != "1" ]; then
          ver=$("$p" --version 2>&1 | head -n 1 | tr '\t\r\n' '   ')
        fi
        printf 'HOST\t%s\t%s\t%s\t%s\n' "$eng" "$target" "$ver" "$kcat_p"
      ;; esac
    fi
    for dir in /usr/bin /usr/local/bin /opt/homebrew/bin $extra_dirs; do
      cand="$dir/$name"
      if [ -x "$cand" ] && [ ! -d "$cand" ]; then
        target="$cand"
        if [ "$is_kafka" = "1" ]; then target=$(dirname "$cand"); fi
        case "$seen" in *"|$target|"*) ;; *)
          seen="$seen|$target|"
          ver=""
          if [ "$is_kafka" != "1" ]; then
            ver=$("$cand" --version 2>&1 | head -n 1 | tr '\t\r\n' '   ')
          fi
          printf 'HOST\t%s\t%s\t%s\t%s\n' "$eng" "$target" "$ver" "$kcat_p"
        ;; esac
      fi
    done
  done
  if [ "$is_kafka" = "1" ] && [ -n "$kcat_p" ] && [ -z "$seen" ]; then
    printf 'HOST\t%s\t%s\t%s\t%s\n' "$eng" "" "" "$kcat_p"
  fi
}
`)
		for _, r := range cfg.Rules {
			if !r.Enabled || len(r.Binaries) == 0 {
				continue
			}
			// For host scan, if matchMode is strictly "keyword", host binaries are still useful when ScanHost is on,
			// so probe all enabled rules' binaries cleanly.
			isKafka := "0"
			if r.Engine == "kafka" {
				isKafka = "1"
			}
			binsStr := strings.Join(r.Binaries, " ")
			dirsStr := strings.Join(r.SearchDirs, " ")
			sb.WriteString(fmt.Sprintf("emit_host_rule %s %s %s %s\n",
				ShellQuote(r.Engine), ShellQuote(isKafka), ShellQuote(binsStr), ShellQuote(dirsStr)))
		}
	}

	sb.WriteString("echo \"===CONTAINERS===\"\n")
	if cfg.ScanContainers {
		// Build inner container CLI check snippet dynamically from enabled rules
		var innerProbe strings.Builder
		innerProbe.WriteString(`kcatp=$(command -v kcat 2>/dev/null || command -v kafkacat 2>/dev/null || true); `)
		for _, r := range cfg.Rules {
			if !r.Enabled || len(r.Binaries) == 0 {
				continue
			}
			if r.Engine == "kafka" {
				dirs := append([]string{"/opt/kafka/bin", "/opt/bitnami/kafka/bin", "/usr/bin", "/bin"}, r.SearchDirs...)
				bins := strings.Join(r.Binaries, " ")
				innerProbe.WriteString(fmt.Sprintf(
					`for _kb in %s; do _p=$(command -v "$_kb" 2>/dev/null || true); if [ -n "$_p" ]; then printf "kafka|%%s|%%s\n" "$(dirname "$_p")" "$kcatp"; break; fi; for _kd in %s; do if [ -x "$_kd/$_kb" ]; then printf "kafka|%%s|%%s\n" "$_kd" "$kcatp"; break 2; fi; done; done; `,
					bins, strings.Join(dirs, " "),
				))
			} else {
				bins := strings.Join(r.Binaries, " ")
				extraDirs := strings.Join(r.SearchDirs, " ")
				innerProbe.WriteString(fmt.Sprintf(
					`for _b in %s; do _p=$(command -v "$_b" 2>/dev/null || true); if [ -n "$_p" ]; then printf "%s|%%s|\n" "$_p"; break; fi; for _d in %s; do if [ -x "$_d/$_b" ]; then printf "%s|%%s|\n" "$_d/$_b"; break 2; fi; done; done; `,
					bins, r.Engine, extraDirs, r.Engine,
				))
			}
		}

		// Determine if we need to exec into all containers or can pre-filter by keywords/ports
		needExecAll := false
		var filterKeywords []string
		var filterPorts []string
		for _, r := range cfg.Rules {
			if !r.Enabled {
				continue
			}
			if r.MatchMode == "any" || r.MatchMode == "cli" {
				needExecAll = true
			}
			filterKeywords = append(filterKeywords, r.Keywords...)
			for _, p := range r.Ports {
				filterPorts = append(filterPorts, strconv.Itoa(p))
			}
		}

		maxC := cfg.MaxContainers
		if maxC <= 0 {
			maxC = 40
		}
		sb.WriteString(fmt.Sprintf(`
for rt in docker podman; do
  if command -v "$rt" >/dev/null 2>&1; then
    if "$rt" info >/dev/null 2>&1; then
      printf 'RT_OK\t%%s\n' "$rt"
      "$rt" ps --format '{{.Names}}\t{{.Image}}\t{{.Ports}}' 2>/dev/null | head -n %d | while IFS=$(printf '\t') read -r cname cimg cports; do
        [ -z "$cname" ] && continue
        printf 'CTR_META\t%%s\t%%s\t%%s\t%%s\n' "$rt" "$cname" "$cimg" "$cports"
        should_probe=%d
        if [ "$should_probe" = "0" ]; then
          low=$(printf '%%s %%s' "$cname" "$cimg" | tr 'A-Z' 'a-z')
          for kw in %s; do
            case "$low" in *"$kw"*) should_probe=1; break ;; esac
          done
        fi
        if [ "$should_probe" = "0" ]; then
          for pt in %s; do
            case "$cports" in *":$pt->"*|*"->$pt/"*|*"$pt/"*) should_probe=1; break ;; esac
          done
        fi
        if [ "$should_probe" = "1" ]; then
          found=$("$rt" exec "$cname" sh -c %s 2>/dev/null || true)
          if [ -n "$found" ]; then
            printf '%%s\n' "$found" | while IFS='|' read -r eng binpath kcatp; do
              [ -z "$eng" ] && continue
              printf 'CTR_CLI\t%%s\t%%s\t%%s\t%%s\t%%s\n' "$rt" "$cname" "$eng" "$binpath" "$kcatp"
            done
          fi
        fi
      done
    fi
  fi
done
`, maxC, boolToInt(needExecAll), ShellQuote(strings.Join(filterKeywords, " ")), ShellQuote(strings.Join(filterPorts, " ")), ShellQuote(innerProbe.String())))
	}

	return sb.String()
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// DiscoverHostCLIs scans a managed host (or local machine if hostID == "local") using persisted discovery rules.
func (m *Manager) DiscoverHostCLIs(ctx context.Context, hostID string) (*model.MWDiscoveryResult, error) {
	cfg := m.GetDiscoveryConfig()
	return m.DiscoverHostCLIsWithConfig(ctx, hostID, cfg)
}

// DiscoverHostCLIsWithConfig runs discovery using an explicit MWDiscoveryConfig.
func (m *Manager) DiscoverHostCLIsWithConfig(ctx context.Context, hostID string, cfg model.MWDiscoveryConfig) (*model.MWDiscoveryResult, error) {
	conn := &model.MiddlewareConnection{
		HostID:   hostID,
		ExecMode: "host",
	}
	hostName := "Local"
	if hostID == "" || hostID == "local" {
		conn.ExecMode = "local"
		conn.HostID = ""
	} else {
		h, err := m.store.GetHost(hostID)
		if err != nil {
			return nil, fmt.Errorf("load host: %w", err)
		}
		hostName = h.Name
	}

	script := buildDiscoveryScript(cfg)
	res, err := m.Exec(ctx, conn, script, "", 30*time.Second)
	if err != nil && strings.TrimSpace(res.Stdout) == "" {
		return nil, fmt.Errorf("discover CLIs failed: %v (%s)", err, strings.TrimSpace(res.Stderr))
	}

	return ParseDiscoveryOutputWithConfig(hostID, hostName, conn.ExecMode, res.Stdout, cfg), nil
}

var (
	rePublishedPort = regexp.MustCompile(`^(?:(\[[^\]]+\]|[^:]+):)?(\d+)(?:-\d+)?->(\d+)(?:-\d+)?/(tcp|udp)$`)
	reExposedPort   = regexp.MustCompile(`^(\d+)(?:-\d+)?/(tcp|udp)$`)
)

// ParseDockerPorts parses Docker/Podman `{{.Ports}}` strings into structured external->internal port mappings.
func ParseDockerPorts(raw string) []model.MWContainerPort {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	type key struct {
		hostPort      int
		containerPort int
		proto         string
	}
	byKey := make(map[key]model.MWContainerPort)
	var order []key

	for _, seg := range strings.Split(raw, ",") {
		part := strings.TrimSpace(seg)
		if part == "" {
			continue
		}
		if m := rePublishedPort.FindStringSubmatch(part); len(m) == 5 {
			hip := strings.Trim(m[1], "[]")
			hp, _ := strconv.Atoi(m[2])
			cp, _ := strconv.Atoi(m[3])
			proto := m[4]
			k := key{hostPort: hp, containerPort: cp, proto: proto}
			if existing, ok := byKey[k]; ok {
				// Prefer IPv4 bind address over IPv6 "::" when deduplicating 0.0.0.0 & :::
				if existing.HostIP == "::" && hip != "::" {
					existing.HostIP = hip
					byKey[k] = existing
				}
				continue
			}
			byKey[k] = model.MWContainerPort{
				HostIP:        hip,
				HostPort:      hp,
				ContainerPort: cp,
				Protocol:      proto,
			}
			order = append(order, k)
		} else if m := reExposedPort.FindStringSubmatch(part); len(m) == 3 {
			cp, _ := strconv.Atoi(m[1])
			proto := m[2]
			k := key{hostPort: 0, containerPort: cp, proto: proto}
			if _, ok := byKey[k]; ok {
				continue
			}
			byKey[k] = model.MWContainerPort{
				ContainerPort: cp,
				Protocol:      proto,
			}
			order = append(order, k)
		}
	}

	// If a containerPort already has a published mapping, drop duplicate unpublished-only entry for the same containerPort
	publishedContainerPorts := make(map[int]bool)
	for k := range byKey {
		if k.hostPort > 0 {
			publishedContainerPorts[k.containerPort] = true
		}
	}
	out := make([]model.MWContainerPort, 0, len(order))
	for _, k := range order {
		if k.hostPort == 0 && publishedContainerPorts[k.containerPort] {
			continue
		}
		out = append(out, byKey[k])
	}
	sort.Slice(out, func(i, j int) bool {
		if (out[i].HostPort > 0) != (out[j].HostPort > 0) {
			return out[i].HostPort > 0
		}
		if out[i].ContainerPort != out[j].ContainerPort {
			return out[i].ContainerPort < out[j].ContainerPort
		}
		return out[i].HostPort < out[j].HostPort
	})
	return out
}

// ParseDiscoveryOutput parses discovery output using default rules (kept for compatibility).
func ParseDiscoveryOutput(hostID, hostName, execMode, output string) *model.MWDiscoveryResult {
	return ParseDiscoveryOutputWithConfig(hostID, hostName, execMode, output, DefaultDiscoveryConfig())
}

type rawContainerInfo struct {
	runtime string
	name    string
	image   string
	ports   []model.MWContainerPort
	clis    map[string]struct {
		path     string
		kcatPath string
	}
}

type rawHostCLI struct {
	engine   string
	path     string
	version  string
	kcatPath string
}

// ParseDiscoveryOutputWithConfig evaluates raw probe output transparently against every enabled rule.
func ParseDiscoveryOutputWithConfig(hostID, hostName, execMode, output string, cfg model.MWDiscoveryConfig) *model.MWDiscoveryResult {
	out := &model.MWDiscoveryResult{
		HostID:         hostID,
		HostName:       hostName,
		ExecMode:       execMode,
		ListeningPorts: []int{},
		Items:          []model.MWDiscoveredCLI{},
	}

	// Build set of all interesting ports across enabled rules
	rulePortsAll := make(map[int]bool)
	for _, r := range cfg.Rules {
		if !r.Enabled {
			continue
		}
		for _, p := range r.Ports {
			rulePortsAll[p] = true
		}
	}

	portSet := make(map[int]bool)
	var hostCLIs []rawHostCLI
	containers := make(map[string]*rawContainerInfo)
	var containerOrder []string

	section := ""
	for _, rawLine := range strings.Split(output, "\n") {
		line := strings.TrimRight(rawLine, "\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		switch trimmed {
		case "===PORTS===":
			section = "ports"
			continue
		case "===HOST_CLI===":
			section = "host"
			continue
		case "===CONTAINERS===":
			section = "containers"
			continue
		}

		switch section {
		case "ports":
			if p, err := strconv.Atoi(trimmed); err == nil && p > 0 {
				if !portSet[p] {
					portSet[p] = true
					if rulePortsAll[p] {
						out.ListeningPorts = append(out.ListeningPorts, p)
					}
				}
			}
		case "host":
			parts := strings.Split(line, "\t")
			if len(parts) >= 3 && parts[0] == "HOST" {
				hc := rawHostCLI{
					engine: strings.TrimSpace(parts[1]),
					path:   strings.TrimSpace(parts[2]),
				}
				if len(parts) >= 4 {
					hc.version = strings.TrimSpace(parts[3])
				}
				if len(parts) >= 5 {
					hc.kcatPath = strings.TrimSpace(parts[4])
				}
				hostCLIs = append(hostCLIs, hc)
			}
		case "containers":
			parts := strings.Split(line, "\t")
			if len(parts) >= 2 && parts[0] == "RT_OK" {
				if parts[1] == "docker" {
					out.DockerAvailable = true
				} else if parts[1] == "podman" {
					out.PodmanAvailable = true
				}
			} else if len(parts) >= 4 && parts[0] == "CTR_META" {
				rt, cname, cimg := parts[1], parts[2], parts[3]
				cportsRaw := ""
				if len(parts) >= 5 {
					cportsRaw = parts[4]
				}
				ck := rt + "|" + cname
				if _, exists := containers[ck]; !exists {
					containers[ck] = &rawContainerInfo{
						runtime: rt,
						name:    cname,
						image:   cimg,
						ports:   ParseDockerPorts(cportsRaw),
						clis: make(map[string]struct {
							path     string
							kcatPath string
						}),
					}
					containerOrder = append(containerOrder, ck)
				}
			} else if len(parts) >= 5 && parts[0] == "CTR_CLI" {
				rt, cname, eng, binPath := parts[1], parts[2], parts[3], parts[4]
				kcat := ""
				if len(parts) >= 6 {
					kcat = strings.TrimSpace(parts[5])
				}
				ck := rt + "|" + cname
				if ctr, ok := containers[ck]; ok {
					ctr.clis[eng] = struct {
						path     string
						kcatPath string
					}{path: binPath, kcatPath: kcat}
				}
			}
		}
	}

	seenItem := make(map[string]bool)

	// Evaluate host rules
	if cfg.ScanHost {
		for _, rule := range cfg.Rules {
			if !rule.Enabled {
				continue
			}
			var matchedPorts []int
			for _, rp := range rule.Ports {
				if portSet[rp] {
					matchedPorts = append(matchedPorts, rp)
				}
			}
			var matchingBins []rawHostCLI
			for _, hc := range hostCLIs {
				if hc.engine == rule.Engine {
					matchingBins = append(matchingBins, hc)
				}
			}

			// Avoid duplicating mysql binary as starrocks on host unless starrocks port is listening
			if rule.Engine == "starrocks" && len(matchedPorts) == 0 && rule.MatchMode != "cli" {
				continue
			}

			if rule.MatchMode == "port" {
				if len(matchedPorts) == 0 {
					continue
				}
				portHint := matchedPorts[0]
				if len(matchingBins) > 0 {
					for _, hc := range matchingBins {
						key := execMode + "|" + rule.Engine + "|" + hc.path
						if seenItem[key] {
							continue
						}
						seenItem[key] = true
						reasons := []string{fmt.Sprintf("port:%d", portHint)}
						if hc.path != "" {
							reasons = append(reasons, "cli:"+hc.path)
						}
						out.Items = append(out.Items, model.MWDiscoveredCLI{
							Engine:    rule.Engine,
							Category:  rule.Category,
							ExecMode:  execMode,
							Path:      hc.path,
							Version:   hc.version,
							PortHint:  portHint,
							KcatPath:  hc.kcatPath,
							MatchedBy: reasons,
						})
					}
				} else {
					// Port is listening even if CLI binary wasn't found in default PATH
					key := execMode + "|" + rule.Engine + "|port-only"
					if !seenItem[key] {
						seenItem[key] = true
						out.Items = append(out.Items, model.MWDiscoveredCLI{
							Engine:    rule.Engine,
							Category:  rule.Category,
							ExecMode:  execMode,
							Path:      "",
							PortHint:  portHint,
							MatchedBy: []string{fmt.Sprintf("port:%d", portHint)},
						})
					}
				}
				continue
			}

			// any / cli / keyword on host: emit discovered binaries (and listening port if matched in `any`)
			portHint := rule.DefaultPort
			if len(matchedPorts) > 0 {
				portHint = matchedPorts[0]
			}
			for _, hc := range matchingBins {
				key := execMode + "|" + rule.Engine + "|" + hc.path + "|" + hc.kcatPath
				if seenItem[key] {
					continue
				}
				seenItem[key] = true
				var reasons []string
				if hc.path != "" {
					reasons = append(reasons, "cli:"+hc.path)
				} else if hc.kcatPath != "" {
					reasons = append(reasons, "cli:"+hc.kcatPath)
				}
				for _, mp := range matchedPorts {
					reasons = append(reasons, fmt.Sprintf("port:%d", mp))
				}
				out.Items = append(out.Items, model.MWDiscoveredCLI{
					Engine:    rule.Engine,
					Category:  rule.Category,
					ExecMode:  execMode,
					Path:      hc.path,
					Version:   hc.version,
					PortHint:  portHint,
					KcatPath:  hc.kcatPath,
					MatchedBy: reasons,
				})
			}
		}
	}

	// Evaluate container rules
	if cfg.ScanContainers {
		for _, ck := range containerOrder {
			ctr := containers[ck]
			lowNameImg := strings.ToLower(ctr.name + " " + ctr.image)

			for _, rule := range cfg.Rules {
				if !rule.Enabled {
					continue
				}
				cliInfo, hasCLI := ctr.clis[rule.Engine]

				// Keyword match against container name or image
				var matchedKw string
				for _, kw := range rule.Keywords {
					if kw != "" && strings.Contains(lowNameImg, kw) {
						matchedKw = kw
						break
					}
				}

				// Port match against container internal OR external published ports
				var matchedPortLabel string
				matchedInternalPort := 0
				rulePortMap := make(map[int]bool, len(rule.Ports))
				for _, p := range rule.Ports {
					rulePortMap[p] = true
				}
				for _, cp := range ctr.ports {
					if rulePortMap[cp.ContainerPort] || (cp.HostPort > 0 && rulePortMap[cp.HostPort]) {
						matchedInternalPort = cp.ContainerPort
						if cp.HostPort > 0 {
							matchedPortLabel = fmt.Sprintf("port:%d->%d", cp.HostPort, cp.ContainerPort)
						} else {
							matchedPortLabel = fmt.Sprintf("port:%d", cp.ContainerPort)
						}
						break
					}
				}

				// StarRocks shares `mysql` binary; avoid false-positive tagging normal MySQL containers as StarRocks
				effectiveCLI := hasCLI
				if rule.Engine == "starrocks" && matchedKw == "" && matchedPortLabel == "" && rule.MatchMode != "cli" {
					effectiveCLI = false
				}

				matched := false
				switch rule.MatchMode {
				case "cli":
					matched = effectiveCLI
				case "keyword":
					matched = matchedKw != ""
				case "port":
					matched = matchedPortLabel != ""
				default: // "any"
					matched = effectiveCLI || matchedKw != "" || matchedPortLabel != ""
				}
				if !matched {
					continue
				}

				// Skip duplicating a StarRocks container as plain mysql when StarRocks keyword explicitly matched
				if rule.Engine == "mysql" && strings.Contains(lowNameImg, "starrocks") {
					continue
				}

				var reasons []string
				if matchedKw != "" {
					reasons = append(reasons, "keyword:"+matchedKw)
				}
				if matchedPortLabel != "" {
					reasons = append(reasons, matchedPortLabel)
				}
				if hasCLI && cliInfo.path != "" {
					reasons = append(reasons, "cli:"+cliInfo.path)
				}

				portHint := matchedInternalPort
				if portHint == 0 && len(ctr.ports) > 0 {
					portHint = ctr.ports[0].ContainerPort
				}
				if portHint == 0 {
					portHint = rule.DefaultPort
				}

				itemKey := ctr.runtime + "|" + ctr.name + "|" + rule.Engine + "|" + cliInfo.path
				if seenItem[itemKey] {
					continue
				}
				seenItem[itemKey] = true

				out.Items = append(out.Items, model.MWDiscoveredCLI{
					Engine:         rule.Engine,
					Category:       rule.Category,
					ExecMode:       ctr.runtime,
					ContainerName:  ctr.name,
					ContainerImage: ctr.image,
					ContainerPorts: ctr.ports,
					Path:           cliInfo.path,
					PortHint:       portHint,
					KcatPath:       cliInfo.kcatPath,
					MatchedBy:      reasons,
				})
			}
		}
	}

	sort.Ints(out.ListeningPorts)
	return out
}
