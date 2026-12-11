package middleware

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"webops/internal/model"
)

func kafkaBootstrap(conn *model.MiddlewareConnection) string {
	h := strings.TrimSpace(conn.TargetHost)
	if h == "" {
		h = "127.0.0.1"
	}
	if strings.Contains(h, ":") {
		return h
	}
	port := conn.TargetPort
	if port <= 0 {
		port = 9092
	}
	return fmt.Sprintf("%s:%d", h, port)
}

func hasKafkaClientConfig(opts ConnOptions, pw, extraSecret string) bool {
	if opts.KafkaSecurityProtocol != "" && opts.KafkaSecurityProtocol != "PLAINTEXT" {
		return true
	}
	if opts.KafkaSASLMechanism != "" || strings.TrimSpace(opts.KafkaExtraProperties) != "" || pw != "" || strings.TrimSpace(extraSecret) != "" {
		return true
	}
	return false
}

func buildKafkaPropertiesContent(conn *model.MiddlewareConnection, opts ConnOptions, pw, extraSecret string) string {
	var lines []string
	proto := opts.KafkaSecurityProtocol
	if proto == "" && (conn.Username != "" || pw != "") {
		proto = "SASL_PLAINTEXT"
	}
	if proto != "" {
		lines = append(lines, "security.protocol="+proto)
	}
	mech := opts.KafkaSASLMechanism
	if mech == "" && strings.Contains(proto, "SASL") {
		mech = "PLAIN"
	}
	if mech != "" {
		lines = append(lines, "sasl.mechanism="+mech)
	}
	if strings.Contains(proto, "SASL") && conn.Username != "" {
		var loginModule string
		if strings.HasPrefix(strings.ToUpper(mech), "SCRAM") {
			loginModule = "org.apache.kafka.common.security.scram.ScramLoginModule"
		} else {
			loginModule = "org.apache.kafka.common.security.plain.PlainLoginModule"
		}
		u := escapeJAASString(conn.Username)
		p := escapeJAASString(pw)
		lines = append(lines, fmt.Sprintf(`sasl.jaas.config=%s required username="%s" password="%s";`, loginModule, u, p))
	}
	if strings.TrimSpace(opts.KafkaExtraProperties) != "" {
		lines = append(lines, strings.TrimSpace(opts.KafkaExtraProperties))
	}
	if strings.TrimSpace(extraSecret) != "" {
		lines = append(lines, strings.TrimSpace(extraSecret))
	}
	return strings.Join(lines, "\n") + "\n"
}

// buildKafkaPreamble sets up ktool() helper (supporting both *.sh and non-.sh Kafka binaries),
// optional kcat discovery, and 0600 temp client.properties delivered strictly via stdin.
func (m *Manager) buildKafkaPreamble(conn *model.MiddlewareConnection) (preamble string, propsStdin string, hasProps bool, err error) {
	if err := ValidateCLIPathForEngine("kafka", conn.CLIPath); err != nil {
		return "", "", false, err
	}
	bootstrap := kafkaBootstrap(conn)
	if err := ValidateHostSpec(bootstrap); err != nil {
		return "", "", false, err
	}
	opts := ParseConnOptions(conn.OptionsJSON)
	if err := ValidateCLIPathForEngine("kcat", opts.KafkaKcatPath); err != nil {
		return "", "", false, err
	}
	if opts.KafkaSecurityProtocol != "" {
		switch opts.KafkaSecurityProtocol {
		case "PLAINTEXT", "SSL", "SASL_PLAINTEXT", "SASL_SSL":
		default:
			return "", "", false, fmt.Errorf("invalid Kafka security protocol: %q", opts.KafkaSecurityProtocol)
		}
	}
	if opts.KafkaSASLMechanism != "" {
		switch opts.KafkaSASLMechanism {
		case "PLAIN", "SCRAM-SHA-256", "SCRAM-SHA-512":
		default:
			return "", "", false, fmt.Errorf("invalid Kafka SASL mechanism: %q", opts.KafkaSASLMechanism)
		}
	}
	pw, err := m.decryptSecret(conn.PasswordEnc)
	if err != nil {
		return "", "", false, err
	}
	extraSecret, err := m.decryptSecret(conn.ExtraSecretEnc)
	if err != nil {
		return "", "", false, err
	}
	binDir := strings.TrimRight(strings.TrimSpace(conn.CLIPath), "/")

	var sb strings.Builder
	sb.WriteString(mkTempDirPreamble)
	sb.WriteString(fmt.Sprintf("KBOOT=%s\n", ShellQuote(bootstrap)))
	sb.WriteString(fmt.Sprintf("KBIN=%s\n", ShellQuote(binDir)))
	sb.WriteString(fmt.Sprintf("KCAT_CFG=%s\n", ShellQuote(strings.TrimSpace(opts.KafkaKcatPath))))
	sb.WriteString(`
ktool() {
  name="$1"
  if [ -n "$KBIN" ]; then
    if [ -x "$KBIN/$name.sh" ]; then printf '%s' "$KBIN/$name.sh"; return 0; fi
    if [ -x "$KBIN/$name" ]; then printf '%s' "$KBIN/$name"; return 0; fi
  fi
  for d in /opt/kafka/bin /opt/bitnami/kafka/bin /usr/local/kafka/bin /usr/bin /bin; do
    if [ -x "$d/$name.sh" ]; then printf '%s' "$d/$name.sh"; return 0; fi
    if [ -x "$d/$name" ]; then printf '%s' "$d/$name"; return 0; fi
  done
  p=$(command -v "$name.sh" 2>/dev/null || command -v "$name" 2>/dev/null || true)
  if [ -n "$p" ]; then printf '%s' "$p"; return 0; fi
  echo "Kafka CLI tool '$name' not found (configure CLI bin path in connection settings)" >&2
  return 127
}
find_kcat() {
  if [ -n "$KCAT_CFG" ] && [ -x "$KCAT_CFG" ]; then printf '%s' "$KCAT_CFG"; return 0; fi
  command -v kcat 2>/dev/null || command -v kafkacat 2>/dev/null || true
}
`)
	hasProps = hasKafkaClientConfig(opts, pw, extraSecret)
	if hasProps {
		props := buildKafkaPropertiesContent(conn, opts, pw, extraSecret)
		// Encode line count so remainder of stdin can still carry message payload if needed
		propLines := strings.Split(strings.TrimRight(props, "\n"), "\n")
		sb.WriteString(fmt.Sprintf("i=0; : > \"$__d/client.properties\"; while [ $i -lt %d ]; do IFS= read -r _pl; printf '%%s\\n' \"$_pl\" >> \"$__d/client.properties\"; i=$((i+1)); done; chmod 600 \"$__d/client.properties\"\n", len(propLines)))
		sb.WriteString("KCFG=\"$__d/client.properties\"\n")
		propsStdin = strings.Join(propLines, "\n") + "\n"
	} else {
		sb.WriteString("KCFG=\"\"\n")
	}
	return sb.String(), propsStdin, hasProps, nil
}

func (m *Manager) runKafka(ctx context.Context, conn *model.MiddlewareConnection, body string, extraStdin string, timeout time.Duration) (*RunResult, error) {
	preamble, propsStdin, _, err := m.buildKafkaPreamble(conn)
	if err != nil {
		return nil, err
	}
	if timeout <= 0 {
		timeout = 45 * time.Second
	}
	res, runErr := m.Exec(ctx, conn, preamble+body+"\n", propsStdin+extraStdin, timeout)
	if runErr != nil {
		msg := strings.TrimSpace(res.Stderr)
		if msg == "" {
			msg = strings.TrimSpace(res.Stdout)
		}
		if msg == "" {
			msg = runErr.Error()
		}
		return res, errors.New(msg)
	}
	return res, nil
}

func (m *Manager) TestKafkaConnection(ctx context.Context, conn *model.MiddlewareConnection) *model.MWTestResult {
	start := time.Now()
	body := `
kc=$(find_kcat)
if [ -n "$kc" ] && [ -z "$KCFG" ]; then
  if out=$("$kc" -b "$KBOOT" -L -J 2>"$__d/kerr"); then
    printf 'KCAT_JSON:%s\n' "$out"
    exit 0
  fi
fi
tool=$(ktool kafka-broker-api-versions) || exit 127
if [ -n "$KCFG" ]; then
  "$tool" --bootstrap-server "$KBOOT" --command-config "$KCFG" | head -n 40
else
  "$tool" --bootstrap-server "$KBOOT" | head -n 40
fi`
	res, err := m.runKafka(ctx, conn, body, "", 25*time.Second)
	lat := time.Since(start).Milliseconds()
	if err != nil {
		return &model.MWTestResult{Success: false, LatencyMs: lat, Error: err.Error()}
	}
	if strings.HasPrefix(res.Stdout, "KCAT_JSON:") {
		var meta struct {
			Brokers []struct {
				ID   int    `json:"id"`
				Name string `json:"name"`
			} `json:"brokers"`
			Topics []any `json:"topics"`
		}
		if json.Unmarshal([]byte(strings.TrimPrefix(strings.TrimSpace(res.Stdout), "KCAT_JSON:")), &meta) == nil {
			return &model.MWTestResult{
				Success:   true,
				Version:   fmt.Sprintf("Kafka (%d brokers, %d topics)", len(meta.Brokers), len(meta.Topics)),
				LatencyMs: lat,
			}
		}
	}
	brokers := ParseBrokerAPIVersions(res.Stdout)
	return &model.MWTestResult{
		Success:   true,
		Version:   fmt.Sprintf("Kafka (%d broker(s))", maxInt(len(brokers), 1)),
		LatencyMs: lat,
	}
}

var reBrokerHeader = regexp.MustCompile(`^([^\s(]+:\d+)\s*\(id:\s*(\d+)\s*rack:\s*([^)]*)\)`)

func ParseBrokerAPIVersions(output string) []model.KafkaBrokerInfo {
	var brokers []model.KafkaBrokerInfo
	for _, raw := range strings.Split(output, "\n") {
		line := strings.TrimSpace(raw)
		if m := reBrokerHeader.FindStringSubmatch(line); len(m) == 4 {
			rack := strings.TrimSpace(m[3])
			if rack == "null" {
				rack = ""
			}
			brokers = append(brokers, model.KafkaBrokerInfo{
				ID:       m[2],
				Endpoint: m[1],
				Rack:     rack,
			})
		}
	}
	return brokers
}

func (m *Manager) KafkaClusterOverview(ctx context.Context, conn *model.MiddlewareConnection) (*model.KafkaClusterInfo, error) {
	body := `
kc=$(find_kcat)
printf 'KCAT:%s\n' "$kc"
printf 'KBIN:%s\n' "$KBIN"
if [ -n "$kc" ] && [ -z "$KCFG" ]; then
  if out=$("$kc" -b "$KBOOT" -L -J 2>/dev/null); then
    printf 'KCAT_META:%s\n' "$out"
    exit 0
  fi
fi
tool=$(ktool kafka-broker-api-versions) || exit 127
echo "===BROKERS==="
if [ -n "$KCFG" ]; then
  "$tool" --bootstrap-server "$KBOOT" --command-config "$KCFG" | grep -E '\(id:' || true
else
  "$tool" --bootstrap-server "$KBOOT" | grep -E '\(id:' || true
fi
echo "===QUORUM==="
qtool=$(ktool kafka-metadata-quorum 2>/dev/null || true)
if [ -n "$qtool" ]; then
  if [ -n "$KCFG" ]; then
    "$qtool" --bootstrap-server "$KBOOT" --command-config "$KCFG" describe --status 2>/dev/null || true
  else
    "$qtool" --bootstrap-server "$KBOOT" describe --status 2>/dev/null || true
  fi
fi`
	res, err := m.runKafka(ctx, conn, body, "", 30*time.Second)
	if err != nil {
		return nil, err
	}
	info := &model.KafkaClusterInfo{
		Brokers: []model.KafkaBrokerInfo{},
		BinDir:  conn.CLIPath,
	}
	for _, raw := range strings.Split(res.Stdout, "\n") {
		line := strings.TrimSpace(raw)
		if strings.HasPrefix(line, "KCAT:") {
			info.HasKcat = strings.TrimSpace(strings.TrimPrefix(line, "KCAT:")) != ""
		} else if strings.HasPrefix(line, "KCAT_META:") {
			var meta struct {
				ControllerID int `json:"controllerid"`
				Brokers      []struct {
					ID   int    `json:"id"`
					Name string `json:"name"`
				} `json:"brokers"`
			}
			if json.Unmarshal([]byte(strings.TrimPrefix(line, "KCAT_META:")), &meta) == nil {
				for _, b := range meta.Brokers {
					info.Brokers = append(info.Brokers, model.KafkaBrokerInfo{
						ID:           strconv.Itoa(b.ID),
						Endpoint:     b.Name,
						IsController: b.ID == meta.ControllerID,
					})
				}
				return info, nil
			}
		} else if strings.HasPrefix(line, "ClusterId:") {
			info.ClusterID = strings.TrimSpace(strings.TrimPrefix(line, "ClusterId:"))
			info.Mode = "KRaft"
		} else if strings.HasPrefix(line, "LeaderId:") {
			leaderID := strings.TrimSpace(strings.TrimPrefix(line, "LeaderId:"))
			for i := range info.Brokers {
				if info.Brokers[i].ID == leaderID {
					info.Brokers[i].IsController = true
				}
			}
		}
	}
	if len(info.Brokers) == 0 {
		info.Brokers = ParseBrokerAPIVersions(res.Stdout)
	}
	if len(info.Brokers) == 0 {
		info.Brokers = append(info.Brokers, model.KafkaBrokerInfo{ID: "0", Endpoint: kafkaBootstrap(conn)})
	}
	return info, nil
}

func (m *Manager) KafkaListTopics(ctx context.Context, conn *model.MiddlewareConnection, includeInternal bool) ([]model.KafkaTopicSummary, error) {
	body := `
tool=$(ktool kafka-topics) || exit 127
if [ -n "$KCFG" ]; then
  "$tool" --bootstrap-server "$KBOOT" --command-config "$KCFG" --describe
else
  "$tool" --bootstrap-server "$KBOOT" --describe
fi`
	res, err := m.runKafka(ctx, conn, body, "", 35*time.Second)
	if err != nil {
		return nil, err
	}
	return ParseKafkaTopicsDescribe(res.Stdout, includeInternal), nil
}

var (
	reTopicSummaryLine = regexp.MustCompile(`Topic:\s*(\S+)\s+.*PartitionCount:\s*(\d+)\s+ReplicationFactor:\s*(\d+)`)
)

func ParseKafkaTopicsDescribe(output string, includeInternal bool) []model.KafkaTopicSummary {
	list := make([]model.KafkaTopicSummary, 0)
	seen := make(map[string]bool)
	for _, raw := range strings.Split(output, "\n") {
		line := strings.TrimSpace(raw)
		if m := reTopicSummaryLine.FindStringSubmatch(line); len(m) == 4 {
			name := m[1]
			if seen[name] {
				continue
			}
			isInternal := strings.HasPrefix(name, "__")
			if isInternal && !includeInternal {
				continue
			}
			seen[name] = true
			pCount, _ := strconv.Atoi(m[2])
			rf, _ := strconv.Atoi(m[3])
			list = append(list, model.KafkaTopicSummary{
				Name:              name,
				Partitions:        pCount,
				ReplicationFactor: rf,
				Internal:          isInternal,
			})
		}
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Name < list[j].Name })
	return list
}

func (m *Manager) KafkaGetTopicDetail(ctx context.Context, conn *model.MiddlewareConnection, topic string) (*model.KafkaTopicDetail, error) {
	if err := ValidateTopicName(topic); err != nil {
		return nil, err
	}
	body := fmt.Sprintf(`
ttool=$(ktool kafka-topics) || exit 127
otool=$(ktool kafka-get-offsets 2>/dev/null || true)
ctool=$(ktool kafka-configs 2>/dev/null || true)
echo "===DESC==="
if [ -n "$KCFG" ]; then
  "$ttool" --bootstrap-server "$KBOOT" --command-config "$KCFG" --describe --topic %s
else
  "$ttool" --bootstrap-server "$KBOOT" --describe --topic %s
fi
echo "===EARLIEST==="
if [ -n "$otool" ]; then
  if [ -n "$KCFG" ]; then
    "$otool" --bootstrap-server "$KBOOT" --command-config "$KCFG" --topic %s --time -2 2>/dev/null || true
  else
    "$otool" --bootstrap-server "$KBOOT" --topic %s --time -2 2>/dev/null || true
  fi
fi
echo "===LATEST==="
if [ -n "$otool" ]; then
  if [ -n "$KCFG" ]; then
    "$otool" --bootstrap-server "$KBOOT" --command-config "$KCFG" --topic %s --time -1 2>/dev/null || true
  else
    "$otool" --bootstrap-server "$KBOOT" --topic %s --time -1 2>/dev/null || true
  fi
fi
echo "===CONFIGS==="
if [ -n "$ctool" ]; then
  if [ -n "$KCFG" ]; then
    "$ctool" --bootstrap-server "$KBOOT" --command-config "$KCFG" --entity-type topics --entity-name %s --describe 2>/dev/null || true
  else
    "$ctool" --bootstrap-server "$KBOOT" --entity-type topics --entity-name %s --describe 2>/dev/null || true
  fi
fi`, ShellQuote(topic), ShellQuote(topic), ShellQuote(topic), ShellQuote(topic), ShellQuote(topic), ShellQuote(topic), ShellQuote(topic), ShellQuote(topic))

	res, err := m.runKafka(ctx, conn, body, "", 35*time.Second)
	if err != nil {
		return nil, err
	}
	return ParseKafkaTopicDetail(topic, res.Stdout), nil
}

var (
	rePartLine = regexp.MustCompile(`Partition:\s*(\d+)\s+Leader:\s*(-?\d+)\s+Replicas:\s*([0-9,]+)\s+Isr:\s*([0-9,]*)`)
	reCfgPair  = regexp.MustCompile(`([a-zA-Z0-9._-]+)=([^\s,]+)`)
)

func ParseKafkaTopicDetail(topic, output string) *model.KafkaTopicDetail {
	detail := &model.KafkaTopicDetail{
		Name:       topic,
		Partitions: []model.KafkaPartitionInfo{},
		Configs:    make(map[string]string),
	}
	partMap := make(map[int]*model.KafkaPartitionInfo)
	section := ""
	for _, raw := range strings.Split(output, "\n") {
		line := strings.TrimSpace(raw)
		switch line {
		case "===DESC===", "===EARLIEST===", "===LATEST===", "===CONFIGS===":
			section = line
			continue
		}
		if line == "" {
			continue
		}
		switch section {
		case "===DESC===":
			if strings.Contains(line, "Configs:") {
				idx := strings.Index(line, "Configs:")
				cfgStr := strings.TrimSpace(line[idx+len("Configs:"):])
				for _, kv := range strings.Split(cfgStr, ",") {
					kv = strings.TrimSpace(kv)
					if p := strings.SplitN(kv, "=", 2); len(p) == 2 && p[0] != "" {
						detail.Configs[p[0]] = p[1]
					}
				}
			}
			if m := rePartLine.FindStringSubmatch(line); len(m) == 5 {
				pid, _ := strconv.Atoi(m[1])
				leader, _ := strconv.Atoi(m[2])
				pi := &model.KafkaPartitionInfo{
					Partition: pid,
					Leader:    leader,
					Replicas:  parseIntCSV(m[3]),
					ISR:       parseIntCSV(m[4]),
				}
				partMap[pid] = pi
			}
		case "===EARLIEST===":
			if p := strings.Split(line, ":"); len(p) == 3 {
				pid, _ := strconv.Atoi(p[1])
				off, _ := strconv.ParseInt(p[2], 10, 64)
				if pi, ok := partMap[pid]; ok {
					pi.EarliestOffset = off
				}
			}
		case "===LATEST===":
			if p := strings.Split(line, ":"); len(p) == 3 {
				pid, _ := strconv.Atoi(p[1])
				off, _ := strconv.ParseInt(p[2], 10, 64)
				if pi, ok := partMap[pid]; ok {
					pi.LatestOffset = off
				}
			}
		case "===CONFIGS===":
			if strings.Contains(line, "=") && !strings.HasPrefix(line, "Dynamic configs") {
				if m := reCfgPair.FindStringSubmatch(line); len(m) == 3 {
					detail.Configs[m[1]] = m[2]
				}
			}
		}
	}

	pids := make([]int, 0, len(partMap))
	for pid := range partMap {
		pids = append(pids, pid)
	}
	sort.Ints(pids)
	for _, pid := range pids {
		pi := partMap[pid]
		if pi.LatestOffset >= pi.EarliestOffset {
			pi.Messages = pi.LatestOffset - pi.EarliestOffset
		}
		detail.TotalMessages += pi.Messages
		detail.Partitions = append(detail.Partitions, *pi)
	}
	return detail
}

func parseIntCSV(s string) []int {
	if strings.TrimSpace(s) == "" {
		return []int{}
	}
	parts := strings.Split(s, ",")
	out := make([]int, 0, len(parts))
	for _, p := range parts {
		if n, err := strconv.Atoi(strings.TrimSpace(p)); err == nil {
			out = append(out, n)
		}
	}
	return out
}

func (m *Manager) KafkaCreateTopic(ctx context.Context, conn *model.MiddlewareConnection, name string, partitions, rf int, configs map[string]string) error {
	if conn.ReadOnly {
		return errors.New("connection is read-only")
	}
	if err := ValidateTopicName(name); err != nil {
		return err
	}
	if partitions <= 0 {
		partitions = 1
	}
	if rf <= 0 {
		rf = 1
	}
	var cfgArgs []string
	for k, v := range configs {
		if err := ValidateConfigKey(k); err != nil {
			return err
		}
		cfgArgs = append(cfgArgs, "--config", ShellQuote(k+"="+v))
	}
	extra := strings.Join(cfgArgs, " ")
	body := fmt.Sprintf(`
tool=$(ktool kafka-topics) || exit 127
if [ -n "$KCFG" ]; then
  "$tool" --bootstrap-server "$KBOOT" --command-config "$KCFG" --create --topic %s --partitions %d --replication-factor %d %s
else
  "$tool" --bootstrap-server "$KBOOT" --create --topic %s --partitions %d --replication-factor %d %s
fi`, ShellQuote(name), partitions, rf, extra, ShellQuote(name), partitions, rf, extra)
	_, err := m.runKafka(ctx, conn, body, "", 30*time.Second)
	return err
}

func (m *Manager) KafkaAlterTopic(ctx context.Context, conn *model.MiddlewareConnection, topic string, newPartitions int, addConfigs map[string]string, deleteConfigs []string) error {
	if conn.ReadOnly {
		return errors.New("connection is read-only")
	}
	if err := ValidateTopicName(topic); err != nil {
		return err
	}
	var sb strings.Builder
	if newPartitions > 0 {
		sb.WriteString(fmt.Sprintf(`
ttool=$(ktool kafka-topics) || exit 127
if [ -n "$KCFG" ]; then
  "$ttool" --bootstrap-server "$KBOOT" --command-config "$KCFG" --alter --topic %s --partitions %d
else
  "$ttool" --bootstrap-server "$KBOOT" --alter --topic %s --partitions %d
fi
`, ShellQuote(topic), newPartitions, ShellQuote(topic), newPartitions))
	}
	if len(addConfigs) > 0 || len(deleteConfigs) > 0 {
		var addPairs []string
		for k, v := range addConfigs {
			if err := ValidateConfigKey(k); err != nil {
				return err
			}
			addPairs = append(addPairs, k+"="+v)
		}
		for _, k := range deleteConfigs {
			if err := ValidateConfigKey(k); err != nil {
				return err
			}
		}
		var flags []string
		if len(addPairs) > 0 {
			flags = append(flags, "--add-config", ShellQuote(strings.Join(addPairs, ",")))
		}
		if len(deleteConfigs) > 0 {
			flags = append(flags, "--delete-config", ShellQuote(strings.Join(deleteConfigs, ",")))
		}
		flagStr := strings.Join(flags, " ")
		sb.WriteString(fmt.Sprintf(`
ctool=$(ktool kafka-configs) || exit 127
if [ -n "$KCFG" ]; then
  "$ctool" --bootstrap-server "$KBOOT" --command-config "$KCFG" --alter --entity-type topics --entity-name %s %s
else
  "$ctool" --bootstrap-server "$KBOOT" --alter --entity-type topics --entity-name %s %s
fi
`, ShellQuote(topic), flagStr, ShellQuote(topic), flagStr))
	}
	if sb.Len() == 0 {
		return nil
	}
	_, err := m.runKafka(ctx, conn, sb.String(), "", 30*time.Second)
	return err
}

func (m *Manager) KafkaDeleteTopic(ctx context.Context, conn *model.MiddlewareConnection, topic string) error {
	if conn.ReadOnly {
		return errors.New("connection is read-only")
	}
	if err := ValidateTopicName(topic); err != nil {
		return err
	}
	body := fmt.Sprintf(`
tool=$(ktool kafka-topics) || exit 127
if [ -n "$KCFG" ]; then
  "$tool" --bootstrap-server "$KBOOT" --command-config "$KCFG" --delete --topic %s
else
  "$tool" --bootstrap-server "$KBOOT" --delete --topic %s
fi`, ShellQuote(topic), ShellQuote(topic))
	_, err := m.runKafka(ctx, conn, body, "", 30*time.Second)
	return err
}

func (m *Manager) KafkaListGroups(ctx context.Context, conn *model.MiddlewareConnection) ([]model.KafkaGroupSummary, error) {
	body := `
gtool=$(ktool kafka-consumer-groups) || exit 127
if [ -n "$KCFG" ]; then
  "$gtool" --bootstrap-server "$KBOOT" --command-config "$KCFG" --list --state 2>/dev/null || "$gtool" --bootstrap-server "$KBOOT" --command-config "$KCFG" --list
else
  "$gtool" --bootstrap-server "$KBOOT" --list --state 2>/dev/null || "$gtool" --bootstrap-server "$KBOOT" --list
fi`
	res, err := m.runKafka(ctx, conn, body, "", 30*time.Second)
	if err != nil {
		return nil, err
	}
	groups := make([]model.KafkaGroupSummary, 0)
	for _, raw := range strings.Split(res.Stdout, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "GROUP") {
			continue
		}
		fields := strings.Fields(line)
		g := model.KafkaGroupSummary{
			GroupID: fields[0],
			Topics:  []string{},
		}
		if len(fields) >= 2 {
			g.State = fields[1]
		}
		groups = append(groups, g)
	}
	sort.Slice(groups, func(i, j int) bool { return groups[i].GroupID < groups[j].GroupID })
	return groups, nil
}

func (m *Manager) KafkaDescribeGroup(ctx context.Context, conn *model.MiddlewareConnection, group string) ([]model.KafkaGroupOffsetRow, error) {
	if err := ValidateGroupName(group); err != nil {
		return nil, err
	}
	body := fmt.Sprintf(`
gtool=$(ktool kafka-consumer-groups) || exit 127
if [ -n "$KCFG" ]; then
  "$gtool" --bootstrap-server "$KBOOT" --command-config "$KCFG" --describe --group %s
else
  "$gtool" --bootstrap-server "$KBOOT" --describe --group %s
fi`, ShellQuote(group), ShellQuote(group))
	res, err := m.runKafka(ctx, conn, body, "", 30*time.Second)
	if err != nil {
		return nil, err
	}
	return ParseKafkaGroupDescribe(res.Stdout), nil
}

func ParseKafkaGroupDescribe(output string) []model.KafkaGroupOffsetRow {
	rows := make([]model.KafkaGroupOffsetRow, 0)
	for _, raw := range strings.Split(output, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "GROUP") || strings.HasPrefix(line, "TOPIC") || strings.HasPrefix(line, "Consumer group") {
			continue
		}
		fields := strings.Fields(line)
		// Modern Kafka output: GROUP TOPIC PARTITION CURRENT-OFFSET LOG-END-OFFSET LAG CONSUMER-ID HOST CLIENT-ID
		if len(fields) >= 6 {
			// Check if fields[2] is numeric partition (modern format with GROUP column)
			if p, err := strconv.Atoi(fields[2]); err == nil {
				cur, _ := strconv.ParseInt(fields[3], 10, 64)
				end, _ := strconv.ParseInt(fields[4], 10, 64)
				lag, _ := strconv.ParseInt(fields[5], 10, 64)
				row := model.KafkaGroupOffsetRow{
					Group:         fields[0],
					Topic:         fields[1],
					Partition:     p,
					CurrentOffset: cur,
					LogEndOffset:  end,
					Lag:           lag,
				}
				if len(fields) > 6 && fields[6] != "-" {
					row.ConsumerID = fields[6]
				}
				if len(fields) > 7 && fields[7] != "-" {
					row.Host = fields[7]
				}
				if len(fields) > 8 && fields[8] != "-" {
					row.ClientID = fields[8]
				}
				rows = append(rows, row)
				continue
			}
			// Older format without GROUP column: TOPIC PARTITION CURRENT-OFFSET LOG-END-OFFSET LAG ...
			if p, err := strconv.Atoi(fields[1]); err == nil {
				cur, _ := strconv.ParseInt(fields[2], 10, 64)
				end, _ := strconv.ParseInt(fields[3], 10, 64)
				lag, _ := strconv.ParseInt(fields[4], 10, 64)
				rows = append(rows, model.KafkaGroupOffsetRow{
					Topic:         fields[0],
					Partition:     p,
					CurrentOffset: cur,
					LogEndOffset:  end,
					Lag:           lag,
				})
			}
		}
	}
	return rows
}

type KafkaResetOffsetRequest struct {
	Group    string `json:"group" binding:"required"`
	Topic    string `json:"topic" binding:"required"`
	Strategy string `json:"strategy" binding:"required"` // earliest, latest, offset, datetime
	Offset   int64  `json:"offset,omitempty"`
	Datetime string `json:"datetime,omitempty"` // YYYY-MM-DDTHH:mm:ss.sss
	Execute  bool   `json:"execute"`            // false = --dry-run preview; true = --execute
}

func (m *Manager) KafkaResetGroupOffsets(ctx context.Context, conn *model.MiddlewareConnection, req KafkaResetOffsetRequest) (*model.KafkaOffsetResetResult, error) {
	if conn.ReadOnly && req.Execute {
		return nil, errors.New("connection is read-only")
	}
	if err := ValidateGroupName(req.Group); err != nil {
		return nil, err
	}
	if err := ValidateTopicName(req.Topic); err != nil {
		return nil, err
	}

	var stratFlag string
	switch req.Strategy {
	case "earliest":
		stratFlag = "--to-earliest"
	case "latest":
		stratFlag = "--to-latest"
	case "offset":
		stratFlag = fmt.Sprintf("--to-offset %d", req.Offset)
	case "datetime":
		if strings.TrimSpace(req.Datetime) == "" {
			return nil, errors.New("datetime is required")
		}
		stratFlag = "--to-datetime " + ShellQuote(req.Datetime)
	default:
		return nil, fmt.Errorf("invalid reset strategy: %s", req.Strategy)
	}

	modeFlag := "--dry-run"
	if req.Execute {
		modeFlag = "--execute"
	}

	body := fmt.Sprintf(`
gtool=$(ktool kafka-consumer-groups) || exit 127
if [ -n "$KCFG" ]; then
  "$gtool" --bootstrap-server "$KBOOT" --command-config "$KCFG" --group %s --topic %s --reset-offsets %s %s
else
  "$gtool" --bootstrap-server "$KBOOT" --group %s --topic %s --reset-offsets %s %s
fi`, ShellQuote(req.Group), ShellQuote(req.Topic), stratFlag, modeFlag, ShellQuote(req.Group), ShellQuote(req.Topic), stratFlag, modeFlag)

	res, err := m.runKafka(ctx, conn, body, "", 30*time.Second)
	if err != nil {
		return nil, err
	}

	out := &model.KafkaOffsetResetResult{
		Group:     req.Group,
		Topic:     req.Topic,
		Executed:  req.Execute,
		Rows:      []model.KafkaOffsetResetRow{},
		RawOutput: res.Stdout,
	}
	for _, raw := range strings.Split(res.Stdout, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "GROUP") || strings.HasPrefix(line, "TOPIC") {
			continue
		}
		fields := strings.Fields(line)
		// GROUP TOPIC PARTITION NEW-OFFSET or TOPIC PARTITION NEW-OFFSET
		if len(fields) >= 4 {
			if p, err := strconv.Atoi(fields[2]); err == nil {
				off, _ := strconv.ParseInt(fields[3], 10, 64)
				out.Rows = append(out.Rows, model.KafkaOffsetResetRow{Topic: fields[1], Partition: p, NewOffset: off})
				continue
			}
		}
		if len(fields) >= 3 {
			if p, err := strconv.Atoi(fields[1]); err == nil {
				off, _ := strconv.ParseInt(fields[2], 10, 64)
				out.Rows = append(out.Rows, model.KafkaOffsetResetRow{Topic: fields[0], Partition: p, NewOffset: off})
			}
		}
	}
	return out, nil
}

type KafkaQueryMessagesRequest struct {
	Topic     string `json:"topic" binding:"required"`
	Partition int    `json:"partition"` // -1 for all partitions
	StartMode string `json:"startMode"` // latest, earliest, offset
	Offset    int64  `json:"offset"`
	Limit     int    `json:"limit"`
	Keyword   string `json:"keyword"`
	TimeoutMs int    `json:"timeoutMs"`
}

func (m *Manager) KafkaQueryMessages(ctx context.Context, conn *model.MiddlewareConnection, req KafkaQueryMessagesRequest) ([]model.KafkaMessage, error) {
	if err := ValidateTopicName(req.Topic); err != nil {
		return nil, err
	}
	if req.Limit <= 0 || req.Limit > 500 {
		req.Limit = 50
	}
	if req.TimeoutMs <= 0 || req.TimeoutMs > 30000 {
		req.TimeoutMs = 6000
	}
	if req.StartMode == "" {
		req.StartMode = "latest"
	}

	var kcatArgs string
	if req.Partition >= 0 {
		kcatArgs += fmt.Sprintf(" -p %d", req.Partition)
	}
	switch req.StartMode {
	case "earliest":
		kcatArgs += " -o beginning"
	case "offset":
		kcatArgs += fmt.Sprintf(" -o %d", req.Offset)
	default:
		kcatArgs += fmt.Sprintf(" -o -%d", req.Limit)
	}

	var ccArgs string
	if req.Partition >= 0 {
		ccArgs += fmt.Sprintf(" --partition %d", req.Partition)
		switch req.StartMode {
		case "earliest":
			ccArgs += " --offset earliest"
		case "offset":
			ccArgs += fmt.Sprintf(" --offset %d", req.Offset)
		default:
			// Compute latest-N offset dynamically if possible, fallback to earliest
			ccArgs += " --offset earliest"
		}
	} else {
		if req.StartMode == "earliest" {
			ccArgs += " --from-beginning"
		} else {
			ccArgs += " --from-beginning"
		}
	}

	body := fmt.Sprintf(`
kc=$(find_kcat)
if [ -n "$kc" ] && [ -z "$KCFG" ]; then
  echo "===KCAT==="
  "$kc" -b "$KBOOT" -C -t %s %s -c %d -e -q -J 2>/dev/null || true
  exit 0
fi
ctool=$(ktool kafka-console-consumer) || exit 127
echo "===CC==="
EXTRA_ARGS=%s
if [ "%s" = "latest" ] && [ %d -ge 0 ]; then
  otool=$(ktool kafka-get-offsets 2>/dev/null || true)
  if [ -n "$otool" ]; then
    if [ -n "$KCFG" ]; then
      endoff=$("$otool" --bootstrap-server "$KBOOT" --command-config "$KCFG" --topic %s --time -1 2>/dev/null | awk -F: '$2=="%d"{print $3}')
    else
      endoff=$("$otool" --bootstrap-server "$KBOOT" --topic %s --time -1 2>/dev/null | awk -F: '$2=="%d"{print $3}')
    fi
    if [ -n "$endoff" ]; then
      startoff=$((endoff - %d))
      [ "$startoff" -lt 0 ] && startoff=0
      EXTRA_ARGS="--partition %d --offset $startoff"
    fi
  fi
fi
if [ -n "$KCFG" ]; then
  "$ctool" --bootstrap-server "$KBOOT" --consumer.config "$KCFG" --topic %s $EXTRA_ARGS --max-messages %d --timeout-ms %d --property print.timestamp=true --property print.partition=true --property print.offset=true --property print.key=true --property key.separator="	" 2>/dev/null || true
else
  "$ctool" --bootstrap-server "$KBOOT" --topic %s $EXTRA_ARGS --max-messages %d --timeout-ms %d --property print.timestamp=true --property print.partition=true --property print.offset=true --property print.key=true --property key.separator="	" 2>/dev/null || true
fi`,
		ShellQuote(req.Topic), kcatArgs, req.Limit,
		ShellQuote(ccArgs), req.StartMode, req.Partition,
		ShellQuote(req.Topic), req.Partition, ShellQuote(req.Topic), req.Partition, req.Limit, req.Partition,
		ShellQuote(req.Topic), req.Limit, req.TimeoutMs,
		ShellQuote(req.Topic), req.Limit, req.TimeoutMs,
	)

	res, err := m.runKafka(ctx, conn, body, "", time.Duration(req.TimeoutMs+25000)*time.Millisecond)
	if err != nil && strings.TrimSpace(res.Stdout) == "" {
		return nil, err
	}

	msgs := ParseKafkaMessagesOutput(req.Topic, res.Stdout)
	if kw := strings.ToLower(strings.TrimSpace(req.Keyword)); kw != "" {
		filtered := make([]model.KafkaMessage, 0, len(msgs))
		for _, msg := range msgs {
			if strings.Contains(strings.ToLower(msg.Key), kw) || strings.Contains(strings.ToLower(msg.Value), kw) {
				filtered = append(filtered, msg)
			}
		}
		msgs = filtered
	}
	if len(msgs) > req.Limit {
		msgs = msgs[len(msgs)-req.Limit:]
	}
	return msgs, nil
}

// ParseKafkaMessageLine parses either a `kcat -J` JSON line or a `kafka-console-consumer` formatted line.
func ParseKafkaMessageLine(topic, line string) (model.KafkaMessage, bool) {
	line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
	if line == "" || strings.HasPrefix(line, "Processed a total of") {
		return model.KafkaMessage{}, false
	}
	if strings.HasPrefix(line, "{") {
		var km struct {
			Topic     string `json:"topic"`
			Partition int    `json:"partition"`
			Offset    int64  `json:"offset"`
			TS        int64  `json:"ts"`
			Key       string `json:"key"`
			Payload   string `json:"payload"`
		}
		if json.Unmarshal([]byte(line), &km) == nil && (km.Topic != "" || km.Payload != "") {
			tsStr := ""
			if km.TS > 0 {
				tsStr = time.UnixMilli(km.TS).UTC().Format(time.RFC3339)
			}
			t := km.Topic
			if t == "" {
				t = topic
			}
			return model.KafkaMessage{
				Topic:     t,
				Partition: km.Partition,
				Offset:    km.Offset,
				Timestamp: tsStr,
				Key:       km.Key,
				Value:     km.Payload,
			}, true
		}
	}

	// Format: CreateTime:1710000000000\tPartition:0\tOffset:12\tkey\tvalue
	parts := strings.SplitN(line, "\t", 5)
	if len(parts) >= 5 && strings.Contains(parts[0], ":") && strings.HasPrefix(parts[1], "Partition:") {
		tsRaw := parts[0]
		if idx := strings.IndexByte(tsRaw, ':'); idx >= 0 {
			if ms, err := strconv.ParseInt(strings.TrimSpace(tsRaw[idx+1:]), 10, 64); err == nil && ms > 0 {
				tsRaw = time.UnixMilli(ms).UTC().Format(time.RFC3339)
			}
		}
		pNum, _ := strconv.Atoi(strings.TrimPrefix(parts[1], "Partition:"))
		offNum, _ := strconv.ParseInt(strings.TrimPrefix(parts[2], "Offset:"), 10, 64)
		k := parts[3]
		if k == "null" {
			k = ""
		}
		return model.KafkaMessage{
			Topic:     topic,
			Partition: pNum,
			Offset:    offNum,
			Timestamp: tsRaw,
			Key:       k,
			Value:     parts[4],
		}, true
	}

	return model.KafkaMessage{
		Topic: topic,
		Value: line,
	}, true
}

func ParseKafkaMessagesOutput(topic, output string) []model.KafkaMessage {
	msgs := make([]model.KafkaMessage, 0)
	for _, raw := range strings.Split(output, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || line == "===KCAT===" || line == "===CC===" {
			continue
		}
		if msg, ok := ParseKafkaMessageLine(topic, line); ok {
			msgs = append(msgs, msg)
		}
	}
	return msgs
}

// KafkaStartLiveTail opens a single long-lived SSH stream for real-time Kafka message tailing.
func (m *Manager) KafkaStartLiveTail(ctx context.Context, conn *model.MiddlewareConnection, topic string, partition int, fromBeginning bool) (*StreamHandle, error) {
	if err := ValidateTopicName(topic); err != nil {
		return nil, err
	}
	preamble, propsStdin, _, err := m.buildKafkaPreamble(conn)
	if err != nil {
		return nil, err
	}
	partFlag := ""
	kcatPart := ""
	if partition >= 0 {
		partFlag = fmt.Sprintf("--partition %d", partition)
		kcatPart = fmt.Sprintf("-p %d", partition)
	}
	startFlag := ""
	kcatStart := "-o end"
	if fromBeginning {
		startFlag = "--from-beginning"
		kcatStart = "-o beginning"
	}
	body := fmt.Sprintf(`
kc=$(find_kcat)
if [ -n "$kc" ] && [ -z "$KCFG" ]; then
  exec "$kc" -b "$KBOOT" -C -t %s %s %s -q -J
fi
ctool=$(ktool kafka-console-consumer) || exit 127
if [ -n "$KCFG" ]; then
  exec "$ctool" --bootstrap-server "$KBOOT" --consumer.config "$KCFG" --topic %s %s %s --property print.timestamp=true --property print.partition=true --property print.offset=true --property print.key=true --property key.separator="	"
else
  exec "$ctool" --bootstrap-server "$KBOOT" --topic %s %s %s --property print.timestamp=true --property print.partition=true --property print.offset=true --property print.key=true --property key.separator="	"
fi`, ShellQuote(topic), kcatPart, kcatStart, ShellQuote(topic), partFlag, startFlag, ShellQuote(topic), partFlag, startFlag)

	return m.StartStream(ctx, conn, preamble+body+"\n", propsStdin)
}

type KafkaProduceRequest struct {
	Topic string `json:"topic" binding:"required"`
	Key   string `json:"key,omitempty"`
	Value string `json:"value" binding:"required"`
	Count int    `json:"count,omitempty"` // default 1, max 1000
}

func (m *Manager) KafkaProduceMessages(ctx context.Context, conn *model.MiddlewareConnection, req KafkaProduceRequest) (int, int64, error) {
	if conn.ReadOnly {
		return 0, 0, errors.New("connection is read-only")
	}
	if err := ValidateTopicName(req.Topic); err != nil {
		return 0, 0, err
	}
	count := req.Count
	if count <= 0 {
		count = 1
	}
	if count > 1000 {
		count = 1000
	}

	var payload strings.Builder
	nowISO := time.Now().UTC().Format(time.RFC3339)
	hasKey := strings.TrimSpace(req.Key) != ""
	for i := 1; i <= count; i++ {
		val := strings.ReplaceAll(req.Value, "{{index}}", strconv.Itoa(i))
		val = strings.ReplaceAll(val, "{{timestamp}}", nowISO)
		val = strings.ReplaceAll(strings.ReplaceAll(val, "\r", ""), "\n", " ")
		if hasKey {
			k := strings.ReplaceAll(req.Key, "{{index}}", strconv.Itoa(i))
			k = strings.ReplaceAll(k, "{{timestamp}}", nowISO)
			payload.WriteString(k)
			payload.WriteByte('\t')
		}
		payload.WriteString(val)
		payload.WriteByte('\n')
	}

	keyFlags := ""
	kcatKeyFlag := ""
	if hasKey {
		keyFlags = `--property parse.key=true --property key.separator="	"`
		kcatKeyFlag = `-K "	"`
	}

	body := fmt.Sprintf(`
cat > "$__d/msgs.txt"
kc=$(find_kcat)
if [ -n "$kc" ] && [ -z "$KCFG" ]; then
  "$kc" -b "$KBOOT" -P -t %s %s < "$__d/msgs.txt"
  exit $?
fi
ptool=$(ktool kafka-console-producer) || exit 127
if [ -n "$KCFG" ]; then
  "$ptool" --bootstrap-server "$KBOOT" --producer.config "$KCFG" --topic %s %s < "$__d/msgs.txt"
else
  "$ptool" --bootstrap-server "$KBOOT" --topic %s %s < "$__d/msgs.txt"
fi`, ShellQuote(req.Topic), kcatKeyFlag, ShellQuote(req.Topic), keyFlags, ShellQuote(req.Topic), keyFlags)

	res, err := m.runKafka(ctx, conn, body, payload.String(), 45*time.Second)
	if err != nil {
		return 0, 0, err
	}
	return count, res.DurationMs, nil
}

type KafkaBenchRequest struct {
	Mode       string `json:"mode"`       // producer, consumer
	Topic      string `json:"topic" binding:"required"`
	NumRecords int64  `json:"numRecords"` // default 1000
	RecordSize int    `json:"recordSize"` // bytes, default 512
	Throughput int    `json:"throughput"` // -1 for unlimited
}

func (m *Manager) KafkaRunBenchmark(ctx context.Context, conn *model.MiddlewareConnection, req KafkaBenchRequest) (*model.KafkaBenchResult, error) {
	if err := ValidateTopicName(req.Topic); err != nil {
		return nil, err
	}
	if req.Mode == "" {
		req.Mode = "producer"
	}
	if req.Mode == "producer" && conn.ReadOnly {
		return nil, errors.New("connection is read-only")
	}
	if req.NumRecords <= 0 || req.NumRecords > 200000 {
		req.NumRecords = 1000
	}
	if req.RecordSize <= 0 || req.RecordSize > 65536 {
		req.RecordSize = 512
	}
	if req.Throughput == 0 {
		req.Throughput = -1
	}

	var body string
	if req.Mode == "consumer" {
		body = fmt.Sprintf(`
tool=$(ktool kafka-consumer-perf-test) || exit 127
if [ -n "$KCFG" ]; then
  "$tool" --bootstrap-server "$KBOOT" --consumer.config "$KCFG" --topic %s --messages %d --timeout 15000
else
  "$tool" --bootstrap-server "$KBOOT" --topic %s --messages %d --timeout 15000
fi`, ShellQuote(req.Topic), req.NumRecords, ShellQuote(req.Topic), req.NumRecords)
	} else {
		body = fmt.Sprintf(`
tool=$(ktool kafka-producer-perf-test) || exit 127
if [ -n "$KCFG" ]; then
  "$tool" --topic %s --num-records %d --record-size %d --throughput %d --producer-props bootstrap.servers="$KBOOT" --producer.config "$KCFG"
else
  "$tool" --topic %s --num-records %d --record-size %d --throughput %d --producer-props bootstrap.servers="$KBOOT"
fi`, ShellQuote(req.Topic), req.NumRecords, req.RecordSize, req.Throughput, ShellQuote(req.Topic), req.NumRecords, req.RecordSize, req.Throughput)
	}

	res, err := m.runKafka(ctx, conn, body, "", 90*time.Second)
	if err != nil {
		return nil, err
	}
	out := ParseKafkaPerfOutput(req.Mode, req.Topic, res.Stdout)
	out.DurationMs = res.DurationMs
	return out, nil
}

var reProdPerf = regexp.MustCompile(`(\d+)\s+records sent,\s+([0-9.]+)\s+records/sec\s+\(([0-9.]+)\s+MB/sec\),\s+([0-9.]+)\s+ms avg latency,\s+([0-9.]+)\s+ms max latency(?:,\s+([0-9.]+)\s+ms 50th,\s+([0-9.]+)\s+ms 95th,\s+([0-9.]+)\s+ms 99th)?`)

func ParseKafkaPerfOutput(mode, topic, output string) *model.KafkaBenchResult {
	res := &model.KafkaBenchResult{
		Mode:       mode,
		Topic:      topic,
		RawSummary: strings.TrimSpace(output),
	}
	lines := strings.Split(strings.TrimSpace(output), "\n")
	if mode == "producer" {
		// Last matching line contains the overall summary
		for i := len(lines) - 1; i >= 0; i-- {
			if m := reProdPerf.FindStringSubmatch(lines[i]); len(m) >= 6 {
				res.Records, _ = strconv.ParseInt(m[1], 10, 64)
				res.RecordsPerSec, _ = strconv.ParseFloat(m[2], 64)
				res.MBPerSec, _ = strconv.ParseFloat(m[3], 64)
				res.AvgLatencyMs, _ = strconv.ParseFloat(m[4], 64)
				res.MaxLatencyMs, _ = strconv.ParseFloat(m[5], 64)
				if len(m) >= 9 && m[6] != "" {
					res.P50Ms, _ = strconv.ParseFloat(m[6], 64)
					res.P95Ms, _ = strconv.ParseFloat(m[7], 64)
					res.P99Ms, _ = strconv.ParseFloat(m[8], 64)
				}
				res.RawSummary = strings.TrimSpace(lines[i])
				break
			}
		}
	} else {
		// Consumer perf test prints CSV header + CSV data row
		for i := len(lines) - 1; i >= 0; i-- {
			line := strings.TrimSpace(lines[i])
			if line == "" || strings.HasPrefix(line, "start.time") {
				continue
			}
			cols := strings.Split(line, ",")
			if len(cols) >= 6 {
				res.MBPerSec, _ = strconv.ParseFloat(strings.TrimSpace(cols[3]), 64)
				res.Records, _ = strconv.ParseInt(strings.TrimSpace(cols[4]), 10, 64)
				res.RecordsPerSec, _ = strconv.ParseFloat(strings.TrimSpace(cols[5]), 64)
				res.RawSummary = line
				break
			}
		}
	}
	return res
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
