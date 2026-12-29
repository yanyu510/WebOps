package firewall

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"webops/internal/i18n"
	"webops/internal/model"
)

var (
	counterRe      = regexp.MustCompile(`^\[(\d+):(\d+)\]\s*(.*)$`)
	chainHeaderRe  = regexp.MustCompile(`^:(\S+)\s+(\S+)\s+\[(\d+):(\d+)\]`)
	ssPidRe        = regexp.MustCompile(`"([^"]+)",pid=(\d+)`)
	dockerPortRe   = regexp.MustCompile(`(?:(\[?[0-9a-fA-F.:]+\]?):)?(\d+)(?:-\d+)?->(\d+)(?:-\d+)?/(tcp|udp)`)
	richPortRe     = regexp.MustCompile(`port\s+port="([^"]+)"\s+protocol="([^"]+)"`)
	richSrcRe      = regexp.MustCompile(`source\s+address="([^"]+)"`)
	nftTableRe     = regexp.MustCompile(`^table\s+(\S+)\s+(\S+)\s*\{`)
	nftChainRe     = regexp.MustCompile(`^chain\s+(\S+)\s*\{`)
	nftSetRe       = regexp.MustCompile(`^set\s+(\S+)\s*\{`)
	nftHookRe      = regexp.MustCompile(`type\s+(\S+)\s+hook\s+(\S+)\s+priority\s+([^;]+?)(?:;\s*policy\s+(\S+))?;`)
	nftHandleRe    = regexp.MustCompile(`#\s*handle\s+(\d+)\s*$`)
	nftCounterRe   = regexp.MustCompile(`counter\s+packets\s+(\d+)\s+bytes\s+(\d+)`)
	nftCommentRe   = regexp.MustCompile(`comment\s+"([^"]*)"`)
	nftSaddrRe     = regexp.MustCompile(`(?:ip6?\s+)?saddr\s+(\{[^}]+\}|\S+)`)
	nftDaddrRe     = regexp.MustCompile(`(?:ip6?\s+)?daddr\s+(\{[^}]+\}|\S+)`)
	nftProtoPortRe = regexp.MustCompile(`\b(tcp|udp)\s+dport\s+(\{[^}]+\}|\S+)`)
	nftIifRe        = regexp.MustCompile(`iifname\s+"?([^"\s;]+)"?`)
	nftOifRe        = regexp.MustCompile(`oifname\s+"?([^"\s;]+)"?`)
	nftStateRe      = regexp.MustCompile(`ct\s+state\s+(\{[^}]+\}|\S+)`)
	dynIfaceTokenRe = regexp.MustCompile(`^(docker0|br-[0-9a-f]{6,}|veth[0-9a-zA-Z]+|cni\d*|flannel\.?\d*|weave|cali\S*|cilium_\S*|podman\d*)$`)
)

// ClassifyManagedChain identifies auto-managed chains owned by Docker, Kubernetes, or CNI plugins.
// Note: DOCKER-USER is intentionally editable (returns "").
func ClassifyManagedChain(name string) string {
	upper := strings.ToUpper(strings.TrimSpace(name))
	switch {
	case upper == "DOCKER-USER":
		return ""
	case upper == "DOCKER" || strings.HasPrefix(upper, "DOCKER-"):
		return "docker"
	case strings.HasPrefix(upper, "KUBE-"):
		return "k8s"
	case strings.HasPrefix(name, "cali-") ||
		strings.HasPrefix(upper, "FLANNEL-") ||
		strings.HasPrefix(upper, "CNI-") ||
		strings.HasPrefix(upper, "WEAVE-") ||
		strings.HasPrefix(upper, "CILIUM_"):
		return "cni"
	default:
		return ""
	}
}

// isDynamicManagedIPTablesRule reports whether an iptables rule line is dynamically maintained
// by Docker / K8s / CNI (e.g. DOCKER* chains, FORWARD/PREROUTING/POSTROUTING jumps to DOCKER*,
// rules bound to docker0/br-*/veth*/cni* bridges, or Docker container hairpin MASQUERADE).
// User-managed DOCKER-USER rules and manual non-Docker nat/filter rules return false (preserved).
func isDynamicManagedIPTablesRule(table, line string) bool {
	if !strings.HasPrefix(line, "-A ") {
		return false
	}
	fields := strings.Fields(line)
	if len(fields) < 2 {
		return false
	}
	chain := fields[1]
	if ClassifyManagedChain(chain) != "" {
		return true
	}
	if chain == "DOCKER-USER" {
		return false
	}

	var jumpTarget, srcSpec, dstSpec string
	for i := 2; i < len(fields); i++ {
		switch fields[i] {
		case "-j", "--jump", "-g", "--goto":
			if i+1 < len(fields) {
				jumpTarget = fields[i+1]
				i++
			}
		case "-i", "--in-interface", "-o", "--out-interface":
			if i+1 < len(fields) {
				iface := strings.TrimPrefix(fields[i+1], "!")
				if dynIfaceTokenRe.MatchString(iface) {
					return true
				}
				i++
			}
		case "-s", "--source":
			if i+1 < len(fields) {
				srcSpec = fields[i+1]
				i++
			}
		case "-d", "--destination":
			if i+1 < len(fields) {
				dstSpec = fields[i+1]
				i++
			}
		}
	}
	if jumpTarget != "" && ClassifyManagedChain(jumpTarget) != "" {
		return true
	}
	// Docker per-container hairpin MASQUERADE in nat/POSTROUTING: -s X/32 -d X/32 ... -j MASQUERADE
	if table == "nat" && chain == "POSTROUTING" && strings.EqualFold(jumpTarget, "MASQUERADE") &&
		srcSpec != "" && srcSpec == dstSpec && strings.HasSuffix(srcSpec, "/32") {
		return true
	}
	return false
}

// ParseIPTablesSave parses `iptables-save -c` output into structured chains and rules.
func ParseIPTablesSave(raw string) []model.IPTablesChain {
	chains := make([]model.IPTablesChain, 0)
	chainIdx := make(map[string]int) // table/chain -> index in chains
	curTable := "filter"

	ensureChain := func(table, name string) int {
		key := table + "/" + name
		if idx, ok := chainIdx[key]; ok {
			return idx
		}
		managedBy := ClassifyManagedChain(name)
		chains = append(chains, model.IPTablesChain{
			Table:           table,
			Name:            name,
			Policy:          "-",
			IsDockerManaged: managedBy == "docker",
			ManagedBy:       managedBy,
			Rules:           make([]model.IPTablesRule, 0),
		})
		idx := len(chains) - 1
		chainIdx[key] = idx
		return idx
	}

	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || line == "COMMIT" {
			continue
		}
		if strings.HasPrefix(line, "*") {
			curTable = strings.TrimPrefix(line, "*")
			continue
		}
		if m := chainHeaderRe.FindStringSubmatch(line); len(m) == 5 {
			idx := ensureChain(curTable, m[1])
			chains[idx].Policy = m[2]
			chains[idx].Packets, _ = strconv.ParseInt(m[3], 10, 64)
			chains[idx].Bytes, _ = strconv.ParseInt(m[4], 10, 64)
			continue
		}

		var pkts, bytesCnt int64
		body := line
		if m := counterRe.FindStringSubmatch(line); len(m) == 4 {
			pkts, _ = strconv.ParseInt(m[1], 10, 64)
			bytesCnt, _ = strconv.ParseInt(m[2], 10, 64)
			body = strings.TrimSpace(m[3])
		}
		if !strings.HasPrefix(body, "-A ") {
			continue
		}
		rest := strings.TrimSpace(strings.TrimPrefix(body, "-A "))
		sp := strings.IndexByte(rest, ' ')
		if sp <= 0 {
			continue
		}
		chainName := rest[:sp]
		spec := strings.TrimSpace(rest[sp+1:])
		idx := ensureChain(curTable, chainName)
		rule := parseIPTablesRuleSpec(curTable, chainName, len(chains[idx].Rules)+1, pkts, bytesCnt, spec)
		chains[idx].Rules = append(chains[idx].Rules, rule)
	}
	return chains
}

func tokenizeShellArgs(s string) []string {
	var out []string
	var cur strings.Builder
	inQuote := byte(0)
	escaped := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			cur.WriteByte(c)
			escaped = false
			continue
		}
		if c == '\\' && inQuote != '\'' {
			escaped = true
			continue
		}
		if inQuote != 0 {
			if c == inQuote {
				inQuote = 0
			} else {
				cur.WriteByte(c)
			}
			continue
		}
		if c == '"' || c == '\'' {
			inQuote = c
			continue
		}
		if c == ' ' || c == '\t' {
			if cur.Len() > 0 {
				out = append(out, cur.String())
				cur.Reset()
			}
			continue
		}
		cur.WriteByte(c)
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}

func parseIPTablesRuleSpec(table, chain string, index int, pkts, bytesCnt int64, spec string) model.IPTablesRule {
	r := model.IPTablesRule{
		Index:    index,
		Table:    table,
		Chain:    chain,
		Packets:  pkts,
		Bytes:    bytesCnt,
		Protocol: "all",
		Source:   "0.0.0.0/0",
		Dest:     "0.0.0.0/0",
		RawSpec:  spec,
	}
	tokens := tokenizeShellArgs(spec)
	var extras []string
	negated := false

	for i := 0; i < len(tokens); i++ {
		tok := tokens[i]
		if tok == "!" {
			negated = true
			continue
		}
		prefix := ""
		if negated {
			prefix = "! "
			negated = false
		}
		next := func() string {
			if i+1 < len(tokens) {
				i++
				return tokens[i]
			}
			return ""
		}
		switch tok {
		case "-p", "--protocol":
			r.Protocol = prefix + next()
		case "-s", "--source":
			r.Source = prefix + next()
		case "-d", "--destination":
			r.Dest = prefix + next()
		case "-i", "--in-interface":
			r.InIface = prefix + next()
		case "-o", "--out-interface":
			r.OutIface = prefix + next()
		case "--dport", "--dports", "--ctorigdstport":
			r.DPort = prefix + next()
		case "--sport", "--sports":
			r.SPort = prefix + next()
		case "--ctstate", "--state":
			r.State = next()
		case "--comment":
			r.Comment = next()
		case "-j", "--jump":
			r.Target = next()
		case "-m", "--match":
			mod := next()
			if mod != "tcp" && mod != "udp" && mod != "conntrack" && mod != "state" && mod != "comment" && mod != "multiport" {
				extras = append(extras, "-m "+mod)
			}
		default:
			if strings.HasPrefix(tok, "--") && i+1 < len(tokens) && !strings.HasPrefix(tokens[i+1], "-") {
				extras = append(extras, prefix+tok+" "+next())
			} else {
				extras = append(extras, prefix+tok)
			}
		}
	}
	if len(extras) > 0 {
		r.Extra = strings.Join(extras, " ")
	}
	return r
}

// ParseFirewalldZones parses `firewall-cmd --list-all-zones`, `--get-default-zone`, `--get-active-zones`.
func ParseFirewalldZones(rawZones, defaultZone, activeZones string) []model.FirewalldZone {
	defaultZone = strings.TrimSpace(defaultZone)
	activeSet := make(map[string]bool)
	for _, line := range strings.Split(activeZones, "\n") {
		if line == "" || strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") {
			continue
		}
		z := strings.TrimSpace(line)
		if z != "" {
			activeSet[z] = true
		}
	}

	zones := make([]model.FirewalldZone, 0)
	var cur *model.FirewalldZone
	inRich := false

	flush := func() {
		if cur != nil {
			zones = append(zones, *cur)
			cur = nil
		}
	}

	for _, rawLine := range strings.Split(rawZones, "\n") {
		trimmed := strings.TrimSpace(rawLine)
		if trimmed == "" {
			continue
		}
		if !strings.HasPrefix(rawLine, " ") && !strings.HasPrefix(rawLine, "\t") {
			flush()
			inRich = false
			name := trimmed
			isActive := false
			isDefault := false
			if idx := strings.IndexByte(name, ' '); idx > 0 {
				meta := name[idx:]
				name = name[:idx]
				if strings.Contains(meta, "active") {
					isActive = true
				}
				if strings.Contains(meta, "default") {
					isDefault = true
				}
			}
			if activeSet[name] {
				isActive = true
			}
			if name == defaultZone {
				isDefault = true
			}
			cur = &model.FirewalldZone{
				Name:         name,
				Active:       isActive,
				Default:      isDefault,
				Target:       "default",
				Interfaces:   []string{},
				Sources:      []string{},
				Services:     []string{},
				Ports:        []string{},
				ForwardPorts: []string{},
				RichRules:    []string{},
			}
			continue
		}
		if cur == nil {
			continue
		}
		if inRich && strings.HasPrefix(trimmed, "rule ") {
			cur.RichRules = append(cur.RichRules, trimmed)
			continue
		}
		inRich = false
		colon := strings.IndexByte(trimmed, ':')
		if colon <= 0 {
			continue
		}
		key := strings.TrimSpace(trimmed[:colon])
		val := strings.TrimSpace(trimmed[colon+1:])
		fields := func(v string) []string {
			if v == "" {
				return []string{}
			}
			return strings.Fields(v)
		}
		switch key {
		case "target":
			cur.Target = val
		case "interfaces":
			cur.Interfaces = fields(val)
		case "sources":
			cur.Sources = fields(val)
		case "services":
			cur.Services = fields(val)
		case "ports":
			cur.Ports = fields(val)
		case "forward-ports":
			if val != "" {
				cur.ForwardPorts = append(cur.ForwardPorts, val)
			}
		case "masquerade":
			cur.Masquerade = strings.EqualFold(val, "yes") || strings.EqualFold(val, "true")
		case "rich rules":
			inRich = true
			if val != "" {
				cur.RichRules = append(cur.RichRules, val)
			}
		}
	}
	flush()

	// Sort default & active zones first for better UX
	sort.SliceStable(zones, func(i, j int) bool {
		if zones[i].Default != zones[j].Default {
			return zones[i].Default
		}
		if zones[i].Active != zones[j].Active {
			return zones[i].Active
		}
		return zones[i].Name < zones[j].Name
	})
	return zones
}

// ParseNFTablesRuleset parses `nft -a list ruleset` output into structured tables, chains, sets, and rules.
func ParseNFTablesRuleset(raw string) []model.NFTablesTable {
	tables := make([]model.NFTablesTable, 0)
	var curTable *model.NFTablesTable
	var curChain *model.NFTablesChain
	var curSet *model.NFTablesSet
	braceDepth := 0

	flushChain := func() {
		if curTable != nil && curChain != nil {
			curTable.Chains = append(curTable.Chains, *curChain)
			curChain = nil
		}
	}
	flushSet := func() {
		if curTable != nil && curSet != nil {
			curTable.Sets = append(curTable.Sets, *curSet)
			curSet = nil
		}
	}
	flushTable := func() {
		flushChain()
		flushSet()
		if curTable != nil {
			curTable.ManagedBy = classifyNFTTable(*curTable)
			tables = append(tables, *curTable)
			curTable = nil
		}
	}

	for _, rawLine := range strings.Split(raw, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		if m := nftTableRe.FindStringSubmatch(line); len(m) == 3 {
			flushTable()
			curTable = &model.NFTablesTable{
				Family: m[1],
				Name:   m[2],
				Chains: []model.NFTablesChain{},
				Sets:   []model.NFTablesSet{},
			}
			braceDepth = 1
			continue
		}
		if curTable == nil {
			continue
		}
		if line == "}" {
			if curChain != nil && braceDepth == 2 {
				flushChain()
				braceDepth = 1
				continue
			}
			if curSet != nil && braceDepth == 2 {
				flushSet()
				braceDepth = 1
				continue
			}
			if braceDepth <= 1 {
				flushTable()
				braceDepth = 0
				continue
			}
			braceDepth--
			continue
		}
		if braceDepth == 1 {
			if m := nftChainRe.FindStringSubmatch(line); len(m) == 2 {
				flushChain()
				flushSet()
				curChain = &model.NFTablesChain{
					Family: curTable.Family,
					Table:  curTable.Name,
					Name:   m[1],
					Rules:  []model.NFTablesRule{},
				}
				braceDepth = 2
				continue
			}
			if m := nftSetRe.FindStringSubmatch(line); len(m) == 2 {
				flushChain()
				flushSet()
				curSet = &model.NFTablesSet{
					Name:     m[1],
					Elements: []string{},
				}
				braceDepth = 2
				continue
			}
		}

		if curSet != nil {
			if strings.HasPrefix(line, "type ") {
				curSet.Type = strings.TrimSpace(strings.TrimPrefix(line, "type "))
			} else if strings.Contains(line, "elements =") {
				if idx := strings.IndexByte(line, '{'); idx >= 0 {
					inner := strings.Trim(line[idx:], "{} ")
					for _, el := range strings.Split(inner, ",") {
						el = strings.TrimSpace(el)
						if el != "" {
							curSet.Elements = append(curSet.Elements, el)
						}
					}
				}
			}
			continue
		}

		if curChain != nil {
			if m := nftHookRe.FindStringSubmatch(line); len(m) >= 4 {
				curChain.Type = m[1]
				curChain.Hook = m[2]
				curChain.Priority = strings.TrimSpace(m[3])
				if len(m) >= 5 && m[4] != "" {
					curChain.Policy = m[4]
				}
				continue
			}
			// Skip pure comments or map/chain metadata
			if strings.HasPrefix(line, "#") {
				continue
			}
			rule := parseNFTablesRuleLine(curTable.Family, curTable.Name, curChain.Name, line)
			curChain.Rules = append(curChain.Rules, rule)
		}
	}
	flushTable()

	// Sort editable user tables first, then firewalld, docker, k8s
	sort.SliceStable(tables, func(i, j int) bool {
		rank := func(m string) int {
			switch m {
			case "":
				return 0
			case "firewalld":
				return 1
			case "docker":
				return 2
			case "k8s", "cni":
				return 3
			default:
				return 4
			}
		}
		if rank(tables[i].ManagedBy) != rank(tables[j].ManagedBy) {
			return rank(tables[i].ManagedBy) < rank(tables[j].ManagedBy)
		}
		return tables[i].Family+tables[i].Name < tables[j].Family+tables[j].Name
	})
	return tables
}

func classifyNFTTable(tbl model.NFTablesTable) string {
	lowerName := strings.ToLower(tbl.Name)
	switch {
	case lowerName == "firewalld":
		return "firewalld"
	case strings.Contains(lowerName, "kube") || strings.HasPrefix(lowerName, "k8s"):
		return "k8s"
	case strings.Contains(lowerName, "calico") || strings.Contains(lowerName, "cilium") || strings.Contains(lowerName, "flannel"):
		return "cni"
	}
	hasDocker := false
	hasK8s := false
	hasCNI := false
	for _, ch := range tbl.Chains {
		switch ClassifyManagedChain(ch.Name) {
		case "docker":
			hasDocker = true
		case "k8s":
			hasK8s = true
		case "cni":
			hasCNI = true
		}
	}
	if hasK8s {
		return "k8s"
	}
	if hasCNI {
		return "cni"
	}
	if hasDocker {
		return "docker"
	}
	return ""
}

// BuildSafeNFTUserTableRestore builds an atomic `nft -f` script that restores ONLY
// editable user tables (ManagedBy == "") from snapRaw without issuing a global
// `flush ruleset` and without disturbing firewalld, Docker, or K8s/CNI tables.
func BuildSafeNFTUserTableRestore(snapRaw string, curTables []model.NFTablesTable) string {
	type rawBlock struct {
		family string
		name   string
		text   string
	}
	blocks := make([]rawBlock, 0)
	var curFam, curName string
	var buf strings.Builder
	depth := 0

	flushBlock := func() {
		if curFam != "" && curName != "" {
			blocks = append(blocks, rawBlock{
				family: curFam,
				name:   curName,
				text:   strings.TrimSpace(buf.String()),
			})
		}
		curFam, curName = "", ""
		buf.Reset()
		depth = 0
	}

	for _, rawLine := range strings.Split(snapRaw, "\n") {
		trim := strings.TrimSpace(rawLine)
		if depth == 0 {
			if m := nftTableRe.FindStringSubmatch(trim); len(m) == 3 {
				curFam, curName = m[1], m[2]
				depth = 1
				buf.WriteString(rawLine)
				buf.WriteByte('\n')
			}
			continue
		}
		cleanLine := nftHandleRe.ReplaceAllString(rawLine, "")
		buf.WriteString(cleanLine)
		buf.WriteByte('\n')
		// Track brace depth (outside comments)
		noComment := cleanLine
		if idx := strings.IndexByte(noComment, '#'); idx >= 0 {
			noComment = noComment[:idx]
		}
		depth += strings.Count(noComment, "{") - strings.Count(noComment, "}")
		if depth <= 0 {
			flushBlock()
		}
	}
	if depth > 0 {
		flushBlock()
	}

	targetKeys := make(map[string]bool)
	var out strings.Builder
	for _, blk := range blocks {
		parsed := ParseNFTablesRuleset(blk.text)
		if len(parsed) == 0 || parsed[0].ManagedBy != "" {
			continue
		}
		key := blk.family + "/" + blk.name
		targetKeys[key] = true
		out.WriteString(fmt.Sprintf("add table %s %s\n", blk.family, blk.name))
		out.WriteString(fmt.Sprintf("flush table %s %s\n", blk.family, blk.name))
		out.WriteString(blk.text)
		out.WriteString("\n")
	}

	// Remove any currently-active editable user tables that did not exist in target snapshot
	for _, ct := range curTables {
		if ct.ManagedBy != "" {
			continue
		}
		key := ct.Family + "/" + ct.Name
		if !targetKeys[key] {
			out.WriteString(fmt.Sprintf("delete table %s %s\n", ct.Family, ct.Name))
		}
	}
	return strings.TrimSpace(out.String())
}

func parseNFTablesRuleLine(family, table, chain, line string) model.NFTablesRule {
	r := model.NFTablesRule{
		Family:   family,
		Table:    table,
		Chain:    chain,
		Protocol: "all",
		Source:   "any",
		Dest:     "any",
	}
	expr := line
	if m := nftHandleRe.FindStringSubmatch(expr); len(m) == 2 {
		r.Handle, _ = strconv.Atoi(m[1])
		expr = strings.TrimSpace(nftHandleRe.ReplaceAllString(expr, ""))
	}
	r.RawExpr = expr

	if m := nftCounterRe.FindStringSubmatch(expr); len(m) == 3 {
		r.Packets, _ = strconv.ParseInt(m[1], 10, 64)
		r.Bytes, _ = strconv.ParseInt(m[2], 10, 64)
	}
	if m := nftCommentRe.FindStringSubmatch(expr); len(m) == 2 {
		r.Comment = m[1]
	}
	if m := nftSaddrRe.FindStringSubmatch(expr); len(m) == 2 {
		r.Source = cleanNFTSetToken(m[1])
	}
	if m := nftDaddrRe.FindStringSubmatch(expr); len(m) == 2 {
		r.Dest = cleanNFTSetToken(m[1])
	}
	if m := nftProtoPortRe.FindStringSubmatch(expr); len(m) == 3 {
		r.Protocol = m[1]
		r.DPort = cleanNFTSetToken(m[2])
	} else if strings.Contains(expr, " icmp ") || strings.HasPrefix(expr, "icmp ") || strings.Contains(expr, "icmpv6") {
		r.Protocol = "icmp"
	} else if strings.Contains(expr, "meta l4proto tcp") {
		r.Protocol = "tcp"
	} else if strings.Contains(expr, "meta l4proto udp") {
		r.Protocol = "udp"
	}
	if m := nftIifRe.FindStringSubmatch(expr); len(m) == 2 {
		r.InIface = m[1]
	}
	if m := nftOifRe.FindStringSubmatch(expr); len(m) == 2 {
		r.OutIface = m[1]
	}
	if m := nftStateRe.FindStringSubmatch(expr); len(m) == 2 {
		r.State = cleanNFTSetToken(m[1])
	}

	// Determine verdict / action
	cleanNoComment := nftCommentRe.ReplaceAllString(expr, "")
	fields := strings.Fields(cleanNoComment)
	for i := len(fields) - 1; i >= 0; i-- {
		w := strings.ToLower(fields[i])
		switch w {
		case "accept", "drop", "reject", "return", "masquerade", "dnat", "snat", "continue":
			r.Action = w
			return r
		case "jump", "goto":
			if i+1 < len(fields) {
				r.Action = w + " " + fields[i+1]
			} else {
				r.Action = w
			}
			return r
		}
	}
	return r
}

func cleanNFTSetToken(s string) string {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "{") && strings.HasSuffix(s, "}") {
		inner := strings.TrimSpace(s[1 : len(s)-1])
		parts := strings.Split(inner, ",")
		for i := range parts {
			parts[i] = strings.TrimSpace(parts[i])
		}
		return strings.Join(parts, ",")
	}
	return s
}

// ParseDockerPorts parses `docker ps --format '{{.ID}}\t{{.Names}}\t{{.Image}}\t{{.Ports}}'`.
func ParseDockerPorts(raw string) []model.DockerPortMapping {
	out := make([]model.DockerPortMapping, 0)
	seen := make(map[string]bool)
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.Split(line, "\t")
		if len(parts) < 4 {
			continue
		}
		cid, cname, img, portsStr := strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1]), strings.TrimSpace(parts[2]), strings.TrimSpace(parts[3])
		if portsStr == "" {
			continue
		}
		for _, seg := range strings.Split(portsStr, ",") {
			seg = strings.TrimSpace(seg)
			m := dockerPortRe.FindStringSubmatch(seg)
			if len(m) != 5 {
				continue
			}
			hostIP := strings.Trim(m[1], "[]")
			if hostIP == "" {
				hostIP = "0.0.0.0"
			}
			hp, _ := strconv.Atoi(m[2])
			cp, _ := strconv.Atoi(m[3])
			proto := strings.ToLower(m[4])
			key := fmt.Sprintf("%s:%s:%d:%s", cid, hostIP, hp, proto)
			if seen[key] {
				continue
			}
			seen[key] = true
			isPublic := hostIP == "0.0.0.0" || hostIP == "::"
			out = append(out, model.DockerPortMapping{
				ContainerID:   cid,
				ContainerName: cname,
				Image:         img,
				HostIP:        hostIP,
				HostPort:      hp,
				ContainerPort: cp,
				Protocol:      proto,
				PublicBypass:  isPublic,
			})
		}
	}
	return out
}

// ParseInterfacesAndRoutes parses Linux (`ip -o addr show` / `ip route show`) or macOS (`ifconfig -a` / `netstat -rn`).
func ParseInterfacesAndRoutes(rawAddr, rawRoute string) ([]model.NetInterfaceInfo, []model.NetRouteInfo) {
	var ifaces []model.NetInterfaceInfo
	if strings.Contains(rawAddr, "FORMAT=DARWIN_IFCONFIG") {
		ifaces = parseDarwinIfconfig(rawAddr)
	} else {
		ifaceMap := make(map[string]*model.NetInterfaceInfo)
		order := make([]string, 0)
		getIface := func(name string) *model.NetInterfaceInfo {
			if v, ok := ifaceMap[name]; ok {
				return v
			}
			v := &model.NetInterfaceInfo{
				Name:  name,
				State: "UNKNOWN",
				IPv4:  []string{},
				IPv6:  []string{},
			}
			ifaceMap[name] = v
			order = append(order, name)
			return v
		}

		for _, line := range strings.Split(rawAddr, "\n") {
			fields := strings.Fields(line)
			if len(fields) < 4 {
				continue
			}
			// format: 2: eth0    inet 10.0.0.5/24 ...
			name := strings.TrimSuffix(fields[1], ":")
			if idx := strings.IndexByte(name, '@'); idx > 0 {
				name = name[:idx]
			}
			ifc := getIface(name)
			family := fields[2]
			switch family {
			case "inet":
				ifc.IPv4 = append(ifc.IPv4, fields[3])
				ifc.State = "UP"
			case "inet6":
				ifc.IPv6 = append(ifc.IPv6, fields[3])
			default:
				// Also handle `ip -o link show` lines if included
				for i := 0; i < len(fields)-1; i++ {
					switch fields[i] {
					case "mtu":
						ifc.MTU, _ = strconv.Atoi(fields[i+1])
					case "state":
						ifc.State = fields[i+1]
					case "link/ether":
						ifc.MAC = fields[i+1]
					}
				}
			}
		}

		ifaces = make([]model.NetInterfaceInfo, 0, len(order))
		for _, name := range order {
			ifaces = append(ifaces, *ifaceMap[name])
		}
	}

	var routes []model.NetRouteInfo
	if strings.Contains(rawRoute, "FORMAT=DARWIN_NETSTAT_RN") {
		routes = parseDarwinRoutes(rawRoute)
	} else {
		routes = make([]model.NetRouteInfo, 0)
		for _, line := range strings.Split(rawRoute, "\n") {
			fields := strings.Fields(line)
			if len(fields) == 0 {
				continue
			}
			rt := model.NetRouteInfo{Destination: fields[0]}
			for i := 1; i < len(fields)-1; i++ {
				switch fields[i] {
				case "via":
					rt.Gateway = fields[i+1]
				case "dev":
					rt.Device = fields[i+1]
				case "proto":
					rt.Protocol = fields[i+1]
				case "metric":
					rt.Metric, _ = strconv.Atoi(fields[i+1])
				}
			}
			routes = append(routes, rt)
		}
	}
	return ifaces, routes
}

func hexNetmaskToPrefix(maskHex string) int {
	clean := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(maskHex)), "0x")
	v, err := strconv.ParseUint(clean, 16, 32)
	if err != nil {
		return 0
	}
	ones := 0
	for i := 31; i >= 0; i-- {
		if (v & (1 << uint(i))) != 0 {
			ones++
		} else {
			break
		}
	}
	return ones
}

func parseDarwinIfconfig(raw string) []model.NetInterfaceInfo {
	var list []model.NetInterfaceInfo
	var cur *model.NetInterfaceInfo
	flush := func() {
		if cur != nil {
			list = append(list, *cur)
			cur = nil
		}
	}
	for _, rawLine := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		trimmed := strings.TrimSpace(rawLine)
		if trimmed == "" || strings.HasPrefix(trimmed, "FORMAT=") {
			continue
		}
		if !strings.HasPrefix(rawLine, " ") && !strings.HasPrefix(rawLine, "\t") {
			colon := strings.IndexByte(rawLine, ':')
			if colon <= 0 {
				continue
			}
			flush()
			name := strings.TrimSpace(rawLine[:colon])
			rest := rawLine[colon+1:]
			state := "DOWN"
			if strings.Contains(rest, "<UP,") || strings.Contains(rest, ",UP,") || strings.Contains(rest, ",UP>") || strings.Contains(rest, "<UP>") {
				state = "UP"
			}
			mtu := 0
			fields := strings.Fields(rest)
			for i := 0; i < len(fields)-1; i++ {
				if fields[i] == "mtu" {
					mtu, _ = strconv.Atoi(fields[i+1])
				}
			}
			cur = &model.NetInterfaceInfo{
				Name:  name,
				State: state,
				MTU:   mtu,
				IPv4:  []string{},
				IPv6:  []string{},
			}
			continue
		}
		if cur == nil {
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) < 2 {
			continue
		}
		switch fields[0] {
		case "ether":
			cur.MAC = fields[1]
		case "status:":
			if strings.EqualFold(fields[1], "active") {
				cur.State = "UP"
			} else if strings.EqualFold(fields[1], "inactive") && len(cur.IPv4) == 0 && len(cur.IPv6) == 0 {
				cur.State = "DOWN"
			}
		case "inet":
			ip := fields[1]
			prefix := 0
			for i := 2; i < len(fields)-1; i++ {
				if fields[i] == "netmask" {
					prefix = hexNetmaskToPrefix(fields[i+1])
					break
				}
			}
			if prefix > 0 {
				cur.IPv4 = append(cur.IPv4, fmt.Sprintf("%s/%d", ip, prefix))
			} else {
				cur.IPv4 = append(cur.IPv4, ip)
			}
		case "inet6":
			ip6 := fields[1]
			if pct := strings.IndexByte(ip6, '%'); pct >= 0 {
				ip6 = ip6[:pct]
			}
			prefix := ""
			for i := 2; i < len(fields)-1; i++ {
				if fields[i] == "prefixlen" {
					prefix = fields[i+1]
					break
				}
			}
			if prefix != "" {
				cur.IPv6 = append(cur.IPv6, ip6+"/"+prefix)
			} else {
				cur.IPv6 = append(cur.IPv6, ip6)
			}
		}
	}
	flush()

	// Sort interfaces with IPv4/IPv6 addresses and UP state first so en0/lo0/utun appear at top
	sort.SliceStable(list, func(i, j int) bool {
		score := func(x model.NetInterfaceInfo) int {
			s := 0
			if len(x.IPv4) > 0 {
				s += 4
			}
			if len(x.IPv6) > 0 {
				s += 2
			}
			if x.State == "UP" {
				s += 1
			}
			return s
		}
		return score(list[i]) > score(list[j])
	})
	return list
}

func parseDarwinRoutes(raw string) []model.NetRouteInfo {
	routes := make([]model.NetRouteInfo, 0)
	for _, line := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		trim := strings.TrimSpace(line)
		if trim == "" || strings.HasPrefix(trim, "FORMAT=") ||
			strings.HasPrefix(trim, "Routing tables") ||
			strings.HasPrefix(trim, "Internet") ||
			strings.HasPrefix(trim, "Destination") {
			continue
		}
		f := strings.Fields(trim)
		if len(f) < 4 {
			continue
		}
		routes = append(routes, model.NetRouteInfo{
			Destination: f[0],
			Gateway:     f[1],
			Protocol:    f[2], // BSD route flags (UGScg, UH, etc.)
			Device:      f[3],
		})
		if len(routes) >= 200 {
			break
		}
	}
	return routes
}

var darwinProcPIDRe = regexp.MustCompile(`(.+):(\d+)$`)

func splitDarwinAddrPort(tok string) (string, int) {
	tok = strings.TrimSpace(tok)
	if tok == "" || tok == "*.*" || tok == "*" {
		return "0.0.0.0", 0
	}
	idx := strings.LastIndexByte(tok, '.')
	if idx < 0 {
		return tok, 0
	}
	host := tok[:idx]
	portStr := tok[idx+1:]
	if pct := strings.IndexByte(host, '%'); pct >= 0 {
		host = host[:pct]
	}
	if host == "*" {
		host = "0.0.0.0"
	}
	if portStr == "*" {
		return host, 0
	}
	p, _ := strconv.Atoi(portStr)
	return host, p
}

// ParseListeningAndPeers parses Linux (`ss`/`netstat`) or macOS (`netstat -anv`) sockets.
func ParseListeningAndPeers(rawListen, rawEstab string) ([]model.ListeningPortInfo, []model.TopConnectionPeer) {
	ports := make([]model.ListeningPortInfo, 0)
	seen := make(map[string]bool)

	if strings.Contains(rawListen, "FORMAT=DARWIN_NETSTAT_V") {
		for _, line := range strings.Split(strings.ReplaceAll(rawListen, "\r\n", "\n"), "\n") {
			f := strings.Fields(line)
			if len(f) < 5 {
				continue
			}
			p0 := strings.ToLower(f[0])
			isTCP := strings.HasPrefix(p0, "tcp")
			isUDP := strings.HasPrefix(p0, "udp")
			if !isTCP && !isUDP {
				continue
			}
			proto := "tcp"
			if isUDP {
				proto = "udp"
			}
			if isTCP {
				if len(f) < 6 || !strings.EqualFold(f[5], "LISTEN") {
					continue
				}
			}
			bindAddr, port := splitDarwinAddrPort(f[3])
			if port <= 0 {
				continue
			}
			key := fmt.Sprintf("%s:%s:%d", proto, bindAddr, port)
			if seen[key] {
				continue
			}
			seen[key] = true

			procStart := 9
			if isTCP {
				procStart = 10
			}
			procName := ""
			pid := 0
			if len(f) >= procStart+9 {
				procTok := strings.Join(f[procStart:len(f)-8], " ")
				if m := darwinProcPIDRe.FindStringSubmatch(procTok); len(m) == 3 {
					procName = strings.TrimSpace(m[1])
					pid, _ = strconv.Atoi(m[2])
				}
			}
			ports = append(ports, model.ListeningPortInfo{
				Protocol: proto,
				BindAddr: bindAddr,
				Port:     port,
				Process:  procName,
				PID:      pid,
			})
		}
	} else {
		for _, line := range strings.Split(rawListen, "\n") {
			fields := strings.Fields(line)
			if len(fields) < 5 {
				continue
			}
			proto := strings.ToLower(fields[0])
			if strings.HasPrefix(proto, "tcp") {
				proto = "tcp"
			} else if strings.HasPrefix(proto, "udp") {
				proto = "udp"
			} else {
				continue
			}
			local := fields[4]
			bindAddr, port := splitHostPortLoose(local)
			if port <= 0 {
				continue
			}
			key := fmt.Sprintf("%s:%s:%d", proto, bindAddr, port)
			if seen[key] {
				continue
			}
			seen[key] = true

			procName := ""
			pid := 0
			if len(fields) >= 7 {
				procCol := strings.Join(fields[6:], " ")
				if m := ssPidRe.FindStringSubmatch(procCol); len(m) == 3 {
					procName = m[1]
					pid, _ = strconv.Atoi(m[2])
				}
			}
			ports = append(ports, model.ListeningPortInfo{
				Protocol: proto,
				BindAddr: bindAddr,
				Port:     port,
				Process:  procName,
				PID:      pid,
			})
		}
	}

	sort.Slice(ports, func(i, j int) bool {
		if ports[i].Port != ports[j].Port {
			return ports[i].Port < ports[j].Port
		}
		return ports[i].Protocol < ports[j].Protocol
	})

	// Aggregate top remote connection peers
	peerCount := make(map[string]int)
	peerPorts := make(map[string]map[int]bool)
	if strings.Contains(rawEstab, "FORMAT=DARWIN_NETSTAT_V") {
		for _, line := range strings.Split(strings.ReplaceAll(rawEstab, "\r\n", "\n"), "\n") {
			f := strings.Fields(line)
			if len(f) < 6 || !strings.HasPrefix(strings.ToLower(f[0]), "tcp") {
				continue
			}
			_, localPort := splitDarwinAddrPort(f[3])
			remoteIP, _ := splitDarwinAddrPort(f[4])
			if remoteIP == "" || remoteIP == "127.0.0.1" || remoteIP == "::1" || remoteIP == "*" || remoteIP == "0.0.0.0" {
				continue
			}
			peerCount[remoteIP]++
			if peerPorts[remoteIP] == nil {
				peerPorts[remoteIP] = make(map[int]bool)
			}
			if localPort > 0 {
				peerPorts[remoteIP][localPort] = true
			}
		}
	} else {
		for _, line := range strings.Split(rawEstab, "\n") {
			fields := strings.Fields(line)
			if len(fields) < 4 {
				continue
			}
			// Supported formats:
			// 1) ss -H -nt state established (4 cols):   Recv-Q Send-Q Local:Port Peer:Port
			// 2) ss -H -ntu state established (5 cols):  tcp Recv-Q Send-Q Local:Port Peer:Port
			// 3) ss -H -ntu (6 cols):                    tcp ESTAB Recv-Q Send-Q Local:Port Peer:Port
			// 4) netstat -ntu (6 cols):                  tcp Recv-Q Send-Q Local:Port Peer:Port ESTABLISHED
			var localIdx, peerIdx int
			switch {
			case len(fields) == 4:
				localIdx, peerIdx = 2, 3
			case len(fields) >= 6 && (fields[1] == "ESTAB" || fields[1] == "UNCONN"):
				localIdx, peerIdx = 4, 5
			case len(fields) >= 6 && strings.EqualFold(fields[5], "ESTABLISHED"):
				localIdx, peerIdx = 3, 4
			default:
				localIdx, peerIdx = 3, 4
			}
			if peerIdx >= len(fields) {
				continue
			}
			_, localPort := splitHostPortLoose(fields[localIdx])
			remoteIP, _ := splitHostPortLoose(fields[peerIdx])
			if remoteIP == "" || remoteIP == "127.0.0.1" || remoteIP == "::1" || remoteIP == "*" {
				continue
			}
			peerCount[remoteIP]++
			if peerPorts[remoteIP] == nil {
				peerPorts[remoteIP] = make(map[int]bool)
			}
			if localPort > 0 {
				peerPorts[remoteIP][localPort] = true
			}
		}
	}

	peers := make([]model.TopConnectionPeer, 0, len(peerCount))
	for ip, cnt := range peerCount {
		pList := make([]int, 0, len(peerPorts[ip]))
		for p := range peerPorts[ip] {
			pList = append(pList, p)
		}
		sort.Ints(pList)
		peers = append(peers, model.TopConnectionPeer{
			RemoteIP: ip,
			Count:    cnt,
			Ports:    pList,
		})
	}
	sort.Slice(peers, func(i, j int) bool {
		if peers[i].Count != peers[j].Count {
			return peers[i].Count > peers[j].Count
		}
		return peers[i].RemoteIP < peers[j].RemoteIP
	})
	if len(peers) > 50 {
		peers = peers[:50]
	}
	return ports, peers
}

func splitHostPortLoose(addr string) (string, int) {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return "", 0
	}
	// Strip interface suffix like 0.0.0.0%eth0:80
	lastColon := strings.LastIndexByte(addr, ':')
	if lastColon < 0 {
		return addr, 0
	}
	host := strings.Trim(addr[:lastColon], "[]")
	if pct := strings.IndexByte(host, '%'); pct >= 0 {
		host = host[:pct]
	}
	if strings.HasPrefix(strings.ToLower(host), "::ffff:") && strings.Count(host, ".") == 3 {
		host = host[len("::ffff:"):]
	}
	if host == "*" {
		host = "0.0.0.0"
	}
	port, _ := strconv.Atoi(addr[lastColon+1:])
	return host, port
}

// EvaluateExposure correlates listening ports, Docker published ports, and firewall rules
// to surface public exposure and Docker firewall-bypass risks.
func EvaluateExposure(ports []model.ListeningPortInfo, dockerPorts []model.DockerPortMapping, fw *model.FirewallState, lang string) []model.ListeningPortInfo {
	dkMap := make(map[string]model.DockerPortMapping)
	for _, dp := range dockerPorts {
		dkMap[fmt.Sprintf("%s:%d", dp.Protocol, dp.HostPort)] = dp
	}

	hasDockerUserDropForPort := func(port int, proto string) bool {
		if fw == nil {
			return false
		}
		for _, r := range fw.DockerUserRules {
			if (r.Target == "DROP" || r.Target == "REJECT") &&
				(r.Protocol == "all" || strings.EqualFold(r.Protocol, proto)) &&
				(r.DPort == "" || portMatchesSpec(port, r.DPort)) {
				return true
			}
		}
		return false
	}

	out := make([]model.ListeningPortInfo, 0, len(ports))
	seenDocker := make(map[string]bool)

	for _, p := range ports {
		item := p
		key := fmt.Sprintf("%s:%d", item.Protocol, item.Port)
		if dp, ok := dkMap[key]; ok {
			item.IsDocker = true
			item.Container = dp.ContainerName
			seenDocker[key] = true
		}

		// Loopback-only bindings are not reachable externally
		if item.BindAddr == "127.0.0.1" || item.BindAddr == "::1" || strings.HasPrefix(item.BindAddr, "127.") {
			item.Exposure = "loopback"
			item.FirewallRef = "lo"
			item.RiskLevel = "ok"
			out = append(out, item)
			continue
		}

		if item.IsDocker {
			if hasDockerUserDropForPort(item.Port, item.Protocol) {
				item.Exposure = "protected"
				item.FirewallRef = "DOCKER-USER"
				item.RiskLevel = "ok"
				item.RiskReason = i18n.L(lang, "已由 DOCKER-USER 链限制访问", "Protected by DOCKER-USER chain")
			} else {
				item.Exposure = "docker_bypass"
				item.FirewallRef = "DOCKER (DNAT)"
				item.RiskLevel = "danger"
				item.RiskReason = i18n.L(
					lang,
					"Docker 端口映射直接走 DOCKER 链，绕过宿主机 INPUT/firewalld 防火墙！建议在 DOCKER-USER 中加白名单限制。",
					"Docker published port routes via DOCKER chain, bypassing host INPUT/firewalld! Restrict in DOCKER-USER.",
				)
			}
			out = append(out, item)
			continue
		}

		// Evaluate against host firewall via packet simulation from a public IP
		if fw != nil {
			sim := SimulatePacket(fw, model.PacketSimRequest{
				SourceIP: "203.0.113.10",
				DestPort: item.Port,
				Protocol: item.Protocol,
			}, lang)
			if sim.FinalAction == "ACCEPT" {
				item.Exposure = "public"
				item.FirewallRef = sim.MatchedRule
				if item.Port == fw.SSHPort {
					item.RiskLevel = "ok"
					item.RiskReason = i18n.L(lang, "SSH 管理端口（受防锁死保护）", "SSH management port (anti-lockout protected)")
				} else if isSensitivePort(item.Port) {
					item.RiskLevel = "warn"
					item.RiskReason = i18n.L(lang, "高危内部服务端口对公网开放，建议限定来源 CIDR", "Sensitive service port exposed publicly; consider restricting source CIDR")
				} else {
					item.RiskLevel = "ok"
				}
			} else {
				item.Exposure = "protected"
				item.FirewallRef = sim.MatchedRule
				item.RiskLevel = "ok"
			}
		} else {
			item.Exposure = "public"
			item.RiskLevel = "warn"
		}
		out = append(out, item)
	}

	// Include any Docker published ports not caught by ss (e.g. rootless/userland-proxy=false)
	for _, dp := range dockerPorts {
		key := fmt.Sprintf("%s:%d", dp.Protocol, dp.HostPort)
		if seenDocker[key] {
			continue
		}
		item := model.ListeningPortInfo{
			Protocol:  dp.Protocol,
			BindAddr:  dp.HostIP,
			Port:      dp.HostPort,
			Process:   "docker-proxy",
			IsDocker:  true,
			Container: dp.ContainerName,
		}
		if dp.HostIP == "127.0.0.1" || dp.HostIP == "::1" {
			item.Exposure = "loopback"
			item.FirewallRef = "lo"
			item.RiskLevel = "ok"
		} else if hasDockerUserDropForPort(dp.HostPort, dp.Protocol) {
			item.Exposure = "protected"
			item.FirewallRef = "DOCKER-USER"
			item.RiskLevel = "ok"
		} else {
			item.Exposure = "docker_bypass"
			item.FirewallRef = "DOCKER (DNAT)"
			item.RiskLevel = "danger"
			item.RiskReason = i18n.L(
				lang,
				"Docker 端口映射直接走 DOCKER 链，绕过宿主机防火墙！建议在 DOCKER-USER 中加白名单。",
				"Docker published port routes via DOCKER chain, bypassing host firewall! Restrict in DOCKER-USER.",
			)
		}
		out = append(out, item)
	}

	sort.Slice(out, func(i, j int) bool {
		rank := func(lvl string) int {
			switch lvl {
			case "danger":
				return 0
			case "warn":
				return 1
			default:
				return 2
			}
		}
		if rank(out[i].RiskLevel) != rank(out[j].RiskLevel) {
			return rank(out[i].RiskLevel) < rank(out[j].RiskLevel)
		}
		return out[i].Port < out[j].Port
	})
	return out
}

func isSensitivePort(port int) bool {
	switch port {
	case 2375, 3306, 5432, 6379, 9200, 9300, 11211, 27017, 2379, 2380:
		return true
	}
	return false
}

// NormalizeRawBackup strips volatile timestamps, packet/byte counters, and nft handles
// so drift detection and semantic diffs only react to actual rule changes.
func NormalizeRawBackup(raw string) string {
	var lines []string
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// Strip [pkts:bytes] prefix on iptables rules
		if m := counterRe.FindStringSubmatch(line); len(m) == 4 {
			line = strings.TrimSpace(m[3])
		}
		// Strip [pkts:bytes] suffix on iptables chain headers `:INPUT ACCEPT [123:456]`
		if m := chainHeaderRe.FindStringSubmatch(line); len(m) == 5 {
			line = fmt.Sprintf(":%s %s [0:0]", m[1], m[2])
		}
		// Strip nftables `# handle N` and volatile `counter packets X bytes Y`
		line = strings.TrimSpace(nftHandleRe.ReplaceAllString(line, ""))
		line = strings.TrimSpace(nftCounterRe.ReplaceAllString(line, "counter"))
		if line == "" {
			continue
		}
		lines = append(lines, line)
	}
	return strings.Join(lines, "\n")
}

// NormalizeForDriftHash filters out ephemeral auto-managed dynamic tables, chains, and rules
// (Docker container DOCKER* chains, dynamic docker0/br-* bridge rules, firewalld docker zone
// interface churn, and K8s/CNI chains/tables) while preserving all user-managed rules
// (including DOCKER-USER, INPUT, manual non-Docker nat rules, and user nftables/firewalld rules).
func NormalizeForDriftHash(raw string) string {
	norm := NormalizeRawBackup(raw)
	hasFirewalldSection := strings.Contains(norm, "===FIREWALLD===")
	hasIPTablesSection := strings.Contains(norm, "===IPTABLES===")

	var out []string
	section := ""
	curFwdZone := ""
	iptTable := ""
	var iptTableBuf []string
	iptTableHasRule := false
	skipNFTTable := false
	nftDepth := 0

	flushIPTablesTable := func() {
		if len(iptTableBuf) == 0 {
			return
		}
		// Omit completely empty nat/mangle/raw tables (e.g. nat after stripping Docker chains)
		// while always preserving filter table headers (which carry INPUT/FORWARD default policies).
		if iptTable == "filter" || iptTableHasRule {
			out = append(out, iptTableBuf...)
			out = append(out, "COMMIT")
		}
		iptTableBuf = nil
		iptTableHasRule = false
	}

	for _, line := range strings.Split(norm, "\n") {
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "===") && strings.HasSuffix(line, "===") {
			flushIPTablesTable()
			section = strings.TrimSpace(strings.Trim(line, "="))
			curFwdZone = ""
			iptTable = ""
			skipNFTTable = false
			nftDepth = 0
			out = append(out, line)
			continue
		}

		switch section {
		case "FIREWALLD":
			// Track zone header lines like "public (default, active)" or "docker (active)"
			if !strings.Contains(line, ":") && !strings.HasPrefix(line, "rule ") {
				if fields := strings.Fields(line); len(fields) >= 1 {
					curFwdZone = strings.ToLower(fields[0])
				}
			}
			// Ignore dynamic br-*/docker0 interface churn inside firewalld's docker zone,
			// while still keeping any manual ports/services/rich rules in docker zone.
			if curFwdZone == "docker" && strings.HasPrefix(line, "interfaces:") {
				continue
			}
			out = append(out, line)

		case "IPTABLES", "":
			if strings.HasPrefix(line, "*") {
				flushIPTablesTable()
				iptTable = strings.TrimPrefix(line, "*")
				iptTableBuf = []string{line}
				iptTableHasRule = false
				continue
			}
			if line == "COMMIT" {
				flushIPTablesTable()
				iptTable = ""
				continue
			}
			if strings.HasPrefix(line, ":") {
				fields := strings.Fields(line[1:])
				if len(fields) > 0 && ClassifyManagedChain(fields[0]) != "" {
					continue
				}
				if len(iptTableBuf) > 0 {
					iptTableBuf = append(iptTableBuf, line)
				} else {
					out = append(out, line)
				}
				continue
			}
			if isDynamicManagedIPTablesRule(iptTable, line) {
				continue
			}
			if len(iptTableBuf) > 0 {
				iptTableBuf = append(iptTableBuf, line)
				if strings.HasPrefix(line, "-A ") {
					iptTableHasRule = true
				}
			} else {
				out = append(out, line)
			}

		case "NFTABLES":
			if nftDepth == 0 {
				if m := nftTableRe.FindStringSubmatch(line); len(m) == 3 {
					mgr := classifyNFTTable(model.NFTablesTable{Family: m[1], Name: m[2]})
					isIPTablesShadow := hasIPTablesSection && (m[1] == "ip" || m[1] == "ip6") && (m[2] == "nat" || m[2] == "filter" || m[2] == "mangle" || m[2] == "raw")
					skipNFTTable = isIPTablesShadow || mgr == "docker" || mgr == "k8s" || mgr == "cni" || (mgr == "firewalld" && hasFirewalldSection)
					nftDepth = strings.Count(line, "{") - strings.Count(line, "}")
					if !skipNFTTable {
						out = append(out, line)
					}
					continue
				}
			} else {
				nftDepth += strings.Count(line, "{") - strings.Count(line, "}")
				if nftDepth < 0 {
					nftDepth = 0
				}
				if !skipNFTTable {
					out = append(out, line)
				}
				if nftDepth == 0 {
					skipNFTTable = false
				}
				continue
			}
			if !skipNFTTable {
				out = append(out, line)
			}

		default:
			out = append(out, line)
		}
	}
	flushIPTablesTable()
	return strings.Join(out, "\n")
}

// ComputeConfigHash produces a stable SHA-256 hash of user-managed effective firewall rules.
func ComputeConfigHash(rawCombined string) string {
	norm := NormalizeForDriftHash(rawCombined)
	sum := sha256.Sum256([]byte(norm))
	return hex.EncodeToString(sum[:8])
}

func isBuiltinIPTablesChain(name string) bool {
	switch name {
	case "INPUT", "OUTPUT", "FORWARD", "PREROUTING", "POSTROUTING":
		return true
	default:
		return false
	}
}

// HasManagedIPTablesChains reports whether the live kernel iptables state contains any
// Docker/K8s/CNI auto-managed chains.
func HasManagedIPTablesChains(chains []model.IPTablesChain) bool {
	for _, ch := range chains {
		if ch.IsDockerManaged || ch.ManagedBy != "" || ClassifyManagedChain(ch.Name) != "" {
			return true
		}
	}
	return false
}

// BuildSafeIPTablesUserRestore produces a lossless, Docker/K8s-safe list of iptables commands
// that restores ALL user-managed chains and rules from snapIPTablesRaw (filter/INPUT, filter/OUTPUT,
// filter/DOCKER-USER, custom user chains, and non-Docker manual rules in shared chains such as
// filter/FORWARD, nat/PREROUTING, nat/POSTROUTING, nat/OUTPUT, mangle/*, raw/*),
// while NEVER flushing or disturbing Docker/K8s/CNI auto-managed chains or rules.
func BuildSafeIPTablesUserRestore(snapIPTablesRaw string, curChains []model.IPTablesChain, snapDockerUser []model.IPTablesRule, dockerActive bool) []string {
	// Always filter snapshot raw through NormalizeForDriftHash so even legacy full snapshots
	// never replay stale Docker/K8s rules.
	filteredSnap := strings.TrimPrefix(NormalizeForDriftHash("===IPTABLES===\n"+snapIPTablesRaw), "===IPTABLES===\n")
	snapChains := ParseIPTablesSave(filteredSnap)

	type chainKey struct{ table, name string }
	snapMap := make(map[chainKey]model.IPTablesChain)
	for _, ch := range snapChains {
		if ClassifyManagedChain(ch.Name) != "" {
			continue
		}
		snapMap[chainKey{ch.Table, ch.Name}] = ch
	}
	curMap := make(map[chainKey]model.IPTablesChain)
	for _, ch := range curChains {
		if ClassifyManagedChain(ch.Name) != "" {
			continue
		}
		curMap[chainKey{ch.Table, ch.Name}] = ch
	}

	var cmds []string

	// 1. Pre-create all user-defined custom chains present in target snapshot so jumps never fail
	var customSnapKeys []chainKey
	for k := range snapMap {
		if !isBuiltinIPTablesChain(k.name) && k.name != "DOCKER-USER" {
			customSnapKeys = append(customSnapKeys, k)
		}
	}
	sort.Slice(customSnapKeys, func(i, j int) bool {
		if customSnapKeys[i].table != customSnapKeys[j].table {
			return customSnapKeys[i].table < customSnapKeys[j].table
		}
		return customSnapKeys[i].name < customSnapKeys[j].name
	})
	for _, k := range customSnapKeys {
		cmds = append(cmds, fmt.Sprintf("iptables -t %s -N %s 2>/dev/null || true", k.table, k.name))
	}

	// 2. Restore user-defined custom chains (flush + replay)
	for _, k := range customSnapKeys {
		ch := snapMap[k]
		cmds = append(cmds, fmt.Sprintf("iptables -t %s -F %s", k.table, k.name))
		for _, r := range ch.Rules {
			if spec := strings.TrimSpace(r.RawSpec); spec != "" {
				cmds = append(cmds, fmt.Sprintf("iptables -t %s -A %s %s", k.table, k.name, spec))
			}
		}
	}

	// 3. Restore 100% user-owned built-in filter chains: INPUT & OUTPUT (zero-drop policy order)
	for _, name := range []string{"INPUT", "OUTPUT"} {
		k := chainKey{"filter", name}
		ch, ok := snapMap[k]
		if !ok {
			continue
		}
		// Temporarily set ACCEPT before flush so SSH packets are never dropped mid-restore on DROP-policy hosts
		cmds = append(cmds, fmt.Sprintf("iptables -t filter -P %s ACCEPT", name))
		cmds = append(cmds, fmt.Sprintf("iptables -t filter -F %s", name))
		for _, r := range ch.Rules {
			spec := strings.TrimSpace(r.RawSpec)
			if spec == "" || isDynamicManagedIPTablesRule("filter", "-A "+name+" "+spec) {
				continue
			}
			cmds = append(cmds, fmt.Sprintf("iptables -t filter -A %s %s", name, spec))
		}
		if pol := strings.ToUpper(strings.TrimSpace(ch.Policy)); pol == "ACCEPT" || pol == "DROP" {
			cmds = append(cmds, fmt.Sprintf("iptables -t filter -P %s %s", name, pol))
		}
	}

	// 4. Restore DOCKER-USER chain (ensuring FORWARD -> DOCKER-USER jump & trailing RETURN)
	duSnap, hasDUInSnap := snapMap[chainKey{"filter", "DOCKER-USER"}]
	_, hasDUInCur := curMap[chainKey{"filter", "DOCKER-USER"}]
	duRules := duSnap.Rules
	if !hasDUInSnap && len(snapDockerUser) > 0 {
		duRules = snapDockerUser
		hasDUInSnap = true
	}
	if dockerActive || hasDUInSnap || hasDUInCur {
		cmds = append(cmds,
			"iptables -t filter -N DOCKER-USER 2>/dev/null || true",
			"(iptables -t filter -C FORWARD -j DOCKER-USER 2>/dev/null || iptables -t filter -I FORWARD 1 -j DOCKER-USER)",
			"iptables -t filter -F DOCKER-USER",
		)
		for _, r := range duRules {
			if spec := strings.TrimSpace(r.RawSpec); spec != "" {
				cmds = append(cmds, "iptables -t filter -A DOCKER-USER "+spec)
			}
		}
		cmds = append(cmds, "(iptables -t filter -C DOCKER-USER -j RETURN 2>/dev/null || iptables -t filter -A DOCKER-USER -j RETURN)")
	}

	// 5. Diff-sync shared chains (filter/FORWARD, nat/PREROUTING, nat/POSTROUTING, nat/OUTPUT, mangle/*, raw/*)
	// so manual non-Docker rules are restored accurately WITHOUT flushing Docker/K8s dynamic rules.
	sharedKeys := make(map[chainKey]bool)
	for k := range snapMap {
		if isBuiltinIPTablesChain(k.name) && !(k.table == "filter" && (k.name == "INPUT" || k.name == "OUTPUT")) {
			sharedKeys[k] = true
		}
	}
	for k := range curMap {
		if isBuiltinIPTablesChain(k.name) && !(k.table == "filter" && (k.name == "INPUT" || k.name == "OUTPUT")) {
			sharedKeys[k] = true
		}
	}
	var sortedShared []chainKey
	for k := range sharedKeys {
		sortedShared = append(sortedShared, k)
	}
	sort.Slice(sortedShared, func(i, j int) bool {
		if sortedShared[i].table != sortedShared[j].table {
			return sortedShared[i].table < sortedShared[j].table
		}
		return sortedShared[i].name < sortedShared[j].name
	})

	extractUserSpecs := func(table, chain string, rules []model.IPTablesRule) []string {
		var specs []string
		for _, r := range rules {
			spec := strings.TrimSpace(r.RawSpec)
			if spec == "" {
				continue
			}
			// FORWARD -> DOCKER-USER jump is managed explicitly in step 4
			if table == "filter" && chain == "FORWARD" && spec == "-j DOCKER-USER" {
				continue
			}
			if isDynamicManagedIPTablesRule(table, "-A "+chain+" "+spec) {
				continue
			}
			specs = append(specs, spec)
		}
		return specs
	}

	for _, k := range sortedShared {
		curSpecs := extractUserSpecs(k.table, k.name, curMap[k].Rules)
		tgtSpecs := extractUserSpecs(k.table, k.name, snapMap[k].Rules)

		curCount := make(map[string]int)
		tgtCount := make(map[string]int)
		for _, s := range curSpecs {
			curCount[s]++
		}
		for _, s := range tgtSpecs {
			tgtCount[s]++
		}

		// Delete stale user rules no longer in target snapshot
		for _, s := range curSpecs {
			if curCount[s] > tgtCount[s] {
				cmds = append(cmds, fmt.Sprintf("iptables -t %s -D %s %s 2>/dev/null || true", k.table, k.name, s))
				curCount[s]--
			}
		}
		// Add missing user rules from target snapshot
		for _, s := range tgtSpecs {
			if curCount[s] < tgtCount[s] {
				cmds = append(cmds, fmt.Sprintf("iptables -t %s -A %s %s", k.table, k.name, s))
				curCount[s]++
			}
		}
		// Restore FORWARD policy if explicitly recorded in snapshot
		if k.table == "filter" && k.name == "FORWARD" {
			if pol := strings.ToUpper(strings.TrimSpace(snapMap[k].Policy)); (pol == "ACCEPT" || pol == "DROP") && pol != strings.ToUpper(strings.TrimSpace(curMap[k].Policy)) {
				cmds = append(cmds, fmt.Sprintf("iptables -t filter -P FORWARD %s", pol))
			}
		}
	}

	// 6. Clean up stale user-defined custom chains that existed in live state but not in target snapshot
	var staleCustom []chainKey
	for k := range curMap {
		if !isBuiltinIPTablesChain(k.name) && k.name != "DOCKER-USER" {
			if _, ok := snapMap[k]; !ok {
				staleCustom = append(staleCustom, k)
			}
		}
	}
	sort.Slice(staleCustom, func(i, j int) bool {
		if staleCustom[i].table != staleCustom[j].table {
			return staleCustom[i].table < staleCustom[j].table
		}
		return staleCustom[i].name < staleCustom[j].name
	})
	for _, k := range staleCustom {
		cmds = append(cmds,
			fmt.Sprintf("iptables -t %s -F %s 2>/dev/null || true", k.table, k.name),
			fmt.Sprintf("iptables -t %s -X %s 2>/dev/null || true", k.table, k.name),
		)
	}

	return cmds
}

// DiffFirewallSnapshots computes a line-level semantic diff between two user-policy snapshots
// (ignoring volatile counters, handles, and auto-managed Docker/K8s/CNI churn).
func DiffFirewallSnapshots(fromLabel, fromRaw, toLabel, toRaw string) *model.FirewallDiffResult {
	fromNorm := NormalizeForDriftHash(fromRaw)
	toNorm := NormalizeForDriftHash(toRaw)
	res := &model.FirewallDiffResult{
		FromLabel: fromLabel,
		ToLabel:   toLabel,
		Identical: fromNorm == toNorm,
		Items:     make([]model.FirewallDiffItem, 0),
		FromRaw:   fromNorm,
		ToRaw:     toNorm,
	}
	if res.Identical {
		return res
	}

	toSectionMap := func(norm string) map[string][]string {
		m := make(map[string][]string)
		section := "rules"
		for _, line := range strings.Split(norm, "\n") {
			if line == "" || line == "COMMIT" {
				continue
			}
			if strings.HasPrefix(line, "===") && strings.HasSuffix(line, "===") {
				section = strings.TrimSpace(strings.Trim(line, "="))
				continue
			}
			if strings.HasPrefix(line, "*") {
				section = "iptables:" + strings.TrimPrefix(line, "*")
				continue
			}
			if m := nftTableRe.FindStringSubmatch(line); len(m) == 3 {
				section = "nftables:" + m[1] + "/" + m[2]
				continue
			}
			if line == "}" || strings.HasPrefix(line, "chain ") {
				continue
			}
			if !strings.HasPrefix(line, "-") && !strings.HasPrefix(line, ":") && strings.Contains(line, "(active)") || strings.Contains(line, "(default") {
				section = "firewalld:" + strings.Fields(line)[0]
				continue
			}
			m[section] = append(m[section], line)
		}
		return m
	}

	fromSec := toSectionMap(fromNorm)
	toSec := toSectionMap(toNorm)

	allSections := make(map[string]bool)
	for k := range fromSec {
		allSections[k] = true
	}
	for k := range toSec {
		allSections[k] = true
	}
	secNames := make([]string, 0, len(allSections))
	for k := range allSections {
		secNames = append(secNames, k)
	}
	sort.Strings(secNames)

	for _, sec := range secNames {
		fromCounts := make(map[string]int)
		toCounts := make(map[string]int)
		for _, l := range fromSec[sec] {
			fromCounts[l]++
		}
		for _, l := range toSec[sec] {
			toCounts[l]++
		}
		for _, l := range fromSec[sec] {
			if toCounts[l] > 0 {
				toCounts[l]--
			} else {
				res.Removed++
				res.Items = append(res.Items, model.FirewallDiffItem{
					Section:    sec,
					ChangeType: "removed",
					Rule:       l,
				})
			}
		}
		for _, l := range toSec[sec] {
			if fromCounts[l] > 0 {
				fromCounts[l]--
			} else {
				res.Added++
				res.Items = append(res.Items, model.FirewallDiffItem{
					Section:    sec,
					ChangeType: "added",
					Rule:       l,
				})
			}
		}
	}
	return res
}

// SimulatePacket evaluates a 4-tuple (sourceIp, destPort, protocol, inIface) against
// the host's parsed Docker + firewalld + iptables rules.
func SimulatePacket(fw *model.FirewallState, req model.PacketSimRequest, lang string) *model.PacketSimResult {
	proto := strings.ToLower(strings.TrimSpace(req.Protocol))
	if proto == "" {
		proto = "tcp"
	}
	srcIP := net.ParseIP(strings.TrimSpace(req.SourceIP))
	steps := make([]model.PacketSimStep, 0)

	// 1. Check if destPort matches a published Docker container port (PREROUTING DNAT -> FORWARD -> DOCKER-USER -> DOCKER)
	for _, dp := range fw.DockerPorts {
		if dp.HostPort == req.DestPort && strings.EqualFold(dp.Protocol, proto) &&
			(dp.HostIP == "0.0.0.0" || dp.HostIP == "::" || dp.HostIP == req.SourceIP) {
			steps = append(steps, model.PacketSimStep{
				Stage:   "PREROUTING (Docker DNAT)",
				Matched: true,
				Rule:    fmt.Sprintf("container %s (%s:%d -> %d/%s)", dp.ContainerName, dp.HostIP, dp.HostPort, dp.ContainerPort, dp.Protocol),
				Action:  "DNAT",
				Detail:  i18n.L(lang, "命中 Docker 容器端口映射，流量进入 FORWARD -> DOCKER-USER 链（绕过宿主机 INPUT 链）", "Matched Docker port mapping; packet enters FORWARD -> DOCKER-USER (bypasses host INPUT)"),
			})

			// Evaluate DOCKER-USER chain in order
			for _, r := range fw.DockerUserRules {
				if matchIPTablesRule(r, srcIP, req.DestPort, dp.ContainerPort, proto, req.InIface) {
					if r.Target == "RETURN" {
						steps = append(steps, model.PacketSimStep{
							Stage:   "DOCKER-USER",
							Matched: true,
							Rule:    fmt.Sprintf("#%d: %s", r.Index, r.RawSpec),
							Action:  "RETURN",
							Detail:  i18n.L(lang, "命中 DOCKER-USER 末尾 RETURN，继续交由 DOCKER 链处理", "Matched DOCKER-USER RETURN; continuing to DOCKER chain"),
						})
						break
					}
					if r.Target == "ACCEPT" || r.Target == "DROP" || r.Target == "REJECT" {
						steps = append(steps, model.PacketSimStep{
							Stage:   "DOCKER-USER",
							Matched: true,
							Rule:    fmt.Sprintf("#%d: %s", r.Index, r.RawSpec),
							Action:  r.Target,
							Detail:  i18n.L(lang, fmt.Sprintf("被 DOCKER-USER 规则 #%d 明确 %s", r.Index, r.Target), fmt.Sprintf("Explicitly %s by DOCKER-USER rule #%d", r.Target, r.Index)),
						})
						return &model.PacketSimResult{
							FinalAction: r.Target,
							MatchedRule: fmt.Sprintf("DOCKER-USER #%d (%s)", r.Index, r.RawSpec),
							PathType:    "docker_forward",
							Summary:     i18n.L(lang, fmt.Sprintf("流量在 DOCKER-USER 链被 %s", r.Target), fmt.Sprintf("Packet %s in DOCKER-USER chain", r.Target)),
							Steps:       steps,
						}
					}
				}
			}

			// Reaches DOCKER chain -> ACCEPT
			steps = append(steps, model.PacketSimStep{
				Stage:   "DOCKER",
				Matched: true,
				Rule:    fmt.Sprintf("DNAT %s:%d -> container %s:%d/%s", dp.HostIP, dp.HostPort, dp.ContainerName, dp.ContainerPort, dp.Protocol),
				Action:  "ACCEPT",
				Detail:  i18n.L(lang, "由 Docker 自动规则放行至容器", "Accepted by Docker auto-managed rule to container"),
			})
			return &model.PacketSimResult{
				FinalAction: "ACCEPT",
				MatchedRule: fmt.Sprintf("DOCKER (%s:%d/%s)", dp.ContainerName, dp.HostPort, proto),
				PathType:    "docker_forward",
				Summary:     i18n.L(lang, "流量经由 Docker DNAT 与 DOCKER 链被放行（注意：未经过宿主机 INPUT）", "Packet ACCEPTED via Docker DNAT & DOCKER chain (bypasses host INPUT)"),
				Steps:       steps,
			}
		}
	}

	steps = append(steps, model.PacketSimStep{
		Stage:   "PREROUTING (NAT)",
		Matched: false,
		Action:  "PASS",
		Detail:  i18n.L(lang, "未命中 Docker 端口映射，进入宿主机 INPUT 路径", "No Docker DNAT match; entering host INPUT path"),
	})

	// 2. Evaluate firewalld if active
	if fw.FirewalldActive && len(fw.Zones) > 0 {
		zone := selectZoneForPacket(fw.Zones, srcIP, req.InIface)
		if zone != nil {
			// Check rich rules first (higher precedence for explicit reject/drop/accept)
			for _, rr := range zone.RichRules {
				if matchRichRule(rr, srcIP, req.DestPort, proto) {
					act := richRuleAction(rr)
					steps = append(steps, model.PacketSimStep{
						Stage:   "firewalld (" + zone.Name + " rich rule)",
						Matched: true,
						Rule:    rr,
						Action:  act,
						Detail:  i18n.L(lang, "命中 firewalld 富规则", "Matched firewalld rich rule"),
					})
					return &model.PacketSimResult{
						FinalAction: act,
						MatchedRule: fmt.Sprintf("firewalld:%s rich (%s)", zone.Name, rr),
						PathType:    "host_input",
						Summary:     i18n.L(lang, fmt.Sprintf("命中 firewalld [%s] 富规则 -> %s", zone.Name, act), fmt.Sprintf("Matched firewalld [%s] rich rule -> %s", zone.Name, act)),
						Steps:       steps,
					}
				}
			}
			// Check zone target ACCEPT (e.g. trusted)
			if strings.EqualFold(zone.Target, "ACCEPT") {
				steps = append(steps, model.PacketSimStep{
					Stage:   "firewalld (" + zone.Name + ")",
					Matched: true,
					Rule:    "target=ACCEPT",
					Action:  "ACCEPT",
					Detail:  i18n.L(lang, "该 Zone 默认策略为 ACCEPT", "Zone default target is ACCEPT"),
				})
				return &model.PacketSimResult{
					FinalAction: "ACCEPT",
					MatchedRule: fmt.Sprintf("firewalld:%s (target=ACCEPT)", zone.Name),
					PathType:    "host_input",
					Summary:     i18n.L(lang, fmt.Sprintf("firewalld [%s] 默认放行", zone.Name), fmt.Sprintf("Allowed by firewalld [%s] default target", zone.Name)),
					Steps:       steps,
				}
			}
			// Check explicit ports
			for _, ps := range zone.Ports {
				if firewalldPortMatches(ps, req.DestPort, proto) {
					steps = append(steps, model.PacketSimStep{
						Stage:   "firewalld (" + zone.Name + " ports)",
						Matched: true,
						Rule:    "port " + ps,
						Action:  "ACCEPT",
						Detail:  i18n.L(lang, "命中 Zone 放行端口列表", "Matched zone allowed ports"),
					})
					return &model.PacketSimResult{
						FinalAction: "ACCEPT",
						MatchedRule: fmt.Sprintf("firewalld:%s port %s", zone.Name, ps),
						PathType:    "host_input",
						Summary:     i18n.L(lang, fmt.Sprintf("firewalld [%s] 放行端口 %s", zone.Name, ps), fmt.Sprintf("Allowed by firewalld [%s] port %s", zone.Name, ps)),
						Steps:       steps,
					}
				}
			}
			// Check well-known services
			for _, svc := range zone.Services {
				if firewalldServiceMatches(svc, req.DestPort, proto) {
					steps = append(steps, model.PacketSimStep{
						Stage:   "firewalld (" + zone.Name + " services)",
						Matched: true,
						Rule:    "service " + svc,
						Action:  "ACCEPT",
						Detail:  i18n.L(lang, "命中 Zone 放行服务 "+svc, "Matched zone allowed service "+svc),
					})
					return &model.PacketSimResult{
						FinalAction: "ACCEPT",
						MatchedRule: fmt.Sprintf("firewalld:%s service %s", zone.Name, svc),
						PathType:    "host_input",
						Summary:     i18n.L(lang, fmt.Sprintf("firewalld [%s] 放行服务 %s", zone.Name, svc), fmt.Sprintf("Allowed by firewalld [%s] service %s", zone.Name, svc)),
						Steps:       steps,
					}
				}
			}
			// Default reject/drop for firewalld zone
			defAct := "REJECT"
			if strings.EqualFold(zone.Target, "DROP") {
				defAct = "DROP"
			}
			steps = append(steps, model.PacketSimStep{
				Stage:   "firewalld (" + zone.Name + " default)",
				Matched: true,
				Rule:    "default target=" + zone.Target,
				Action:  defAct,
				Detail:  i18n.L(lang, "未匹配任何放行端口或服务，触发 Zone 默认拒绝策略", "No port/service matched; zone default policy applies"),
			})
			return &model.PacketSimResult{
				FinalAction: defAct,
				MatchedRule: fmt.Sprintf("firewalld:%s (default %s)", zone.Name, defAct),
				PathType:    "host_input",
				Summary:     i18n.L(lang, fmt.Sprintf("被 firewalld [%s] 默认策略 %s", zone.Name, defAct), fmt.Sprintf("%s by firewalld [%s] default policy", defAct, zone.Name)),
				Steps:       steps,
			}
		}
	}

	// 3. Evaluate native nftables hook=input chains if present (non-firewalld)
	for _, tbl := range fw.NFTablesTables {
		if tbl.ManagedBy == "firewalld" || tbl.ManagedBy == "docker" {
			continue
		}
		for _, ch := range tbl.Chains {
			if strings.EqualFold(ch.Hook, "input") {
				for _, r := range ch.Rules {
					if matchNFTRule(r, srcIP, req.DestPort, proto, req.InIface) {
						act := strings.ToUpper(r.Action)
						if act == "ACCEPT" || act == "DROP" || act == "REJECT" {
							steps = append(steps, model.PacketSimStep{
								Stage:   fmt.Sprintf("nftables (%s %s/%s)", tbl.Family, tbl.Name, ch.Name),
								Matched: true,
								Rule:    fmt.Sprintf("handle #%d: %s", r.Handle, r.RawExpr),
								Action:  act,
								Detail:  i18n.L(lang, fmt.Sprintf("命中 nftables 规则 handle #%d", r.Handle), fmt.Sprintf("Matched nftables rule handle #%d", r.Handle)),
							})
							return &model.PacketSimResult{
								FinalAction: act,
								MatchedRule: fmt.Sprintf("nft:%s/%s/%s #%d", tbl.Family, tbl.Name, ch.Name, r.Handle),
								PathType:    "host_input",
								Summary:     i18n.L(lang, fmt.Sprintf("命中 nftables %s/%s -> %s", tbl.Name, ch.Name, act), fmt.Sprintf("Matched nftables %s/%s -> %s", tbl.Name, ch.Name, act)),
								Steps:       steps,
							}
						}
					}
				}
				if ch.Policy != "" {
					pol := strings.ToUpper(ch.Policy)
					steps = append(steps, model.PacketSimStep{
						Stage:   fmt.Sprintf("nftables (%s %s/%s policy)", tbl.Family, tbl.Name, ch.Name),
						Matched: true,
						Rule:    "policy " + ch.Policy,
						Action:  pol,
						Detail:  i18n.L(lang, "未命中具体规则，应用 nftables input 链默认策略", "No explicit rule matched; nftables input chain policy applies"),
					})
					return &model.PacketSimResult{
						FinalAction: pol,
						MatchedRule: fmt.Sprintf("nft:%s/%s/%s policy=%s", tbl.Family, tbl.Name, ch.Name, pol),
						PathType:    "host_input",
						Summary:     i18n.L(lang, fmt.Sprintf("应用 nftables %s/%s 默认策略 %s", tbl.Name, ch.Name, pol), fmt.Sprintf("Applied nftables %s/%s default policy %s", tbl.Name, ch.Name, pol)),
						Steps:       steps,
					}
				}
			}
		}
	}

	// 4. Evaluate iptables filter/INPUT chain
	for _, ch := range fw.IPTablesChains {
		if ch.Table == "filter" && ch.Name == "INPUT" {
			for _, r := range ch.Rules {
				if matchIPTablesRule(r, srcIP, req.DestPort, req.DestPort, proto, req.InIface) {
					if r.Target == "ACCEPT" || r.Target == "DROP" || r.Target == "REJECT" {
						steps = append(steps, model.PacketSimStep{
							Stage:   "iptables filter/INPUT",
							Matched: true,
							Rule:    fmt.Sprintf("#%d: %s", r.Index, r.RawSpec),
							Action:  r.Target,
							Detail:  i18n.L(lang, fmt.Sprintf("命中 INPUT 链规则 #%d", r.Index), fmt.Sprintf("Matched INPUT rule #%d", r.Index)),
						})
						return &model.PacketSimResult{
							FinalAction: r.Target,
							MatchedRule: fmt.Sprintf("filter/INPUT #%d", r.Index),
							PathType:    "host_input",
							Summary:     i18n.L(lang, fmt.Sprintf("命中 iptables INPUT #%d -> %s", r.Index, r.Target), fmt.Sprintf("Matched iptables INPUT #%d -> %s", r.Index, r.Target)),
							Steps:       steps,
						}
					}
				}
			}
			pol := ch.Policy
			if pol == "" || pol == "-" {
				pol = "ACCEPT"
			}
			steps = append(steps, model.PacketSimStep{
				Stage:   "iptables filter/INPUT (Policy)",
				Matched: true,
				Rule:    "default policy " + pol,
				Action:  pol,
				Detail:  i18n.L(lang, "未命中具体规则，应用 INPUT 链默认策略", "No explicit rule matched; INPUT chain default policy applies"),
			})
			return &model.PacketSimResult{
				FinalAction: pol,
				MatchedRule: "filter/INPUT policy=" + pol,
				PathType:    "host_input",
				Summary:     i18n.L(lang, fmt.Sprintf("应用 iptables INPUT 默认策略 %s", pol), fmt.Sprintf("Applied iptables INPUT default policy %s", pol)),
				Steps:       steps,
			}
		}
	}

	// No active firewall restrictions found
	steps = append(steps, model.PacketSimStep{
		Stage:   "Host Network Stack",
		Matched: true,
		Action:  "ACCEPT",
		Detail:  i18n.L(lang, "当前未检测到启用的拦截策略，默认放行", "No active blocking policy detected; traffic allowed"),
	})
	return &model.PacketSimResult{
		FinalAction: "ACCEPT",
		MatchedRule: "default (no blocking firewall)",
		PathType:    "host_input",
		Summary:     i18n.L(lang, "无拦截防火墙策略，默认放行", "No blocking firewall policy; ACCEPT"),
		Steps:       steps,
	}
}

func selectZoneForPacket(zones []model.FirewalldZone, srcIP net.IP, inIface string) *model.FirewalldZone {
	if srcIP != nil {
		for i := range zones {
			for _, src := range zones[i].Sources {
				if ipMatchesCIDR(srcIP, src) {
					return &zones[i]
				}
			}
		}
	}
	if inIface != "" {
		for i := range zones {
			for _, ifc := range zones[i].Interfaces {
				if ifc == inIface {
					return &zones[i]
				}
			}
		}
	}
	for i := range zones {
		if zones[i].Default {
			return &zones[i]
		}
	}
	for i := range zones {
		if zones[i].Active {
			return &zones[i]
		}
	}
	return &zones[0]
}

func matchNFTRule(r model.NFTablesRule, srcIP net.IP, port int, proto, inIface string) bool {
	if r.State != "" && !strings.Contains(strings.ToLower(r.State), "new") {
		return false
	}
	if r.Protocol != "" && r.Protocol != "all" && !strings.EqualFold(r.Protocol, proto) {
		return false
	}
	if r.InIface != "" && inIface != "" && r.InIface != inIface {
		return false
	}
	if r.Source != "" && r.Source != "any" && r.Source != "0.0.0.0/0" && srcIP != nil {
		matchedAny := false
		for _, seg := range strings.Split(r.Source, ",") {
			if ipMatchesCIDR(srcIP, seg) {
				matchedAny = true
				break
			}
		}
		if !matchedAny {
			return false
		}
	}
	if r.DPort != "" && !portMatchesSpec(port, r.DPort) {
		return false
	}
	return true
}

func matchIPTablesRule(r model.IPTablesRule, srcIP net.IP, hostPort, containerPort int, proto, inIface string) bool {
	// Skip state-only ESTABLISHED,RELATED rules when simulating a NEW connection
	if r.State != "" && !strings.Contains(strings.ToUpper(r.State), "NEW") {
		return false
	}
	// Protocol check
	if r.Protocol != "" && r.Protocol != "all" {
		if strings.HasPrefix(r.Protocol, "! ") {
			if strings.EqualFold(strings.TrimPrefix(r.Protocol, "! "), proto) {
				return false
			}
		} else if !strings.EqualFold(r.Protocol, proto) {
			return false
		}
	}
	// Interface check
	if r.InIface != "" && inIface != "" {
		if strings.HasPrefix(r.InIface, "! ") {
			if strings.TrimPrefix(r.InIface, "! ") == inIface {
				return false
			}
		} else if r.InIface != inIface {
			return false
		}
	}
	// Source IP check
	if r.Source != "" && r.Source != "0.0.0.0/0" && r.Source != "::/0" && srcIP != nil {
		if strings.HasPrefix(r.Source, "! ") {
			if ipMatchesCIDR(srcIP, strings.TrimPrefix(r.Source, "! ")) {
				return false
			}
		} else if !ipMatchesCIDR(srcIP, r.Source) {
			return false
		}
	}
	// DPort check (in DOCKER-USER, PREROUTING DNAT has already rewritten --dport to containerPort,
	// whereas --ctorigdstport matches the original pre-DNAT hostPort).
	if r.DPort != "" {
		var matched bool
		if r.Chain == "DOCKER-USER" && containerPort > 0 && hostPort != containerPort {
			if strings.Contains(r.RawSpec, "--ctorigdstport") {
				matched = portMatchesSpec(hostPort, r.DPort)
			} else {
				matched = portMatchesSpec(containerPort, r.DPort)
			}
		} else {
			matched = portMatchesSpec(hostPort, r.DPort) || portMatchesSpec(containerPort, r.DPort)
		}
		if strings.HasPrefix(r.DPort, "! ") {
			if matched {
				return false
			}
		} else if !matched {
			return false
		}
	}
	return true
}

func ipMatchesCIDR(ip net.IP, spec string) bool {
	spec = strings.TrimSpace(spec)
	if spec == "" || spec == "0.0.0.0/0" || spec == "::/0" {
		return true
	}
	if strings.Contains(spec, "/") {
		_, cidr, err := net.ParseCIDR(spec)
		if err != nil {
			return false
		}
		return cidr.Contains(ip)
	}
	other := net.ParseIP(spec)
	return other != nil && other.Equal(ip)
}

func portMatchesSpec(port int, spec string) bool {
	spec = strings.TrimSpace(strings.TrimPrefix(spec, "! "))
	for _, seg := range strings.Split(spec, ",") {
		seg = strings.TrimSpace(seg)
		if strings.Contains(seg, ":") || strings.Contains(seg, "-") {
			sep := ":"
			if strings.Contains(seg, "-") {
				sep = "-"
			}
			parts := strings.SplitN(seg, sep, 2)
			lo, err1 := strconv.Atoi(parts[0])
			hi, err2 := strconv.Atoi(parts[1])
			if err1 == nil && err2 == nil && port >= lo && port <= hi {
				return true
			}
		} else if p, err := strconv.Atoi(seg); err == nil && p == port {
			return true
		}
	}
	return false
}

func firewalldPortMatches(entry string, port int, proto string) bool {
	parts := strings.SplitN(strings.TrimSpace(entry), "/", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[1], proto) {
		return false
	}
	return portMatchesSpec(port, parts[0])
}

func firewalldServiceMatches(svc string, port int, proto string) bool {
	if proto != "tcp" && proto != "udp" {
		return false
	}
	wellKnown := map[string]struct {
		port  int
		proto string
	}{
		"ssh":        {22, "tcp"},
		"http":       {80, "tcp"},
		"https":      {443, "tcp"},
		"dns":        {53, "udp"},
		"mysql":      {3306, "tcp"},
		"postgresql": {5432, "tcp"},
		"redis":      {6379, "tcp"},
		"smtp":       {25, "tcp"},
		"ftp":        {21, "tcp"},
		"cockpit":    {9090, "tcp"},
		"dhcpv6-client": {546, "udp"},
	}
	if wk, ok := wellKnown[strings.ToLower(svc)]; ok {
		return wk.port == port && (wk.proto == proto || svc == "dns")
	}
	return false
}

func matchRichRule(rule string, srcIP net.IP, port int, proto string) bool {
	if m := richSrcRe.FindStringSubmatch(rule); len(m) == 2 {
		if srcIP == nil || !ipMatchesCIDR(srcIP, m[1]) {
			return false
		}
	}
	if m := richPortRe.FindStringSubmatch(rule); len(m) == 3 {
		if !strings.EqualFold(m[2], proto) || !portMatchesSpec(port, m[1]) {
			return false
		}
	} else if strings.Contains(rule, "service name=") {
		for _, svc := range []string{"ssh", "http", "https", "mysql", "postgresql", "redis"} {
			if strings.Contains(rule, `service name="`+svc+`"`) {
				return firewalldServiceMatches(svc, port, proto)
			}
		}
		return false
	}
	return true
}

func richRuleAction(rule string) string {
	lower := strings.ToLower(rule)
	if strings.Contains(lower, " drop") || strings.HasSuffix(lower, "drop") {
		return "DROP"
	}
	if strings.Contains(lower, " reject") || strings.HasSuffix(lower, "reject") {
		return "REJECT"
	}
	return "ACCEPT"
}
