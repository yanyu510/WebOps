package middleware

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"time"

	"webops/internal/model"
)

// MWCLIOption describes a single CLI flag discovered from `--help` or built-in presets.
type MWCLIOption struct {
	Flag        string `json:"flag"`
	ShortFlag   string `json:"shortFlag,omitempty"`
	ValueHint   string `json:"valueHint,omitempty"`
	TakesValue  bool   `json:"takesValue"`
	Description string `json:"description,omitempty"`
	Source      string `json:"source,omitempty"` // "detected" or "builtin"
}

// MWCLIOptionsResult is returned by POST /api/mw/cli-options.
type MWCLIOptionsResult struct {
	Engine   string        `json:"engine"`
	CLIPath  string        `json:"cliPath"`
	Version  string        `json:"version,omitempty"`
	Detected bool          `json:"detected"`
	Options  []MWCLIOption `json:"options"`
	Warning  string        `json:"warning,omitempty"`
}

// blockedCLIFlags prevents shell/command-execution, arbitrary local file access,
// or target/credential overrides through custom CLI args.
var blockedCLIFlags = map[string]bool{
	// Command / shell / file execution & output redirection
	"--pager":                true,
	"--tee":                  true,
	"--init-command":         true,
	"--execute":              true,
	"--exec":                 true,
	"--command":              true,
	"--file":                 true,
	"--output":               true,
	"--log-file":             true,
	"-init":                  true,
	"--init":                 true,
	"-cmd":                   true,
	"--cmd":                  true,
	"-output":                true,
	"-vfs":                   true,
	"--vfs":                  true,
	"-deserialize":           true,
	"--deserialize":          true,
	"-unsafe-testing":        true,
	"--unsafe-testing":       true,
	"-append":                true,
	"--append":               true,
	"-zip":                   true,
	"--zip":                  true,
	"-a":                     true,
	"--load-extension":       true,
	"--plugin-dir":           true,
	"--local-infile":         true,
	"--enable-local-infile":  true,
	"--query":                true,
	"--queries-file":         true,
	"--eval":                 true,
	"--evalsha":              true,
	"--ldb":                  true,
	"--pipe":                 true,
	"--rdb":                  true,
	"--functions-rdb":        true,
	"--slave":                true,
	"--replica":              true,
	"--stat":                 true,
	"--bigkeys":              true,
	"--memkeys":              true,
	"--hotkeys":              true,
	"--scan":                 true,
	"--cluster":              true,
	"--latency":              true,
	"--latency-history":      true,
	"--latency-dist":         true,
	"--intrinsic-latency":    true,
	"--lru-test":             true,
	// Target endpoint, credential & config-file overrides (prevents stored secret exfiltration)
	"--host":                  true,
	"--port":                  true,
	"--user":                  true,
	"--username":              true,
	"--password":              true,
	"--pass":                  true,
	"--askpass":               true,
	"--uri":                   true,
	"--dbname":                true,
	"--database":              true,
	"--service":               true,
	"--defaults-file":         true,
	"--defaults-extra-file":   true,
	"--defaults-group-suffix": true,
	"--login-path":            true,
	"--config-file":           true,
	"--config":                true,
	"--bootstrap-server":      true,
	"--zookeeper":             true,
}

// knownBoolCLIFlags lists common boolean (no-value) CLI flags so positional tokens
// appended right after them (e.g. `--compress evil` or `--tls FLUSHALL`) are rejected.
var knownBoolCLIFlags = map[string]bool{
	"--compress":                   true,
	"-C":                           true,
	"--skip-ssl":                   true,
	"--ssl":                        true,
	"--binary-as-hex":              true,
	"--no-auto-rehash":             true,
	"--no-defaults":                true,
	"--verbose":                    true,
	"--force":                      true,
	"--skip-column-names":          true,
	"--single-transaction":         true,
	"-1":                           true,
	"--echo-errors":                true,
	"-b":                           true,
	"--no-psqlrc":                  true,
	"-X":                           true,
	"--quiet":                      true,
	"-q":                           true,
	"--secure":                     true,
	"--accept-invalid-certificate": true,
	"--tls":                        true,
	"--insecure":                   true,
	"--no-auth-warning":            true,
	"--raw":                        true,
	"--no-raw":                     true,
	"--quoted-input":               true,
	"-3":                           true,
	"-c":                           true,
	"-readonly":                    true,
	"-bail":                        true,
	"-nofollow":                    true,
	"-batch":                       true,
	"-header":                      true,
	"-noheader":                    true,
	"-echo":                        true,
}

// redisValueCLIFlags restricts which redis-cli flags may consume a separate following value token,
// preventing stray positional tokens from being executed as arbitrary Redis commands (e.g. FLUSHALL).
var redisValueCLIFlags = map[string]bool{
	"-s":                 true,
	"-n":                 true,
	"--cacert":           true,
	"--cacertdir":        true,
	"--cert":             true,
	"--key":              true,
	"--sni":              true,
	"--tls-ciphers":      true,
	"--tls-ciphersuites": true,
}

// skipHelpFlags omits informational/help flags that make no sense in a persistent connection config.
var skipHelpFlags = map[string]bool{
	"-?":          true,
	"--help":      true,
	"--version":   true,
	"-V":          true,
	"-v":          true,
	"--password":  true,
	"-p":          true,
	"-a":          true,
	"--pass":      true,
	"--askpass":   true,
	"--no-beep":   false,
}

// ParseCLIArgs tokenizes a shell-style argument string into argv tokens without executing any shell syntax.
// Newlines are treated as whitespace separators so users can organize flags across multiple lines in a textarea.
func ParseCLIArgs(raw string) ([]string, error) {
	if len(raw) > 2048 {
		return nil, fmt.Errorf("CLI arguments exceed max length (2048 bytes)")
	}
	if strings.ContainsRune(raw, '\x00') {
		return nil, fmt.Errorf("invalid NUL byte in CLI arguments")
	}

	var args []string
	var cur strings.Builder
	inToken := false
	quote := byte(0)

	for i := 0; i < len(raw); i++ {
		ch := raw[i]
		if quote != 0 {
			if ch == quote {
				quote = 0
				continue
			}
			if quote == '"' && ch == '\\' && i+1 < len(raw) {
				next := raw[i+1]
				if next == '"' || next == '\\' {
					cur.WriteByte(next)
					i++
					continue
				}
			}
			cur.WriteByte(ch)
			continue
		}
		switch ch {
		case ' ', '\t', '\r', '\n':
			if inToken {
				args = append(args, cur.String())
				cur.Reset()
				inToken = false
			}
		case '\'', '"':
			quote = ch
			inToken = true
		case '\\':
			if i+1 < len(raw) {
				i++
				cur.WriteByte(raw[i])
				inToken = true
			}
		default:
			cur.WriteByte(ch)
			inToken = true
		}
	}
	if quote != 0 {
		return nil, fmt.Errorf("unterminated quote in CLI arguments")
	}
	if inToken {
		args = append(args, cur.String())
	}
	if len(args) > 64 {
		return nil, fmt.Errorf("too many CLI arguments (max 64 tokens)")
	}
	return args, nil
}

func isFlagBlocked(engine, tok string) (string, bool) {
	trimmed := strings.TrimSpace(tok)
	if trimmed == "" {
		return "", false
	}
	if trimmed == "-" || trimmed == "--" {
		return trimmed, true
	}
	low := strings.ToLower(trimmed)
	rawFlag := trimmed
	flagPart := low
	if eq := strings.IndexByte(trimmed, '='); eq >= 0 {
		rawFlag = trimmed[:eq]
		flagPart = low[:eq]
	}

	// Block psql pager overrides (--pset=pager=... or any pager= inside token)
	if engine == "postgres" && (strings.HasPrefix(low, "--pset=pager") || strings.Contains(low, "pager=")) {
		return flagPart, true
	}

	// Blocked long flags and exact single-dash flags (RCE, file access, target/credential overrides)
	if blockedCLIFlags[flagPart] {
		return flagPart, true
	}

	// Single-dash flags (`-x`, attached `-xVALUE`, or bundled `-xy`)
	if strings.HasPrefix(rawFlag, "-") && !strings.HasPrefix(rawFlag, "--") {
		if engine == "sqlite" {
			// sqlite3 uses single-dash word flags (e.g. -readonly, -bail); dangerous ones are in blockedCLIFlags above
			return "", false
		}
		// For POSIX getopt CLIs (mysql, psql, clickhouse-client, redis-cli, kafka-*.sh),
		// reject attached short-flag values and bundled clusters (e.g. -esystem, -c\!id, -Ce, -Ppager=sh, -h1.2.3.4).
		if len(rawFlag) > 2 {
			return rawFlag, true
		}
		if len(rawFlag) == 2 {
			switch rawFlag[1] {
			case 'e', 'f', 'o', 'h', 'p', 'u', 'U', 'a', 'd', 'D', 'L':
				return rawFlag, true
			case 'c':
				// Allow exact `-c` (cluster mode) for redis-cli only
				if engine == "redis" && trimmed == "-c" {
					return "", false
				}
				return rawFlag, true
			case 'P':
				// MySQL/StarRocks `-P` overrides port; psql `-P` is --pset (checked for pager below)
				if engine != "postgres" {
					return rawFlag, true
				}
			case 'q':
				// ClickHouse `-q` is --query; psql `-q` is --quiet
				if engine == "clickhouse" {
					return rawFlag, true
				}
			case 'W':
				if engine == "postgres" {
					return rawFlag, true
				}
			case 'x', 'X', 'r', 'i':
				if engine == "redis" {
					return rawFlag, true
				}
			}
		}
	}
	return "", false
}

func flagTakesSeparateValue(engine, tok string) bool {
	if strings.Contains(tok, "=") {
		return false
	}
	if engine == "redis" {
		return redisValueCLIFlags[tok] || redisValueCLIFlags[strings.ToLower(tok)]
	}
	if engine == "clickhouse" && tok == "-s" {
		return false
	}
	if knownBoolCLIFlags[tok] || knownBoolCLIFlags[strings.ToLower(tok)] {
		return false
	}
	return true
}

// ParseAndValidateCLIArgs tokenizes and validates custom CLI arguments for a given middleware engine.
func ParseAndValidateCLIArgs(engine, raw string) ([]string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	tokens, err := ParseCLIArgs(raw)
	if err != nil {
		return nil, err
	}
	eng := strings.ToLower(strings.TrimSpace(engine))
	prevFlag := ""
	prevCanTakeValue := false

	for _, tok := range tokens {
		if strings.ContainsAny(tok, "\r\n\x00") {
			return nil, fmt.Errorf("invalid control character in CLI argument %q", tok)
		}
		if strings.HasPrefix(tok, "-") {
			if flag, blocked := isFlagBlocked(eng, tok); blocked {
				return nil, fmt.Errorf("CLI flag %q is blocked for security reasons", flag)
			}
			prevFlag = tok
			prevCanTakeValue = flagTakesSeparateValue(eng, tok)
			continue
		}

		// Non-flag token: only permitted immediately after a preceding flag that accepts a separate value
		if !prevCanTakeValue {
			return nil, fmt.Errorf("positional CLI argument %q is not allowed", tok)
		}
		// Block `-P pager=...` / `--pset pager=...` (two-token form) for psql
		if eng == "postgres" && (prevFlag == "-P" || strings.EqualFold(prevFlag, "--pset")) {
			if strings.Contains(strings.ToLower(tok), "pager") {
				return nil, fmt.Errorf("CLI flag %q with pager is blocked for security reasons", prevFlag)
			}
		}
		prevFlag = ""
		prevCanTakeValue = false
	}
	return tokens, nil
}

// AppendQuotedCLIArgs appends ShellQuote-escaped tokens to an existing command argument slice.
func AppendQuotedCLIArgs(args []string, extra []string) []string {
	for _, tok := range extra {
		args = append(args, ShellQuote(tok))
	}
	return args
}

var (
	// Matches lines like:
	//   -S, --socket=name        The socket file to use
	//   --connect-timeout=#      Number of seconds
	//   -s <socket>              Server socket
	//   -readonly                open the database read-only
	//   --connect_timeout arg (=10)  connection timeout
	reHelpLongShort = regexp.MustCompile(`^\s*(?:(-[a-zA-Z0-9?])(?:\s+([A-Z_a-z<][^\s,]*))?,\s*)?(--[a-zA-Z0-9][a-zA-Z0-9._-]*)(?:(\s*=\s*|\s+)(<[^>]+>|\[[^\]]+\]|arg(?:\s*\([^)]*\))?|[A-Z][A-Z0-9_.-]*|name|#|file|path|dir|host|port|num|seconds|ms|int|str|string|value|url|socket))?(?:\s{2,}(.+))?$`)
	reHelpShortOnly = regexp.MustCompile(`^\s*(-[a-zA-Z][a-zA-Z0-9_-]*)(?:\s+(<[^>]+>|\[[^\]]+\]|[A-Z][A-Z0-9_.-]*))?(?:\s{2,}(.+))?$`)
)

// ParseCLIHelpOptions extracts structured CLI flags from `--help` output across DB/Redis/Kafka CLIs.
func ParseCLIHelpOptions(engine, helpText string) []MWCLIOption {
	eng := strings.ToLower(strings.TrimSpace(engine))
	seen := make(map[string]bool)
	var out []MWCLIOption

	addOpt := func(opt MWCLIOption) {
		flag := strings.TrimSpace(opt.Flag)
		if flag == "" || seen[flag] {
			return
		}
		if _, blocked := isFlagBlocked(eng, flag); blocked {
			return
		}
		if opt.ShortFlag != "" {
			if _, blocked := isFlagBlocked(eng, opt.ShortFlag); blocked {
				opt.ShortFlag = ""
			}
		}
		if skipHelpFlags[flag] || (opt.ShortFlag != "" && skipHelpFlags[opt.ShortFlag] && flag == opt.ShortFlag) {
			return
		}
		seen[flag] = true
		opt.Flag = flag
		opt.Description = strings.TrimSpace(opt.Description)
		opt.ValueHint = strings.Trim(strings.TrimSpace(opt.ValueHint), "<>[]")
		out = append(out, opt)
	}

	lines := strings.Split(helpText, "\n")
	for i := 0; i < len(lines); i++ {
		line := strings.TrimRight(lines[i], "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		// Check continuation description on next indented line if description is empty
		nextDesc := func() string {
			if i+1 < len(lines) {
				nl := strings.TrimRight(lines[i+1], "\r")
				if strings.HasPrefix(nl, "      ") && !strings.HasPrefix(strings.TrimSpace(nl), "-") {
					return strings.TrimSpace(nl)
				}
			}
			return ""
		}

		if m := reHelpLongShort.FindStringSubmatch(line); m != nil {
			shortFlag := strings.TrimSpace(m[1])
			shortHint := strings.TrimSpace(m[2])
			longFlag := strings.TrimSpace(m[3])
			longHint := strings.TrimSpace(m[5])
			desc := strings.TrimSpace(m[6])
			if desc == "" {
				desc = nextDesc()
			}
			hint := longHint
			if hint == "" {
				hint = shortHint
			}
			takesVal := hint != "" || strings.Contains(m[4], "=")
			if strings.HasPrefix(hint, "arg") {
				hint = "value"
			}
			addOpt(MWCLIOption{
				Flag:        longFlag,
				ShortFlag:   shortFlag,
				ValueHint:   hint,
				TakesValue:  takesVal,
				Description: desc,
				Source:      "detected",
			})
			continue
		}

		if m := reHelpShortOnly.FindStringSubmatch(line); m != nil {
			flag := strings.TrimSpace(m[1])
			if strings.HasPrefix(flag, "--") {
				continue
			}
			hint := strings.TrimSpace(m[2])
			desc := strings.TrimSpace(m[3])
			if desc == "" && hint == "" {
				continue
			}
			if desc == "" {
				desc = nextDesc()
			}
			addOpt(MWCLIOption{
				Flag:        flag,
				ValueHint:   hint,
				TakesValue:  hint != "",
				Description: desc,
				Source:      "detected",
			})
		}
	}

	return out
}

func builtinCLIOptions(engine string) []MWCLIOption {
	switch strings.ToLower(strings.TrimSpace(engine)) {
	case "mysql", "starrocks":
		return []MWCLIOption{
			{Flag: "--connect-timeout", ValueHint: "10", TakesValue: true, Description: "Connection timeout in seconds", Source: "builtin"},
			{Flag: "--socket", ShortFlag: "-S", ValueHint: "/var/run/mysqld/mysqld.sock", TakesValue: true, Description: "Unix socket file path", Source: "builtin"},
			{Flag: "--protocol", ValueHint: "TCP", TakesValue: true, Description: "Connection protocol (TCP / SOCKET / PIPE)", Source: "builtin"},
			{Flag: "--ssl-mode", ValueHint: "REQUIRED", TakesValue: true, Description: "SSL mode (DISABLED / PREFERRED / REQUIRED / VERIFY_CA / VERIFY_IDENTITY)", Source: "builtin"},
			{Flag: "--ssl-ca", ValueHint: "/path/to/ca.pem", TakesValue: true, Description: "CA certificate file for SSL verification", Source: "builtin"},
			{Flag: "--compress", ShortFlag: "-C", TakesValue: false, Description: "Enable protocol compression", Source: "builtin"},
			{Flag: "--max-allowed-packet", ValueHint: "64M", TakesValue: true, Description: "Maximum packet length to send/receive", Source: "builtin"},
			{Flag: "--default-auth", ValueHint: "mysql_native_password", TakesValue: true, Description: "Default authentication plugin", Source: "builtin"},
			{Flag: "--skip-ssl", TakesValue: false, Description: "Disable SSL for legacy servers", Source: "builtin"},
			{Flag: "--binary-as-hex", TakesValue: false, Description: "Display binary data using hexadecimal notation", Source: "builtin"},
		}
	case "postgres":
		return []MWCLIOption{
			{Flag: "--set", ShortFlag: "-v", ValueHint: "statement_timeout=15000", TakesValue: true, Description: "Set psql variable (NAME=VALUE)", Source: "builtin"},
			{Flag: "--single-transaction", ShortFlag: "-1", TakesValue: false, Description: "Execute commands as a single transaction", Source: "builtin"},
			{Flag: "--echo-errors", ShortFlag: "-b", TakesValue: false, Description: "Echo failed commands", Source: "builtin"},
			{Flag: "--no-psqlrc", ShortFlag: "-X", TakesValue: false, Description: "Do not read startup file (~/.psqlrc)", Source: "builtin"},
			{Flag: "--quiet", ShortFlag: "-q", TakesValue: false, Description: "Run quietly (no messages, only query output)", Source: "builtin"},
		}
	case "sqlite":
		return []MWCLIOption{
			{Flag: "-readonly", TakesValue: false, Description: "Open the database read-only", Source: "builtin"},
			{Flag: "-bail", TakesValue: false, Description: "Stop after hitting an error", Source: "builtin"},
			{Flag: "-nofollow", TakesValue: false, Description: "Refuse to open symbolic links to database files", Source: "builtin"},
			{Flag: "-cmd", ValueHint: "", TakesValue: false, Description: ""}, // filtered automatically
			{Flag: "-batch", TakesValue: false, Description: "Force batch I/O", Source: "builtin"},
		}
	case "clickhouse":
		return []MWCLIOption{
			{Flag: "--connect_timeout", ValueHint: "10", TakesValue: true, Description: "Connection timeout in seconds", Source: "builtin"},
			{Flag: "--receive_timeout", ValueHint: "300", TakesValue: true, Description: "Receive timeout in seconds", Source: "builtin"},
			{Flag: "--send_timeout", ValueHint: "300", TakesValue: true, Description: "Send timeout in seconds", Source: "builtin"},
			{Flag: "--max_execution_time", ValueHint: "60", TakesValue: true, Description: "Max query execution time in seconds", Source: "builtin"},
			{Flag: "--compression", ValueHint: "1", TakesValue: true, Description: "Enable or disable compression (0/1)", Source: "builtin"},
			{Flag: "--secure", ShortFlag: "-s", TakesValue: false, Description: "Use TLS connection", Source: "builtin"},
			{Flag: "--accept-invalid-certificate", TakesValue: false, Description: "Ignore TLS certificate verification errors", Source: "builtin"},
		}
	case "redis":
		return []MWCLIOption{
			{Flag: "-s", ValueHint: "/var/run/redis/redis.sock", TakesValue: true, Description: "Server Unix socket path", Source: "builtin"},
			{Flag: "--tls", TakesValue: false, Description: "Establish a secure TLS connection", Source: "builtin"},
			{Flag: "--insecure", TakesValue: false, Description: "Allow insecure TLS connection by skipping cert validation", Source: "builtin"},
			{Flag: "--cacert", ValueHint: "/path/to/ca.crt", TakesValue: true, Description: "CA Certificate file to verify with", Source: "builtin"},
			{Flag: "--cert", ValueHint: "/path/to/client.crt", TakesValue: true, Description: "Client certificate to authenticate with", Source: "builtin"},
			{Flag: "--key", ValueHint: "/path/to/client.key", TakesValue: true, Description: "Private key file to authenticate with", Source: "builtin"},
			{Flag: "--sni", ValueHint: "redis.example.com", TakesValue: true, Description: "Server name indication for TLS", Source: "builtin"},
			{Flag: "-3", TakesValue: false, Description: "Start session in RESP3 protocol mode", Source: "builtin"},
		}
	case "kafka":
		return []MWCLIOption{
			{Flag: "--command-config", ValueHint: "/path/to/client.properties", TakesValue: true, Description: "Property file containing configs to be passed to Admin Client", Source: "builtin"},
		}
	default:
		return nil
	}
}

func mergeCLIOptions(engine string, detected []MWCLIOption) []MWCLIOption {
	eng := strings.ToLower(strings.TrimSpace(engine))
	detMap := make(map[string]MWCLIOption, len(detected))
	for _, d := range detected {
		detMap[d.Flag] = d
	}

	var merged []MWCLIOption
	seen := make(map[string]bool)

	// Put curated common options first (enriched with detected status/desc if present on target binary)
	for _, b := range builtinCLIOptions(eng) {
		if _, blocked := isFlagBlocked(eng, b.Flag); blocked {
			continue
		}
		if d, ok := detMap[b.Flag]; ok {
			if d.Description != "" && b.Description == "" {
				b.Description = d.Description
			}
			if d.ShortFlag != "" && b.ShortFlag == "" {
				b.ShortFlag = d.ShortFlag
			}
			b.Source = "detected"
		}
		seen[b.Flag] = true
		merged = append(merged, b)
	}

	// Append all remaining detected options from target binary `--help`
	for _, d := range detected {
		if seen[d.Flag] {
			continue
		}
		seen[d.Flag] = true
		merged = append(merged, d)
	}
	return merged
}

// ProbeCLIOptions runs `<client> --help` on the target host/container to auto-detect supported CLI flags.
func (m *Manager) ProbeCLIOptions(ctx context.Context, conn *model.MiddlewareConnection) (*MWCLIOptionsResult, error) {
	eng := strings.ToLower(strings.TrimSpace(conn.Engine))
	if err := ValidateCLIPathForEngine(eng, conn.CLIPath); err != nil {
		return nil, err
	}
	opts := ParseConnOptions(conn.OptionsJSON)
	if err := ValidateRunAsUser(conn.ExecMode, opts.RunAsUser); err != nil {
		return nil, err
	}

	var defaultBin string
	switch eng {
	case "mysql", "starrocks":
		defaultBin = "mysql"
	case "postgres":
		defaultBin = "psql"
	case "sqlite":
		defaultBin = "sqlite3"
	case "clickhouse":
		defaultBin = "clickhouse-client"
	case "redis":
		defaultBin = "redis-cli"
	case "kafka":
		defaultBin = "kafka-topics.sh"
	default:
		return nil, fmt.Errorf("unsupported engine: %s", conn.Engine)
	}

	var script string
	cliLabel := resolveCLIBin(conn.CLIPath, defaultBin)
	if eng == "kafka" {
		binDir := strings.TrimRight(strings.TrimSpace(conn.CLIPath), "/")
		script = fmt.Sprintf(`
KBIN=%s
TOOL=""
if [ -n "$KBIN" ]; then
  if [ -x "$KBIN/kafka-topics.sh" ]; then TOOL="$KBIN/kafka-topics.sh"; elif [ -x "$KBIN/kafka-topics" ]; then TOOL="$KBIN/kafka-topics"; fi
fi
if [ -z "$TOOL" ]; then
  for d in /opt/kafka/bin /opt/bitnami/kafka/bin /usr/local/kafka/bin /usr/bin /bin; do
    if [ -x "$d/kafka-topics.sh" ]; then TOOL="$d/kafka-topics.sh"; break; fi
    if [ -x "$d/kafka-topics" ]; then TOOL="$d/kafka-topics"; break; fi
  done
fi
if [ -z "$TOOL" ]; then TOOL=$(command -v kafka-topics.sh 2>/dev/null || command -v kafka-topics 2>/dev/null || true); fi
if [ -z "$TOOL" ]; then echo "__WEBOPS_NO_BIN__"; exit 0; fi
printf '__WEBOPS_BIN__%%s\n' "$TOOL"
"$TOOL" --version 2>&1 | head -n 1 | sed 's/^/__WEBOPS_VER__/'
echo "__WEBOPS_HELP__"
"$TOOL" --help 2>&1 || true
`, ShellQuote(binDir))
	} else {
		script = fmt.Sprintf(`
BIN=%s
RESOLVED=$(command -v "$BIN" 2>/dev/null || true)
if [ -z "$RESOLVED" ] && [ -x "$BIN" ]; then RESOLVED="$BIN"; fi
if [ -z "$RESOLVED" ]; then echo "__WEBOPS_NO_BIN__"; exit 0; fi
printf '__WEBOPS_BIN__%%s\n' "$RESOLVED"
"$RESOLVED" --version 2>&1 | head -n 1 | sed 's/^/__WEBOPS_VER__/'
echo "__WEBOPS_HELP__"
"$RESOLVED" --help 2>&1 || "$RESOLVED" -h 2>&1 || true
`, ShellQuote(cliLabel))
	}

	res, err := m.Exec(ctx, conn, script, "", 12*time.Second)
	if err != nil && (res == nil || strings.TrimSpace(res.Stdout) == "") {
		warn := ""
		if res != nil && strings.TrimSpace(res.Stderr) != "" {
			warn = strings.TrimSpace(res.Stderr)
		} else if err != nil {
			warn = err.Error()
		}
		return &MWCLIOptionsResult{
			Engine:   eng,
			CLIPath:  cliLabel,
			Detected: false,
			Options:  mergeCLIOptions(eng, nil),
			Warning:  warn,
		}, nil
	}

	out := res.Stdout
	if strings.Contains(out, "__WEBOPS_NO_BIN__") {
		return &MWCLIOptionsResult{
			Engine:   eng,
			CLIPath:  cliLabel,
			Detected: false,
			Options:  mergeCLIOptions(eng, nil),
			Warning:  fmt.Sprintf("CLI binary %q not found on target; showing built-in common options", cliLabel),
		}, nil
	}

	resolvedBin := cliLabel
	version := ""
	helpPart := out
	if idx := strings.Index(out, "__WEBOPS_HELP__\n"); idx >= 0 {
		header := out[:idx]
		helpPart = out[idx+len("__WEBOPS_HELP__\n"):]
		for _, line := range strings.Split(header, "\n") {
			if strings.HasPrefix(line, "__WEBOPS_BIN__") {
				resolvedBin = strings.TrimSpace(strings.TrimPrefix(line, "__WEBOPS_BIN__"))
			} else if strings.HasPrefix(line, "__WEBOPS_VER__") {
				version = strings.TrimSpace(strings.TrimPrefix(line, "__WEBOPS_VER__"))
			}
		}
	}

	detected := ParseCLIHelpOptions(eng, helpPart)
	return &MWCLIOptionsResult{
		Engine:   eng,
		CLIPath:  resolvedBin,
		Version:  version,
		Detected: len(detected) > 0,
		Options:  mergeCLIOptions(eng, detected),
	}, nil
}
