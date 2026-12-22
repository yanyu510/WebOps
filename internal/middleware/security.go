package middleware

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

// ConnOptions stores non-secret per-connection configuration serialized in OptionsJSON.
type ConnOptions struct {
	TLS                    bool   `json:"tls,omitempty"`
	Charset                string `json:"charset,omitempty"`
	RedisCluster           bool   `json:"redisCluster,omitempty"`
	RedisDB                int    `json:"redisDb,omitempty"`
	KafkaSecurityProtocol  string `json:"kafkaSecurityProtocol,omitempty"`  // PLAINTEXT, SSL, SASL_PLAINTEXT, SASL_SSL
	KafkaSASLMechanism     string `json:"kafkaSaslMechanism,omitempty"`     // PLAIN, SCRAM-SHA-256, SCRAM-SHA-512
	KafkaKcatPath          string `json:"kafkaKcatPath,omitempty"`          // optional kcat/kafkacat binary path
	KafkaExtraProperties   string `json:"kafkaExtraProperties,omitempty"`   // extra non-secret client.properties lines
	ClickHouseHTTPFallback bool   `json:"clickhouseHttpFallback,omitempty"` // allow curl to :8123 if clickhouse-client absent
	TimeoutSec             int    `json:"timeoutSec,omitempty"`             // default 30
	UseSudo                bool   `json:"useSudo,omitempty"`                // execute CLI via sudo on host
	RunAsUser              string `json:"runAsUser,omitempty"`              // switch OS/container user (e.g. postgres)
	CLIArgs                string `json:"cliArgs,omitempty"`                // optional extra CLI flags (strictly tokenized & shell-quoted)
	SQLiteDriver           string `json:"sqliteDriver,omitempty"`           // "auto" (default), "go" (built-in modernc.org/sqlite), "cli" (sqlite3 CLI)
}

func ParseConnOptions(raw string) ConnOptions {
	var opts ConnOptions
	if strings.TrimSpace(raw) != "" {
		_ = json.Unmarshal([]byte(raw), &opts)
	}
	if opts.TimeoutSec <= 0 || opts.TimeoutSec > 600 {
		opts.TimeoutSec = 30
	}
	return opts
}

// ShellQuote safely single-quotes a string for POSIX /bin/sh.
func ShellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

var (
	safeIdentRe     = regexp.MustCompile(`^[a-zA-Z0-9_.$:@/-]{1,180}$`)
	safeContainerRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`)
	safeHostListRe  = regexp.MustCompile(`^[a-zA-Z0-9._:,/\[\]-]{1,512}$`)
	safeCLIPathRe   = regexp.MustCompile(`^[a-zA-Z0-9_./+:@-]+$`)
	safeBinNameRe   = regexp.MustCompile(`^[a-zA-Z0-9._+-]{1,64}$`)
	safeSearchDirRe = regexp.MustCompile(`^/[a-zA-Z0-9_.*+/-]{1,180}$`)
	safeTopicRe     = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,249}$`)
	safeGroupRe     = regexp.MustCompile(`^[a-zA-Z0-9._:@/-]{1,249}$`)
	safeConfigKeyRe = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,128}$`)
	safeOSUserRe    = regexp.MustCompile(`^(?:[a-zA-Z_][a-zA-Z0-9._-]{0,63}|[0-9]{1,10})$`)
	safeCtrUserRe   = regexp.MustCompile(`^[a-zA-Z0-9._-]+(?::[a-zA-Z0-9._-]+)?$`)
)

var allowedEngineBinPrefixes = map[string][]string{
	"mysql":      {"mysql", "mariadb"},
	"starrocks":  {"mysql", "mariadb"},
	"postgres":   {"psql"},
	"sqlite":     {"sqlite3"},
	"clickhouse": {"clickhouse-client", "clickhouse"},
	"redis":      {"redis-cli", "valkey-cli"},
	"kafka":      {"kafka-topics", "kafka-"},
	"kcat":       {"kcat", "kafkacat"},
}

func ValidateContainerName(name string) error {
	if !safeContainerRe.MatchString(name) {
		return fmt.Errorf("invalid container name: %q", name)
	}
	return nil
}

// ValidateRunAsUser validates an optional OS username (host/local) or container user[:group] (docker/podman).
func ValidateRunAsUser(execMode, user string) error {
	user = strings.TrimSpace(user)
	if user == "" {
		return nil
	}
	if len(user) > 64 || strings.HasPrefix(user, "-") || strings.ContainsAny(user, "\r\n\x00 \t'\"`$;|&<>()\\") {
		return fmt.Errorf("invalid runAsUser: %q", user)
	}
	if execMode == "docker" || execMode == "podman" {
		if !safeCtrUserRe.MatchString(user) {
			return fmt.Errorf("invalid container user: %q", user)
		}
		return nil
	}
	if !safeOSUserRe.MatchString(user) {
		return fmt.Errorf("invalid OS username: %q", user)
	}
	return nil
}

func ValidateSingleLineField(label, val string, maxLen int) error {
	if maxLen > 0 && len(val) > maxLen {
		return fmt.Errorf("%s exceeds max length (%d)", label, maxLen)
	}
	if strings.ContainsAny(val, "\r\n\x00") {
		return fmt.Errorf("invalid control character in %s", label)
	}
	return nil
}

func ValidateCLIPath(p string) error {
	p = strings.TrimSpace(p)
	if p == "" {
		return nil
	}
	if len(p) > 300 || strings.ContainsAny(p, "\r\n\x00;`$|&<>()\\\"' \t") {
		return fmt.Errorf("invalid CLI path: %q", p)
	}
	if !safeCLIPathRe.MatchString(p) {
		return fmt.Errorf("invalid CLI path: %q", p)
	}
	return nil
}

// ValidateCLIPathForEngine ensures custom CLI paths match the expected engine binary family
// (blocking pointing CLIPath to /bin/sh, python, cat, etc.).
func ValidateCLIPathForEngine(engine, p string) error {
	p = strings.TrimSpace(p)
	if p == "" {
		return nil
	}
	if err := ValidateCLIPath(p); err != nil {
		return err
	}
	if strings.Contains(p, "..") {
		return fmt.Errorf("path traversal not allowed in CLI path: %q", p)
	}
	// Kafka CLIPath is a bin directory (e.g. /opt/kafka/bin), not a single executable
	if engine == "kafka" {
		if !strings.HasPrefix(p, "/") {
			return fmt.Errorf("Kafka CLI directory must be an absolute path: %q", p)
		}
		return nil
	}
	prefixes, ok := allowedEngineBinPrefixes[strings.ToLower(strings.TrimSpace(engine))]
	if !ok {
		return fmt.Errorf("unsupported engine: %q", engine)
	}
	base := strings.ToLower(p)
	if idx := strings.LastIndexByte(base, '/'); idx >= 0 {
		base = base[idx+1:]
	}
	for _, pref := range prefixes {
		if base == pref || strings.HasPrefix(base, pref+"-") || strings.HasPrefix(base, pref+".") || strings.HasPrefix(base, pref+"_") {
			return nil
		}
	}
	return fmt.Errorf("CLI binary %q is not an allowed %s client executable", base, engine)
}

func ValidateDiscoveryBinaryName(engine, name string) error {
	name = strings.TrimSpace(name)
	if !safeBinNameRe.MatchString(name) {
		return fmt.Errorf("invalid binary name: %q", name)
	}
	prefixes, ok := allowedEngineBinPrefixes[strings.ToLower(strings.TrimSpace(engine))]
	if !ok {
		return fmt.Errorf("unsupported engine: %q", engine)
	}
	low := strings.ToLower(name)
	for _, pref := range prefixes {
		if low == pref || strings.HasPrefix(low, pref) {
			return nil
		}
	}
	return fmt.Errorf("binary %q is not an allowed %s client", name, engine)
}

func ValidateDiscoverySearchDir(dir string) error {
	dir = strings.TrimSpace(dir)
	if !safeSearchDirRe.MatchString(dir) || strings.Contains(dir, "..") {
		return fmt.Errorf("invalid search directory: %q", dir)
	}
	return nil
}

func ValidateHostSpec(h string) error {
	h = strings.TrimSpace(h)
	if h == "" {
		return nil
	}
	if !safeHostListRe.MatchString(h) {
		return fmt.Errorf("invalid target host: %q", h)
	}
	return nil
}

func ValidateSQLIdent(s string) error {
	s = strings.TrimSpace(s)
	if s == "" || len(s) > 180 || strings.ContainsAny(s, "\r\n\x00;`$|&<>\\\"'") {
		return fmt.Errorf("invalid identifier: %q", s)
	}
	return nil
}

func ValidateTopicName(t string) error {
	if !safeTopicRe.MatchString(t) {
		return fmt.Errorf("invalid Kafka topic name: %q", t)
	}
	return nil
}

func ValidateGroupName(g string) error {
	if !safeGroupRe.MatchString(g) {
		return fmt.Errorf("invalid Kafka consumer group: %q", g)
	}
	return nil
}

func ValidateConfigKey(k string) error {
	if !safeConfigKeyRe.MatchString(k) {
		return fmt.Errorf("invalid config key: %q", k)
	}
	return nil
}

// QuoteMySQLIdent quotes a MySQL/StarRocks/ClickHouse identifier with backticks.
func QuoteMySQLIdent(ident string) string {
	return "`" + strings.ReplaceAll(ident, "`", "``") + "`"
}

// QuotePGIdent quotes a PostgreSQL/SQLite identifier with double quotes.
func QuotePGIdent(ident string) string {
	return `"` + strings.ReplaceAll(ident, `"`, `""`) + `"`
}

// QuoteSQLString quotes a single-quoted SQL string literal (standard SQL: PostgreSQL / SQLite).
func QuoteSQLString(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}

// QuoteSQLStringForEngine quotes a single-quoted SQL string literal using dialect-appropriate escaping.
// MySQL, StarRocks, and ClickHouse treat backslashes as escape characters by default, so '\' must be
// doubled before escaping single quotes (preventing a trailing '\' from escaping the closing quote).
func QuoteSQLStringForEngine(engine, s string) string {
	switch strings.ToLower(strings.TrimSpace(engine)) {
	case "mysql", "starrocks", "clickhouse":
		s = strings.ReplaceAll(s, "\x00", "")
		s = strings.ReplaceAll(s, `\`, `\\`)
		s = strings.ReplaceAll(s, `'`, `''`)
		return "'" + s + "'"
	default:
		return QuoteSQLString(s)
	}
}

// StripLeadingSQLComments removes leading whitespace, -- line comments, # comments, and /* ... */ block comments.
func StripLeadingSQLComments(sql string) string {
	s := sql
	for {
		s = strings.TrimSpace(s)
		if strings.HasPrefix(s, "--") {
			if idx := strings.IndexByte(s, '\n'); idx >= 0 {
				s = s[idx+1:]
				continue
			}
			return ""
		}
		if strings.HasPrefix(s, "#") {
			if idx := strings.IndexByte(s, '\n'); idx >= 0 {
				s = s[idx+1:]
				continue
			}
			return ""
		}
		if strings.HasPrefix(s, "/*") {
			if idx := strings.Index(s[2:], "*/"); idx >= 0 {
				s = s[idx+4:]
				continue
			}
			return ""
		}
		return s
	}
}

var (
	reSQLWriteInCTE      = regexp.MustCompile(`(?i)\b(INSERT|UPDATE|DELETE|MERGE|REPLACE|DROP|ALTER|TRUNCATE|CREATE|GRANT|REVOKE)\b`)
	reDangerousDrop      = regexp.MustCompile(`(?i)\b(DROP\s+(DATABASE|SCHEMA|TABLE|VIEW|INDEX|USER)|TRUNCATE\s+TABLE|TRUNCATE\s+)`)
	reDangerousDelAll    = regexp.MustCompile(`(?i)^\s*DELETE\s+FROM\s+[^;]+$`)
	reDangerousUpdAll    = regexp.MustCompile(`(?i)^\s*UPDATE\s+[^;]+\bSET\b[^;]+$`)
	reHasWhere           = regexp.MustCompile(`(?i)\bWHERE\b`)
	reSQLReadOnlyBlocked = regexp.MustCompile(`(?i)\b(INTO\s+OUTFILE|INTO\s+DUMPFILE|LOAD_FILE\s*\(|LOAD\s+DATA|ATTACH\s+DATABASE|COPY\s+[\s\S]*\bPROGRAM\b|\bfile\s*\(|\burl\s*\(|\bs3\s*\(|\bremote\s*\()`)
	reMySQLMetaCmd       = regexp.MustCompile(`(?i)^(system|source|tee|notee|charset|edit)\b`)
)

// HasClientMetaCommand detects CLI client meta-commands (sqlite3 .shell/.system/.read,
// psql \! /\i /\o /\copy, mysql \! / system / source) that could execute OS commands
// or access host files outside SQL execution.
func HasClientMetaCommand(sqlText string) (bool, string) {
	for _, rawLine := range strings.Split(sqlText, "\n") {
		trimmed := strings.TrimSpace(rawLine)
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, ".") {
			return true, "SQLite CLI dot-commands are not permitted in SQL queries"
		}
		if strings.HasPrefix(trimmed, `\`) {
			return true, "CLI backslash meta-commands are not permitted in SQL queries"
		}
		if reMySQLMetaCmd.MatchString(trimmed) {
			return true, "CLI shell/file meta-commands are not permitted in SQL queries"
		}
	}
	return false, ""
}

// SplitSQLStatements splits SQL text on semicolons outside quotes and comments.
func SplitSQLStatements(sqlText string) []string {
	var stmts []string
	var cur strings.Builder
	inSingle := false
	inDouble := false
	inBacktick := false
	inLineComment := false
	inBlockComment := false

	n := len(sqlText)
	for i := 0; i < n; i++ {
		ch := sqlText[i]
		var next byte
		if i+1 < n {
			next = sqlText[i+1]
		}

		if inLineComment {
			cur.WriteByte(ch)
			if ch == '\n' {
				inLineComment = false
			}
			continue
		}
		if inBlockComment {
			cur.WriteByte(ch)
			if ch == '*' && next == '/' {
				cur.WriteByte(next)
				i++
				inBlockComment = false
			}
			continue
		}
		if inSingle {
			cur.WriteByte(ch)
			if ch == '\\' && i+1 < n {
				cur.WriteByte(next)
				i++
			} else if ch == '\'' {
				if next == '\'' {
					cur.WriteByte(next)
					i++
				} else {
					inSingle = false
				}
			}
			continue
		}
		if inDouble {
			cur.WriteByte(ch)
			if ch == '\\' && i+1 < n {
				cur.WriteByte(next)
				i++
			} else if ch == '"' {
				inDouble = false
			}
			continue
		}
		if inBacktick {
			cur.WriteByte(ch)
			if ch == '`' {
				inBacktick = false
			}
			continue
		}

		if ch == '-' && next == '-' {
			inLineComment = true
			cur.WriteByte(ch)
			continue
		}
		if ch == '/' && next == '*' {
			inBlockComment = true
			cur.WriteByte(ch)
			continue
		}
		if ch == '\'' {
			inSingle = true
			cur.WriteByte(ch)
			continue
		}
		if ch == '"' {
			inDouble = true
			cur.WriteByte(ch)
			continue
		}
		if ch == '`' {
			inBacktick = true
			cur.WriteByte(ch)
			continue
		}
		if ch == ';' {
			if s := strings.TrimSpace(cur.String()); s != "" {
				stmts = append(stmts, s)
			}
			cur.Reset()
			continue
		}
		cur.WriteByte(ch)
	}
	if s := strings.TrimSpace(cur.String()); s != "" {
		stmts = append(stmts, s)
	}
	return stmts
}

// IsReadOnlySQL returns true if every statement in sqlText is a strictly read-only query.
func IsReadOnlySQL(sqlText string) bool {
	if blocked, _ := HasClientMetaCommand(sqlText); blocked {
		return false
	}
	if reSQLReadOnlyBlocked.MatchString(sqlText) {
		return false
	}
	stmts := SplitSQLStatements(sqlText)
	if len(stmts) == 0 {
		return true
	}
	for _, stmt := range stmts {
		clean := StripLeadingSQLComments(stmt)
		if clean == "" {
			continue
		}
		fields := strings.Fields(clean)
		if len(fields) == 0 {
			continue
		}
		first := strings.ToUpper(fields[0])
		switch first {
		case "SELECT", "SHOW", "EXPLAIN", "DESCRIBE", "DESC", "VALUES":
			// already checked reSQLReadOnlyBlocked above
		case "PRAGMA":
			if strings.Contains(clean, "=") {
				return false
			}
		case "WITH":
			if reSQLWriteInCTE.MatchString(clean) {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// IsDangerousSQL returns true and a short reason if sqlText contains destructive statements.
func IsDangerousSQL(sqlText string) (bool, string) {
	for _, stmt := range SplitSQLStatements(sqlText) {
		clean := StripLeadingSQLComments(stmt)
		if clean == "" {
			continue
		}
		if reDangerousDrop.MatchString(clean) {
			return true, "DROP / TRUNCATE statement"
		}
		if reDangerousDelAll.MatchString(clean) && !reHasWhere.MatchString(clean) {
			return true, "DELETE without WHERE clause"
		}
		if reDangerousUpdAll.MatchString(clean) && !reHasWhere.MatchString(clean) {
			return true, "UPDATE without WHERE clause"
		}
	}
	return false, ""
}

var readOnlyRedisCommands = map[string]bool{
	"GET": true, "MGET": true, "STRLEN": true, "GETRANGE": true, "GETBIT": true, "BITCOUNT": true,
	"HGET": true, "HMGET": true, "HGETALL": true, "HKEYS": true, "HVALS": true, "HLEN": true, "HEXISTS": true, "HSCAN": true,
	"LRANGE": true, "LLEN": true, "LINDEX": true, "LPOS": true,
	"SMEMBERS": true, "SCARD": true, "SISMEMBER": true, "SMISMEMBER": true, "SSCAN": true, "SRANDMEMBER": true,
	"ZRANGE": true, "ZREVRANGE": true, "ZRANGEBYSCORE": true, "ZREVRANGEBYSCORE": true, "ZCARD": true, "ZCOUNT": true, "ZSCORE": true, "ZRANK": true, "ZREVRANK": true, "ZSCAN": true,
	"XRANGE": true, "XREVRANGE": true, "XLEN": true, "XINFO": true, "XPENDING": true,
	"TYPE": true, "TTL": true, "PTTL": true, "EXISTS": true, "SCAN": true, "DBSIZE": true,
	"INFO": true, "SLOWLOG": true, "PING": true, "ECHO": true, "TIME": true, "MEMORY": true, "OBJECT": true,
	"CLUSTER": true, "CLIENT": true, "ROLE": true, "COMMAND": true, "LOLWUT": true,
}

var dangerousRedisCommands = map[string]string{
	"FLUSHALL":  "FLUSHALL wipes all databases",
	"FLUSHDB":   "FLUSHDB wipes the current database",
	"SHUTDOWN":  "SHUTDOWN stops the Redis server",
	"DEBUG":     "DEBUG can crash or stall Redis",
	"SWAPDB":    "SWAPDB swaps two databases",
	"SLAVEOF":   "SLAVEOF changes replication topology",
	"REPLICAOF": "REPLICAOF changes replication topology",
	"KEYS":      "KEYS * blocks Redis on large keyspaces",
}

// ParseRedisCommandLine tokenizes a Redis CLI input line supporting single/double quotes and escapes.
func ParseRedisCommandLine(line string) ([]string, error) {
	var args []string
	var cur strings.Builder
	inToken := false
	var quote byte
	for i := 0; i < len(line); i++ {
		ch := line[i]
		if quote != 0 {
			if ch == '\\' && quote == '"' && i+1 < len(line) {
				i++
				switch line[i] {
				case 'n':
					cur.WriteByte('\n')
				case 'r':
					cur.WriteByte('\r')
				case 't':
					cur.WriteByte('\t')
				default:
					cur.WriteByte(line[i])
				}
				continue
			}
			if ch == quote {
				quote = 0
				continue
			}
			cur.WriteByte(ch)
			continue
		}
		if ch == '"' || ch == '\'' {
			quote = ch
			inToken = true
			continue
		}
		if ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' {
			if inToken {
				args = append(args, cur.String())
				cur.Reset()
				inToken = false
			}
			continue
		}
		cur.WriteByte(ch)
		inToken = true
	}
	if quote != 0 {
		return nil, fmt.Errorf("unterminated quote in command")
	}
	if inToken {
		args = append(args, cur.String())
	}
	return args, nil
}

func IsReadOnlyRedisArgs(args []string) bool {
	if len(args) == 0 {
		return true
	}
	cmd := strings.ToUpper(args[0])
	if cmd == "CONFIG" {
		return len(args) >= 2 && strings.ToUpper(args[1]) == "GET"
	}
	if cmd == "CLIENT" {
		return len(args) >= 2 && (strings.ToUpper(args[1]) == "LIST" || strings.ToUpper(args[1]) == "INFO" || strings.ToUpper(args[1]) == "ID")
	}
	if cmd == "CLUSTER" {
		if len(args) < 2 {
			return false
		}
		sub := strings.ToUpper(args[1])
		return sub == "INFO" || sub == "NODES" || sub == "SLOTS" || sub == "SHARDS"
	}
	if cmd == "SLOWLOG" {
		return len(args) >= 2 && (strings.ToUpper(args[1]) == "GET" || strings.ToUpper(args[1]) == "LEN")
	}
	return readOnlyRedisCommands[cmd]
}

func IsDangerousRedisArgs(args []string) (bool, string) {
	if len(args) == 0 {
		return false, ""
	}
	cmd := strings.ToUpper(args[0])
	if reason, ok := dangerousRedisCommands[cmd]; ok {
		return true, reason
	}
	if cmd == "CONFIG" && len(args) >= 2 && strings.ToUpper(args[1]) == "SET" {
		return true, "CONFIG SET modifies live Redis configuration"
	}
	return false, ""
}
