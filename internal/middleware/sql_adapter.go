package middleware

import (
	"bufio"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"webops/internal/model"
)

const pgNullSentinel = "__WEBOPS_NULL_VAL__"

// buildSQLRunner constructs the secure shell script and stdin payload for a SQL query across engines.
func (m *Manager) buildSQLRunner(conn *model.MiddlewareConnection, database string, sqlText string, format string) (script string, stdinData string, err error) {
	pw, err := m.decryptSecret(conn.PasswordEnc)
	if err != nil {
		return "", "", fmt.Errorf("decrypt password: %w", err)
	}
	opts := ParseConnOptions(conn.OptionsJSON)
	rawTargetHost := strings.TrimSpace(conn.TargetHost)
	targetHost := rawTargetHost
	if targetHost == "" && conn.Engine != "postgres" && conn.Engine != "mysql" && conn.Engine != "starrocks" {
		targetHost = "127.0.0.1"
	}
	if err := ValidateHostSpec(targetHost); err != nil {
		return "", "", err
	}
	if err := ValidateCLIPathForEngine(conn.Engine, conn.CLIPath); err != nil {
		return "", "", err
	}
	if err := ValidateSingleLineField("username", conn.Username, 128); err != nil {
		return "", "", err
	}
	if err := ValidateSingleLineField("charset", opts.Charset, 64); err != nil {
		return "", "", err
	}
	extraCLIArgs, err := ParseAndValidateCLIArgs(conn.Engine, opts.CLIArgs)
	if err != nil {
		return "", "", err
	}
	dbName := strings.TrimSpace(database)
	if conn.Engine == "sqlite" || dbName == "" {
		// SQLite always targets the connection's configured file path, never a UI display basename/label.
		dbName = strings.TrimSpace(conn.DatabaseName)
	}
	if err := ValidateSingleLineField("database", dbName, 300); err != nil {
		return "", "", err
	}

	cleanPw := strings.ReplaceAll(strings.ReplaceAll(pw, "\r", ""), "\n", "")

	switch conn.Engine {
	case "mysql", "starrocks":
		bin := resolveCLIBin(conn.CLIPath, "mysql")
		port := conn.TargetPort
		if port <= 0 {
			if conn.Engine == "starrocks" {
				port = 9030
			} else {
				port = 3306
			}
		}
		var sb strings.Builder
		sb.WriteString(mkTempDirPreamble)
		sb.WriteString("IFS= read -r __pw\n")
		sb.WriteString("cat > \"$__d/query.sql\"\n")
		escapedMySQLPw := escapeMySQLCnfValue(cleanPw)
		if pw != "" {
			sb.WriteString(`printf '[client]\npassword="%s"\n' "$__pw" > "$__d/my.cnf" && chmod 600 "$__d/my.cnf"` + "\n")
		}
		var args []string
		args = append(args, ShellQuote(bin))
		if pw != "" {
			args = append(args, `--defaults-extra-file="$__d/my.cnf"`)
		}
		args = append(args, "--batch", "--column-names")
		if rawTargetHost != "" {
			args = append(args, "-h", ShellQuote(rawTargetHost), "-P", strconv.Itoa(port))
		} else if conn.TargetPort > 0 {
			args = append(args, "-P", strconv.Itoa(conn.TargetPort))
		}
		if conn.Username != "" {
			args = append(args, "-u", ShellQuote(conn.Username))
		}
		charset := opts.Charset
		if charset == "" {
			charset = "utf8mb4"
		}
		args = append(args, "--default-character-set="+ShellQuote(charset))
		if opts.TLS {
			args = append(args, "--ssl-mode=REQUIRED")
		}
		args = AppendQuotedCLIArgs(args, extraCLIArgs)
		if dbName != "" {
			args = append(args, ShellQuote(dbName))
		}
		sb.WriteString(strings.Join(args, " ") + " < \"$__d/query.sql\"\n")
		return sb.String(), escapedMySQLPw + "\n" + sqlText + "\n", nil

	case "postgres":
		bin := resolveCLIBin(conn.CLIPath, "psql")
		port := conn.TargetPort
		if port <= 0 {
			port = 5432
		}
		if dbName == "" {
			dbName = "postgres"
		}
		var sb strings.Builder
		sb.WriteString(mkTempDirPreamble)
		sb.WriteString("IFS= read -r __pw\n")
		sb.WriteString("cat > \"$__d/query.sql\"\n")
		escapedPw := escapePGPassField(cleanPw)
		if pw != "" {
			user := conn.Username
			if user == "" {
				user = "*"
			} else {
				user = escapePGPassField(user)
			}
			pgpassHost := "*"
			if rawTargetHost != "" {
				pgpassHost = escapePGPassField(rawTargetHost)
			}
			sb.WriteString(fmt.Sprintf(`printf '%%s:%%s:*:%%s:%%s\n' %s %s %s "$__pw" > "$__d/pgpass" && chmod 600 "$__d/pgpass"`+"\n",
				ShellQuote(pgpassHost), ShellQuote(strconv.Itoa(port)), ShellQuote(user)))
			sb.WriteString(`export PGPASSFILE="$__d/pgpass"` + "\n")
		}
		if opts.TLS {
			sb.WriteString("export PGSSLMODE=require\n")
		}
		var args []string
		args = append(args, ShellQuote(bin), "-X", "-v", "ON_ERROR_STOP=1", "--csv", "-P", "null="+ShellQuote(pgNullSentinel))
		if rawTargetHost != "" {
			args = append(args, "-h", ShellQuote(rawTargetHost))
		}
		args = append(args, "-p", strconv.Itoa(port))
		if conn.Username != "" {
			args = append(args, "-U", ShellQuote(conn.Username))
		}
		args = AppendQuotedCLIArgs(args, extraCLIArgs)
		args = append(args, "-d", ShellQuote(dbName), "-f", `"$__d/query.sql"`)
		sb.WriteString(strings.Join(args, " ") + "\n")
		return sb.String(), escapedPw + "\n" + sqlText + "\n", nil

	case "sqlite":
		bin := resolveCLIBin(conn.CLIPath, "sqlite3")
		if dbName == "" {
			return "", "", errors.New("SQLite database file path is required")
		}
		var sb strings.Builder
		sb.WriteString(mkTempDirPreamble)
		sb.WriteString("cat > \"$__d/query.sql\"\n")
		// Safely expand leading ~/ while keeping spaces/special chars properly quoted
		sb.WriteString(fmt.Sprintf("__db=%s\n", ShellQuote(dbName)))
		sb.WriteString("case \"$__db\" in \"~/\"*) __db=\"$HOME/${__db#~/}\" ;; esac\n")
		if conn.ReadOnly && dbName != ":memory:" {
			sb.WriteString("if [ ! -f \"$__db\" ]; then printf 'SQLite database file not found: %s\\n' \"$__db\" >&2; exit 1; fi\n")
		}
		sb.WriteString(fmt.Sprintf("SAFE_FLAG=\"\"; if %s -safe :memory: 'SELECT 1' >/dev/null 2>&1; then SAFE_FLAG=\"-safe\"; fi\n", ShellQuote(bin)))
		extraSQLite := ""
		if len(extraCLIArgs) > 0 {
			extraSQLite = " " + strings.Join(AppendQuotedCLIArgs(nil, extraCLIArgs), " ")
		}
		if format == "csv" {
			sb.WriteString(fmt.Sprintf("%s $SAFE_FLAG%s -csv -header \"$__db\" < \"$__d/query.sql\"\n", ShellQuote(bin), extraSQLite))
		} else {
			// Prefer -json (SQLite 3.33+), auto-fallback to -csv -header on older sqlite3
			sb.WriteString(fmt.Sprintf("if %s $SAFE_FLAG -json :memory: 'SELECT 1' >/dev/null 2>&1; then\n  %s $SAFE_FLAG%s -json \"$__db\" < \"$__d/query.sql\"\nelse\n  printf '__CSV_FALLBACK__\\n'\n  %s $SAFE_FLAG%s -csv -header \"$__db\" < \"$__d/query.sql\"\nfi\n",
				ShellQuote(bin), ShellQuote(bin), extraSQLite, ShellQuote(bin), extraSQLite))
		}
		return sb.String(), sqlText + "\n", nil

	case "clickhouse":
		bin := resolveCLIBin(conn.CLIPath, "clickhouse-client")
		port := conn.TargetPort
		if port <= 0 {
			port = 9000
		}
		chFmt := "JSONCompact"
		if format == "csv" {
			chFmt = "CSVWithNames"
		} else if format == "jsonl" {
			chFmt = "JSONEachRow"
		}
		var sb strings.Builder
		sb.WriteString(mkTempDirPreamble)
		sb.WriteString("IFS= read -r __xml_pw\n")
		sb.WriteString("IFS= read -r __raw_pw\n")
		sb.WriteString("cat > \"$__d/query.sql\"\n")
		xmlPw := xmlEscape(cleanPw)
		if pw != "" {
			sb.WriteString(`printf '<config><password>%s</password></config>\n' "$__xml_pw" > "$__d/ch.xml" && chmod 600 "$__d/ch.xml"` + "\n")
		}
		var args []string
		args = append(args, ShellQuote(bin))
		if pw != "" {
			args = append(args, `--config-file="$__d/ch.xml"`)
		}
		args = append(args, "--host", ShellQuote(targetHost), "--port", strconv.Itoa(port), "--format", ShellQuote(chFmt))
		if conn.Username != "" {
			args = append(args, "--user", ShellQuote(conn.Username))
		}
		if dbName != "" {
			args = append(args, "--database", ShellQuote(dbName))
		}
		if opts.TLS {
			args = append(args, "--secure")
		}
		args = AppendQuotedCLIArgs(args, extraCLIArgs)
		cliCmd := strings.Join(args, " ") + ` < "$__d/query.sql"`

		if opts.ClickHouseHTTPFallback || port == 8123 || port == 8443 {
			httpPort := 8123
			if port == 8123 || port == 8443 {
				httpPort = port
			}
			scheme := "http"
			if opts.TLS || httpPort == 8443 {
				scheme = "https"
			}
			urlStr := fmt.Sprintf("%s://%s:%d/?default_format=%s", scheme, targetHost, httpPort, url.QueryEscape(chFmt))
			if dbName != "" {
				urlStr += "&database=" + url.QueryEscape(dbName)
			}
			var curlArgs []string
			curlArgs = append(curlArgs, "curl", "-fsS", "-X", "POST", ShellQuote(urlStr), "--data-binary", `@"$__d/query.sql"`)
			if conn.Username != "" {
				curlArgs = append(curlArgs, "-H", ShellQuote("X-ClickHouse-User: "+conn.Username))
			}
			if pw != "" {
				sb.WriteString(`printf 'X-ClickHouse-Key: %s\n' "$__raw_pw" > "$__d/ch_hdr" && chmod 600 "$__d/ch_hdr"` + "\n")
				curlArgs = append(curlArgs, "-H", `@"$__d/ch_hdr"`)
			}
			if port == 8123 || port == 8443 {
				sb.WriteString(strings.Join(curlArgs, " ") + "\n")
			} else {
				sb.WriteString(fmt.Sprintf("if command -v %s >/dev/null 2>&1 || [ -x %s ]; then\n  %s\nelse\n  %s\nfi\n",
					ShellQuote(bin), ShellQuote(bin), cliCmd, strings.Join(curlArgs, " ")))
			}
			return sb.String(), xmlPw + "\n" + cleanPw + "\n" + sqlText + "\n", nil
		}

		sb.WriteString(cliCmd + "\n")
		return sb.String(), xmlPw + "\n" + cleanPw + "\n" + sqlText + "\n", nil

	default:
		return "", "", fmt.Errorf("unsupported SQL engine: %s", conn.Engine)
	}
}

func (m *Manager) runSQLInternal(ctx context.Context, conn *model.MiddlewareConnection, database string, sqlText string, maxRows int, timeout time.Duration) (*model.SQLQueryResult, error) {
	if conn.Engine == "sqlite" {
		opts := ParseConnOptions(conn.OptionsJSON)
		forceGo, allowFallback := m.shouldUseGoSQLite(conn, opts)
		if forceGo {
			return m.runSQLiteGo(ctx, conn, sqlText, maxRows, timeout)
		}
		script, stdinData, err := m.buildSQLRunner(conn, database, sqlText, "")
		if err != nil {
			return nil, err
		}
		res, runErr := m.Exec(ctx, conn, script, stdinData, timeout)
		if runErr != nil {
			if allowFallback && isMissingSQLiteCLIError(res.ExitCode, res.Stderr, res.Stdout, runErr) {
				m.markSQLiteCLIMissing(conn)
				return m.runSQLiteGo(ctx, conn, sqlText, maxRows, timeout)
			}
			msg := strings.TrimSpace(res.Stderr)
			if msg == "" {
				msg = strings.TrimSpace(res.Stdout)
			}
			if msg == "" {
				msg = runErr.Error()
			}
			return nil, errors.New(msg)
		}
		var parsed *model.SQLQueryResult
		var parseErr error
		if strings.HasPrefix(res.Stdout, "__CSV_FALLBACK__\n") {
			parsed, parseErr = ParseCSVResult(strings.TrimPrefix(res.Stdout, "__CSV_FALLBACK__\n"), "", maxRows)
		} else {
			parsed, parseErr = ParseSQLiteJSON(res.Stdout, maxRows)
		}
		if parseErr != nil {
			if strings.TrimSpace(res.Stdout) != "" {
				return &model.SQLQueryResult{
					Columns:    []string{},
					Rows:       [][]any{},
					DurationMs: res.DurationMs,
					Message:    strings.TrimSpace(res.Stdout),
				}, nil
			}
			return nil, fmt.Errorf("parse query output: %w", parseErr)
		}
		parsed.DurationMs = res.DurationMs
		return parsed, nil
	}

	script, stdinData, err := m.buildSQLRunner(conn, database, sqlText, "")
	if err != nil {
		return nil, err
	}
	res, runErr := m.Exec(ctx, conn, script, stdinData, timeout)
	if runErr != nil {
		msg := strings.TrimSpace(res.Stderr)
		if msg == "" {
			msg = strings.TrimSpace(res.Stdout)
		}
		if msg == "" {
			msg = runErr.Error()
		}
		return nil, errors.New(msg)
	}

	var parsed *model.SQLQueryResult
	var parseErr error
	switch conn.Engine {
	case "mysql", "starrocks":
		parsed = ParseMySQLTSV(res.Stdout, maxRows)
	case "postgres":
		parsed, parseErr = ParseCSVResult(res.Stdout, pgNullSentinel, maxRows)
	case "sqlite":
		if strings.HasPrefix(res.Stdout, "__CSV_FALLBACK__\n") {
			parsed, parseErr = ParseCSVResult(strings.TrimPrefix(res.Stdout, "__CSV_FALLBACK__\n"), "", maxRows)
		} else {
			parsed, parseErr = ParseSQLiteJSON(res.Stdout, maxRows)
		}
	case "clickhouse":
		parsed, parseErr = ParseClickHouseJSONCompact(res.Stdout, maxRows)
	default:
		parsed = ParseMySQLTSV(res.Stdout, maxRows)
	}
	if parseErr != nil {
		// For DML statements that return status text instead of tabular data
		if strings.TrimSpace(res.Stdout) != "" {
			return &model.SQLQueryResult{
				Columns:    []string{},
				Rows:       [][]any{},
				DurationMs: res.DurationMs,
				Message:    strings.TrimSpace(res.Stdout),
			}, nil
		}
		return nil, fmt.Errorf("parse query output: %w", parseErr)
	}
	parsed.DurationMs = res.DurationMs
	if len(parsed.Columns) == 0 && strings.TrimSpace(res.Stderr) != "" {
		parsed.Message = strings.TrimSpace(res.Stderr)
	}
	return parsed, nil
}

// TestSQLConnection tests SQL connectivity and fetches the server version.
func (m *Manager) TestSQLConnection(ctx context.Context, conn *model.MiddlewareConnection) *model.MWTestResult {
	start := time.Now()
	var verSQL string
	switch conn.Engine {
	case "mysql", "starrocks":
		verSQL = "SELECT VERSION() AS version;"
	case "postgres":
		verSQL = "SELECT version() AS version;"
	case "sqlite":
		verSQL = "SELECT sqlite_version() AS version;"
	case "clickhouse":
		verSQL = "SELECT version() AS version"
	default:
		return &model.MWTestResult{Success: false, Error: "unsupported SQL engine: " + conn.Engine}
	}
	res, err := m.runSQLInternal(ctx, conn, conn.DatabaseName, verSQL, 1, 15*time.Second)
	lat := time.Since(start).Milliseconds()
	if err != nil {
		return &model.MWTestResult{Success: false, LatencyMs: lat, Error: err.Error()}
	}
	ver := ""
	if len(res.Rows) > 0 && len(res.Rows[0]) > 0 {
		ver = cellToString(res.Rows[0][0])
		if idx := strings.IndexByte(ver, '\n'); idx > 0 {
			ver = ver[:idx]
		}
		if len(ver) > 80 {
			ver = ver[:80]
		}
	}
	if conn.Engine == "sqlite" {
		if forceGo, _ := m.shouldUseGoSQLite(conn, ParseConnOptions(conn.OptionsJSON)); forceGo && ver != "" && !strings.Contains(ver, "(Go)") {
			ver = "SQLite " + ver + " (Go)"
		}
	}
	return &model.MWTestResult{
		Success:   true,
		Version:   ver,
		LatencyMs: lat,
	}
}

// ListSQLDatabases lists databases/schemas for the connection.
func (m *Manager) ListSQLDatabases(ctx context.Context, conn *model.MiddlewareConnection) ([]string, error) {
	switch conn.Engine {
	case "sqlite":
		dbPath := strings.TrimSpace(conn.DatabaseName)
		if dbPath == "" {
			dbPath = "main"
		}
		return []string{dbPath}, nil
	case "mysql", "starrocks":
		res, err := m.runSQLInternal(ctx, conn, "", "SHOW DATABASES;", 500, 15*time.Second)
		if err != nil {
			return nil, err
		}
		dbs := make([]string, 0, len(res.Rows))
		for _, r := range res.Rows {
			if len(r) > 0 {
				dbs = append(dbs, cellToString(r[0]))
			}
		}
		return dbs, nil
	case "postgres":
		res, err := m.runSQLInternal(ctx, conn, conn.DatabaseName,
			"SELECT datname FROM pg_database WHERE datistemplate = false ORDER BY datname;", 500, 15*time.Second)
		if err != nil {
			return nil, err
		}
		dbs := make([]string, 0, len(res.Rows))
		for _, r := range res.Rows {
			if len(r) > 0 {
				dbs = append(dbs, cellToString(r[0]))
			}
		}
		return dbs, nil
	case "clickhouse":
		res, err := m.runSQLInternal(ctx, conn, "", "SHOW DATABASES", 500, 15*time.Second)
		if err != nil {
			return nil, err
		}
		dbs := make([]string, 0, len(res.Rows))
		for _, r := range res.Rows {
			if len(r) > 0 {
				dbs = append(dbs, cellToString(r[0]))
			}
		}
		return dbs, nil
	default:
		return nil, fmt.Errorf("unsupported SQL engine: %s", conn.Engine)
	}
}

// ListSQLTables lists tables and views in the given database.
func (m *Manager) ListSQLTables(ctx context.Context, conn *model.MiddlewareConnection, database string) ([]model.SQLTableInfo, error) {
	if database != "" && conn.Engine != "sqlite" {
		if err := ValidateSQLIdent(database); err != nil {
			return nil, err
		}
	}
	var sqlText string
	switch conn.Engine {
	case "mysql", "starrocks":
		sqlText = fmt.Sprintf(`SELECT TABLE_NAME, TABLE_TYPE, COALESCE(ENGINE,''), COALESCE(TABLE_ROWS,0), COALESCE(DATA_LENGTH,0), COALESCE(TABLE_COMMENT,'') FROM information_schema.TABLES WHERE TABLE_SCHEMA = %s ORDER BY TABLE_NAME;`, QuoteSQLString(database))
	case "postgres":
		sqlText = `SELECT table_schema || '.' || table_name AS name, table_type, '', 0, 0, '' FROM information_schema.tables WHERE table_schema NOT IN ('pg_catalog','information_schema') ORDER BY table_schema, table_name;`
	case "sqlite":
		sqlText = `SELECT name, UPPER(type), 'SQLite', 0, 0, '' FROM sqlite_master WHERE type IN ('table','view') AND name NOT LIKE 'sqlite_%' ORDER BY name;`
	case "clickhouse":
		sqlText = fmt.Sprintf(`SELECT name, 'TABLE', engine, coalesce(total_rows, 0), coalesce(total_bytes, 0), comment FROM system.tables WHERE database = %s ORDER BY name`, QuoteSQLString(database))
	default:
		return nil, fmt.Errorf("unsupported SQL engine: %s", conn.Engine)
	}

	res, err := m.runSQLInternal(ctx, conn, database, sqlText, 2000, 20*time.Second)
	if err != nil {
		return nil, err
	}
	list := make([]model.SQLTableInfo, 0, len(res.Rows))
	for _, r := range res.Rows {
		if len(r) == 0 {
			continue
		}
		t := model.SQLTableInfo{
			Name: cellToString(r[0]),
			Type: "TABLE",
		}
		if len(r) > 1 && cellToString(r[1]) != "" {
			tp := strings.ToUpper(cellToString(r[1]))
			if strings.Contains(tp, "VIEW") {
				t.Type = "VIEW"
			}
		}
		if len(r) > 2 {
			t.Engine = cellToString(r[2])
		}
		if len(r) > 3 {
			t.Rows = cellToInt64(r[3])
		}
		if len(r) > 4 {
			t.SizeBytes = cellToInt64(r[4])
		}
		if len(r) > 5 {
			t.Comment = cellToString(r[5])
		}
		list = append(list, t)
	}
	return list, nil
}

// GetSQLTableDetail fetches columns, indexes, and CREATE TABLE DDL.
func (m *Manager) GetSQLTableDetail(ctx context.Context, conn *model.MiddlewareConnection, database, table string) (*model.SQLTableDetail, error) {
	if err := ValidateSQLIdent(table); err != nil {
		return nil, err
	}
	if database != "" && conn.Engine != "sqlite" {
		if err := ValidateSQLIdent(database); err != nil {
			return nil, err
		}
	}

	detail := &model.SQLTableDetail{
		Database: database,
		Table:    table,
		Columns:  []model.SQLColumnMeta{},
		Indexes:  []model.SQLIndexMeta{},
	}

	switch conn.Engine {
	case "mysql", "starrocks":
		colSQL := fmt.Sprintf(`SELECT COLUMN_NAME, COLUMN_TYPE, IS_NULLABLE, COLUMN_KEY, COALESCE(COLUMN_DEFAULT,''), COALESCE(EXTRA,''), COALESCE(COLUMN_COMMENT,'') FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = %s AND TABLE_NAME = %s ORDER BY ORDINAL_POSITION;`,
			QuoteSQLString(database), QuoteSQLString(table))
		if res, err := m.runSQLInternal(ctx, conn, database, colSQL, 500, 15*time.Second); err == nil {
			for _, r := range res.Rows {
				if len(r) < 2 {
					continue
				}
				c := model.SQLColumnMeta{
					Name:     cellToString(r[0]),
					Type:     cellToString(r[1]),
					Nullable: strings.EqualFold(cellToString(r[2]), "YES"),
				}
				if len(r) > 3 {
					c.Key = cellToString(r[3])
				}
				if len(r) > 4 {
					c.Default = cellToString(r[4])
				}
				if len(r) > 5 {
					c.Extra = cellToString(r[5])
				}
				if len(r) > 6 {
					c.Comment = cellToString(r[6])
				}
				detail.Columns = append(detail.Columns, c)
			}
		}
		// Indexes
		if idxRes, err := m.runSQLInternal(ctx, conn, database, fmt.Sprintf("SHOW INDEX FROM %s.%s;", QuoteMySQLIdent(database), QuoteMySQLIdent(table)), 500, 15*time.Second); err == nil {
			idxMap := make(map[string]*model.SQLIndexMeta)
			var order []string
			colMap := make(map[string]int)
			for i, name := range idxRes.Columns {
				colMap[strings.ToLower(name)] = i
			}
			for _, r := range idxRes.Rows {
				kIdx, okK := colMap["key_name"]
				cIdx, okC := colMap["column_name"]
				if !okK || !okC || kIdx >= len(r) || cIdx >= len(r) {
					continue
				}
				kname := cellToString(r[kIdx])
				cname := cellToString(r[cIdx])
				im, exists := idxMap[kname]
				if !exists {
					uniq := false
					if nuIdx, ok := colMap["non_unique"]; ok && nuIdx < len(r) {
						uniq = cellToString(r[nuIdx]) == "0"
					}
					it := ""
					if tIdx, ok := colMap["index_type"]; ok && tIdx < len(r) {
						it = cellToString(r[tIdx])
					}
					im = &model.SQLIndexMeta{Name: kname, Unique: uniq, Type: it}
					idxMap[kname] = im
					order = append(order, kname)
				}
				im.Columns = append(im.Columns, cname)
			}
			for _, k := range order {
				detail.Indexes = append(detail.Indexes, *idxMap[k])
			}
		}
		// DDL
		if ddlRes, err := m.runSQLInternal(ctx, conn, database, fmt.Sprintf("SHOW CREATE TABLE %s.%s;", QuoteMySQLIdent(database), QuoteMySQLIdent(table)), 1, 15*time.Second); err == nil {
			if len(ddlRes.Rows) > 0 && len(ddlRes.Rows[0]) >= 2 {
				detail.DDL = cellToString(ddlRes.Rows[0][1])
			}
		}

	case "postgres":
		schemaName, tblName := splitPGTable(table)
		pkSet := make(map[string]bool)
		pkSQL := fmt.Sprintf(`SELECT kcu.column_name FROM information_schema.table_constraints tc JOIN information_schema.key_column_usage kcu ON tc.constraint_name = kcu.constraint_name AND tc.table_schema = kcu.table_schema WHERE tc.constraint_type = 'PRIMARY KEY' AND tc.table_schema = %s AND tc.table_name = %s;`,
			QuoteSQLString(schemaName), QuoteSQLString(tblName))
		if pkRes, err := m.runSQLInternal(ctx, conn, database, pkSQL, 100, 15*time.Second); err == nil {
			for _, r := range pkRes.Rows {
				if len(r) > 0 {
					pkSet[cellToString(r[0])] = true
				}
			}
		}
		colSQL := fmt.Sprintf(`SELECT column_name, data_type, is_nullable, COALESCE(column_default,'') FROM information_schema.columns WHERE table_schema = %s AND table_name = %s ORDER BY ordinal_position;`,
			QuoteSQLString(schemaName), QuoteSQLString(tblName))
		if res, err := m.runSQLInternal(ctx, conn, database, colSQL, 500, 15*time.Second); err == nil {
			for _, r := range res.Rows {
				if len(r) < 3 {
					continue
				}
				colName := cellToString(r[0])
				key := ""
				if pkSet[colName] {
					key = "PRI"
				}
				detail.Columns = append(detail.Columns, model.SQLColumnMeta{
					Name:     colName,
					Type:     cellToString(r[1]),
					Nullable: strings.EqualFold(cellToString(r[2]), "YES"),
					Default:  cellToString(r[3]),
					Key:      key,
				})
			}
		}
		idxSQL := fmt.Sprintf(`SELECT indexname, indexdef FROM pg_indexes WHERE schemaname = %s AND tablename = %s ORDER BY indexname;`,
			QuoteSQLString(schemaName), QuoteSQLString(tblName))
		if idxRes, err := m.runSQLInternal(ctx, conn, database, idxSQL, 200, 15*time.Second); err == nil {
			for _, r := range idxRes.Rows {
				if len(r) < 2 {
					continue
				}
				def := cellToString(r[1])
				detail.Indexes = append(detail.Indexes, model.SQLIndexMeta{
					Name:    cellToString(r[0]),
					Unique:  strings.Contains(strings.ToUpper(def), "UNIQUE"),
					Columns: []string{def},
				})
			}
		}
		// Synthesize DDL preview from columns
		var ddl strings.Builder
		ddl.WriteString(fmt.Sprintf("CREATE TABLE %s.%s (\n", QuotePGIdent(schemaName), QuotePGIdent(tblName)))
		for i, c := range detail.Columns {
			ddl.WriteString(fmt.Sprintf("  %s %s", QuotePGIdent(c.Name), c.Type))
			if !c.Nullable {
				ddl.WriteString(" NOT NULL")
			}
			if c.Default != "" {
				ddl.WriteString(" DEFAULT " + c.Default)
			}
			if i+1 < len(detail.Columns) {
				ddl.WriteString(",")
			}
			ddl.WriteString("\n")
		}
		ddl.WriteString(");")
		detail.DDL = ddl.String()

	case "sqlite":
		if res, err := m.runSQLInternal(ctx, conn, database, fmt.Sprintf("PRAGMA table_info(%s);", QuotePGIdent(table)), 500, 15*time.Second); err == nil {
			for _, r := range res.Rows {
				if len(r) < 6 {
					continue
				}
				key := ""
				if cellToString(r[5]) != "0" && cellToString(r[5]) != "" {
					key = "PRI"
				}
				detail.Columns = append(detail.Columns, model.SQLColumnMeta{
					Name:     cellToString(r[1]),
					Type:     cellToString(r[2]),
					Nullable: cellToString(r[3]) == "0",
					Default:  cellToString(r[4]),
					Key:      key,
				})
			}
		}
		if idxRes, err := m.runSQLInternal(ctx, conn, database, fmt.Sprintf("PRAGMA index_list(%s);", QuotePGIdent(table)), 200, 15*time.Second); err == nil {
			for _, r := range idxRes.Rows {
				if len(r) < 3 {
					continue
				}
				detail.Indexes = append(detail.Indexes, model.SQLIndexMeta{
					Name:   cellToString(r[1]),
					Unique: cellToString(r[2]) == "1",
				})
			}
		}
		if ddlRes, err := m.runSQLInternal(ctx, conn, database, fmt.Sprintf("SELECT sql FROM sqlite_master WHERE name = %s;", QuoteSQLString(table)), 1, 15*time.Second); err == nil {
			if len(ddlRes.Rows) > 0 && len(ddlRes.Rows[0]) > 0 {
				detail.DDL = cellToString(ddlRes.Rows[0][0])
			}
		}

	case "clickhouse":
		colSQL := fmt.Sprintf("SELECT name, type, default_expression, comment, is_in_primary_key FROM system.columns WHERE database = %s AND table = %s ORDER BY position",
			QuoteSQLString(database), QuoteSQLString(table))
		if res, err := m.runSQLInternal(ctx, conn, database, colSQL, 500, 15*time.Second); err == nil {
			for _, r := range res.Rows {
				if len(r) < 2 {
					continue
				}
				tp := cellToString(r[1])
				key := ""
				if len(r) > 4 && cellToString(r[4]) == "1" {
					key = "PRI"
				}
				detail.Columns = append(detail.Columns, model.SQLColumnMeta{
					Name:     cellToString(r[0]),
					Type:     tp,
					Nullable: strings.HasPrefix(tp, "Nullable("),
					Default:  cellToString(r[2]),
					Comment:  cellToString(r[3]),
					Key:      key,
				})
			}
		}
		if ddlRes, err := m.runSQLInternal(ctx, conn, database, fmt.Sprintf("SHOW CREATE TABLE %s.%s", QuoteMySQLIdent(database), QuoteMySQLIdent(table)), 1, 15*time.Second); err == nil {
			if len(ddlRes.Rows) > 0 && len(ddlRes.Rows[0]) > 0 {
				detail.DDL = cellToString(ddlRes.Rows[0][0])
			}
		}
	}

	return detail, nil
}

func splitPGTable(table string) (string, string) {
	if parts := strings.SplitN(table, ".", 2); len(parts) == 2 {
		return parts[0], parts[1]
	}
	return "public", table
}

// SQLUpdateRowRequest describes an inline table row update from the SQL results grid.
type SQLUpdateRowRequest struct {
	Database    string            `json:"database"`
	Table       string            `json:"table" binding:"required"`
	Set         map[string]any    `json:"set" binding:"required"`   // column -> new value (nil for NULL)
	Where       map[string]any    `json:"where" binding:"required"` // PK or original row columns -> original value (nil for IS NULL)
	ColumnTypes map[string]string `json:"columnTypes,omitempty"`    // optional column type hints (for ClickHouse numeric coercion)
}

type SQLUpdateRowResult struct {
	Success    bool   `json:"success"`
	SQL        string `json:"sql"`
	DurationMs int64  `json:"durationMs"`
}

func quoteIdentForEngine(engine, ident string) string {
	switch engine {
	case "postgres":
		parts := strings.Split(ident, ".")
		for i := range parts {
			parts[i] = QuotePGIdent(parts[i])
		}
		return strings.Join(parts, ".")
	case "sqlite":
		return QuotePGIdent(ident)
	default:
		parts := strings.Split(ident, ".")
		for i := range parts {
			parts[i] = QuoteMySQLIdent(parts[i])
		}
		return strings.Join(parts, ".")
	}
}

func isNumericColumnType(colType string) bool {
	u := strings.ToUpper(strings.TrimSpace(colType))
	u = strings.TrimPrefix(u, "NULLABLE(")
	u = strings.TrimPrefix(u, "LOWCARDINALITY(")
	return strings.HasPrefix(u, "INT") ||
		strings.HasPrefix(u, "UINT") ||
		strings.HasPrefix(u, "BIGINT") ||
		strings.HasPrefix(u, "SMALLINT") ||
		strings.HasPrefix(u, "TINYINT") ||
		strings.HasPrefix(u, "FLOAT") ||
		strings.HasPrefix(u, "DOUBLE") ||
		strings.HasPrefix(u, "DECIMAL") ||
		strings.HasPrefix(u, "NUMERIC") ||
		strings.HasPrefix(u, "REAL")
}

func formatSQLLiteral(engine string, val any, colType string) string {
	if val == nil {
		return "NULL"
	}
	switch v := val.(type) {
	case bool:
		if engine == "sqlite" {
			if v {
				return "1"
			}
			return "0"
		}
		if v {
			return "TRUE"
		}
		return "FALSE"
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64)
	case int:
		return strconv.Itoa(v)
	case int64:
		return strconv.FormatInt(v, 10)
	case string:
		if engine == "clickhouse" && isNumericColumnType(colType) {
			trimmed := strings.TrimSpace(v)
			if trimmed != "" {
				if _, err := strconv.ParseFloat(trimmed, 64); err == nil {
					return trimmed
				}
			}
		}
		return QuoteSQLStringForEngine(engine, v)
	default:
		return QuoteSQLStringForEngine(engine, fmt.Sprint(v))
	}
}

// buildUpdateRowSQL constructs a strictly validated, safely escaped single-row UPDATE statement.
func buildUpdateRowSQL(engine, database string, req SQLUpdateRowRequest) (string, error) {
	table := strings.TrimSpace(req.Table)
	if err := ValidateSQLIdent(table); err != nil {
		return "", fmt.Errorf("invalid table name: %w", err)
	}
	if database != "" && engine != "sqlite" {
		if err := ValidateSQLIdent(database); err != nil {
			return "", fmt.Errorf("invalid database name: %w", err)
		}
	}
	if len(req.Set) == 0 {
		return "", errors.New("at least one column to update is required")
	}
	if len(req.Where) == 0 {
		return "", errors.New("WHERE key columns are required for safe row update")
	}

	setKeys := make([]string, 0, len(req.Set))
	for col := range req.Set {
		if err := ValidateSQLIdent(col); err != nil {
			return "", fmt.Errorf("invalid column name %q: %w", col, err)
		}
		setKeys = append(setKeys, col)
	}
	sort.Strings(setKeys)

	whereKeys := make([]string, 0, len(req.Where))
	for col := range req.Where {
		if err := ValidateSQLIdent(col); err != nil {
			return "", fmt.Errorf("invalid where column %q: %w", col, err)
		}
		whereKeys = append(whereKeys, col)
	}
	sort.Strings(whereKeys)

	setParts := make([]string, 0, len(setKeys))
	for _, col := range setKeys {
		colRef := quoteIdentForEngine(engine, col)
		lit := formatSQLLiteral(engine, req.Set[col], req.ColumnTypes[col])
		setParts = append(setParts, fmt.Sprintf("%s = %s", colRef, lit))
	}

	whereParts := make([]string, 0, len(whereKeys))
	for _, col := range whereKeys {
		colRef := quoteIdentForEngine(engine, col)
		val := req.Where[col]
		if val == nil {
			whereParts = append(whereParts, fmt.Sprintf("%s IS NULL", colRef))
		} else {
			lit := formatSQLLiteral(engine, val, req.ColumnTypes[col])
			whereParts = append(whereParts, fmt.Sprintf("%s = %s", colRef, lit))
		}
	}

	tableRef := quoteIdentForEngine(engine, table)
	if database != "" && !strings.Contains(table, ".") && (engine == "mysql" || engine == "starrocks" || engine == "clickhouse") {
		tableRef = QuoteMySQLIdent(database) + "." + QuoteMySQLIdent(table)
	}

	switch engine {
	case "mysql":
		return fmt.Sprintf("UPDATE %s SET %s WHERE %s LIMIT 1;", tableRef, strings.Join(setParts, ", "), strings.Join(whereParts, " AND ")), nil
	case "starrocks", "postgres", "sqlite":
		return fmt.Sprintf("UPDATE %s SET %s WHERE %s;", tableRef, strings.Join(setParts, ", "), strings.Join(whereParts, " AND ")), nil
	case "clickhouse":
		return fmt.Sprintf("ALTER TABLE %s UPDATE %s WHERE %s SETTINGS mutations_sync = 1;", tableRef, strings.Join(setParts, ", "), strings.Join(whereParts, " AND ")), nil
	default:
		return "", fmt.Errorf("inline update is not supported for engine: %s", engine)
	}
}

// UpdateSQLRow executes a structured inline row update from the SQL results grid.
func (m *Manager) UpdateSQLRow(ctx context.Context, conn *model.MiddlewareConnection, req SQLUpdateRowRequest, isViewer bool, username string) (*SQLUpdateRowResult, error) {
	if isViewer || conn.ReadOnly {
		return nil, errors.New("read-only mode: write operations are disabled")
	}
	updateSQL, err := buildUpdateRowSQL(conn.Engine, strings.TrimSpace(req.Database), req)
	if err != nil {
		return nil, err
	}

	start := time.Now()
	_, runErr := m.runSQLInternal(ctx, conn, req.Database, updateSQL, 1, 0)
	dur := time.Since(start).Milliseconds()

	status := "ok"
	errMsg := ""
	if runErr != nil {
		status = "error"
		errMsg = runErr.Error()
	}
	if m.store != nil {
		_ = m.store.AddMWQueryHistory(&model.MWQueryHistory{
			ConnectionID: conn.ID,
			Category:     "database",
			DatabaseName: req.Database,
			QueryText:    updateSQL,
			DurationMs:   dur,
			RowCount:     1,
			Status:       status,
			Error:        errMsg,
			CreatedBy:    username,
		})
	}
	if runErr != nil {
		return nil, runErr
	}
	return &SQLUpdateRowResult{
		Success:    true,
		SQL:        updateSQL,
		DurationMs: dur,
	}, nil
}

// ExecuteSQL executes a user SQL query with RBAC read-only enforcement, dangerous-query guardrails, and pagination.
func (m *Manager) ExecuteSQL(ctx context.Context, conn *model.MiddlewareConnection, database, sqlText string, page, pageSize int, isViewer, confirmDangerous bool, username string) (*model.SQLQueryResult, error) {
	sqlText = strings.TrimSpace(sqlText)
	if sqlText == "" {
		return nil, errors.New("SQL query cannot be empty")
	}
	if blocked, reason := HasClientMetaCommand(sqlText); blocked {
		return nil, errors.New(reason)
	}
	if isViewer || conn.ReadOnly {
		if !IsReadOnlySQL(sqlText) {
			return nil, errors.New("read-only mode: only SELECT / SHOW / EXPLAIN / DESCRIBE queries are allowed")
		}
	}
	if !confirmDangerous {
		if danger, reason := IsDangerousSQL(sqlText); danger {
			return nil, fmt.Errorf("DANGEROUS_CONFIRM_REQUIRED: %s", reason)
		}
	}

	if page <= 0 {
		page = 1
	}
	if pageSize <= 0 || pageSize > 2000 {
		pageSize = 200
	}

	// Fetch up to page*pageSize + 1 rows and slice the requested page so arbitrary SQL (including SHOW/EXPLAIN/CTEs) works reliably.
	fetchCap := page*pageSize + 1
	if fetchCap > 5001 {
		fetchCap = 5001
	}
	opts := ParseConnOptions(conn.OptionsJSON)
	timeout := time.Duration(opts.TimeoutSec) * time.Second

	res, err := m.runSQLInternal(ctx, conn, database, sqlText, fetchCap, timeout)
	if err != nil {
		if conn.ID != "" {
			_ = m.store.AddMWQueryHistory(&model.MWQueryHistory{
				ConnectionID: conn.ID,
				Category:     "database",
				DatabaseName: database,
				QueryText:    sqlText,
				Status:       "error",
				Error:        err.Error(),
				CreatedBy:    username,
			})
		}
		return nil, err
	}

	startIdx := (page - 1) * pageSize
	if startIdx >= len(res.Rows) {
		res.Rows = [][]any{}
		res.HasMore = false
	} else {
		endIdx := startIdx + pageSize
		if endIdx < len(res.Rows) {
			res.Rows = res.Rows[startIdx:endIdx]
			res.HasMore = true
		} else {
			res.Rows = res.Rows[startIdx:]
		}
	}
	res.RowCount = len(res.Rows)
	res.Page = page
	res.PageSize = pageSize

	if conn.ID != "" {
		_ = m.store.AddMWQueryHistory(&model.MWQueryHistory{
			ConnectionID: conn.ID,
			Category:     "database",
			DatabaseName: database,
			QueryText:    sqlText,
			DurationMs:   res.DurationMs,
			RowCount:     res.RowCount,
			Status:       "success",
			CreatedBy:    username,
		})
	}
	return res, nil
}

// StreamExportSQL exports either a table or custom SELECT query directly to an HTTP response writer.
func (m *Manager) StreamExportSQL(ctx context.Context, conn *model.MiddlewareConnection, database, table, whereClause, customSQL, format string, w io.Writer) error {
	format = strings.ToLower(strings.TrimSpace(format))
	if format == "" {
		format = "csv"
	}

	// Use native dump for full-table SQL export on MySQL/PostgreSQL/SQLite when no custom query/WHERE is set
	if format == "sql" && customSQL == "" && whereClause == "" && table != "" {
		if err := m.tryNativeSQLDump(ctx, conn, database, table, w); err == nil {
			return nil
		}
	}

	querySQL := strings.TrimSpace(customSQL)
	if querySQL == "" {
		if table == "" {
			return errors.New("table or query is required for export")
		}
		if err := ValidateSQLIdent(table); err != nil {
			return err
		}
		var qualified string
		switch conn.Engine {
		case "postgres":
			s, t := splitPGTable(table)
			qualified = QuotePGIdent(s) + "." + QuotePGIdent(t)
		case "sqlite":
			qualified = QuotePGIdent(table)
		default:
			if database != "" {
				qualified = QuoteMySQLIdent(database) + "." + QuoteMySQLIdent(table)
			} else {
				qualified = QuoteMySQLIdent(table)
			}
		}
		querySQL = "SELECT * FROM " + qualified
		if wc := strings.TrimSpace(whereClause); wc != "" {
			if strings.Contains(wc, ";") || strings.Contains(wc, "--") || strings.Contains(wc, "/*") {
				return errors.New("invalid WHERE clause: semicolons and SQL comments are not allowed")
			}
			if blocked, reason := HasClientMetaCommand(wc); blocked {
				return errors.New(reason)
			}
			querySQL += " WHERE " + wc
		}
		if !IsReadOnlySQL(querySQL) {
			return errors.New("export query must be strictly read-only")
		}
		if conn.Engine != "clickhouse" {
			querySQL += ";"
		}
	} else {
		if !IsReadOnlySQL(querySQL) {
			return errors.New("only read-only SELECT queries can be exported")
		}
	}

	// Stream directly via StartStream for CSV/JSONL on large exports or fallback to parsed result
	res, err := m.runSQLInternal(ctx, conn, database, querySQL, 100000, 5*time.Minute)
	if err != nil {
		return err
	}
	if flusher, ok := w.(http.Flusher); ok {
		defer flusher.Flush()
	}
	return FormatResultAsExportForEngine(res, conn.Engine, table, format, w)
}

func (m *Manager) tryNativeSQLDump(ctx context.Context, conn *model.MiddlewareConnection, database, table string, w io.Writer) error {
	if err := ValidateSQLIdent(table); err != nil {
		return err
	}
	pw, err := m.decryptSecret(conn.PasswordEnc)
	if err != nil {
		return err
	}
	cleanPw := strings.ReplaceAll(strings.ReplaceAll(pw, "\r", ""), "\n", "")
	rawTargetHost := strings.TrimSpace(conn.TargetHost)
	targetHost := rawTargetHost
	if targetHost == "" && conn.Engine != "postgres" && conn.Engine != "mysql" {
		targetHost = "127.0.0.1"
	}

	var script, stdinData string
	switch conn.Engine {
	case "mysql":
		port := conn.TargetPort
		if port <= 0 {
			port = 3306
		}
		var sb strings.Builder
		sb.WriteString(mkTempDirPreamble)
		sb.WriteString("IFS= read -r __pw\n")
		if pw != "" {
			sb.WriteString(`printf '[client]\npassword="%s"\n' "$__pw" > "$__d/my.cnf" && chmod 600 "$__d/my.cnf"` + "\n")
		}
		args := []string{"mysqldump"}
		if pw != "" {
			args = append(args, `--defaults-extra-file="$__d/my.cnf"`)
		}
		args = append(args, "--single-transaction", "--skip-lock-tables")
		if rawTargetHost != "" {
			args = append(args, "-h", ShellQuote(rawTargetHost), "-P", strconv.Itoa(port))
		} else if conn.TargetPort > 0 {
			args = append(args, "-P", strconv.Itoa(conn.TargetPort))
		}
		if conn.Username != "" {
			args = append(args, "-u", ShellQuote(conn.Username))
		}
		args = append(args, ShellQuote(database), ShellQuote(table))
		sb.WriteString(strings.Join(args, " ") + "\n")
		script = sb.String()
		stdinData = escapeMySQLCnfValue(cleanPw) + "\n"

	case "postgres":
		port := conn.TargetPort
		if port <= 0 {
			port = 5432
		}
		var sb strings.Builder
		sb.WriteString(mkTempDirPreamble)
		sb.WriteString("IFS= read -r __pw\n")
		escapedPw := strings.ReplaceAll(strings.ReplaceAll(cleanPw, `\`, `\\`), `:`, `\:`)
		if pw != "" {
			user := conn.Username
			if user == "" {
				user = "*"
			}
			pgpassHost := "*"
			if rawTargetHost != "" {
				pgpassHost = escapePGPassField(rawTargetHost)
			}
			sb.WriteString(fmt.Sprintf(`printf '%%s:%%s:*:%%s:%%s\n' %s %s %s "$__pw" > "$__d/pgpass" && chmod 600 "$__d/pgpass"`+"\n",
				ShellQuote(pgpassHost), ShellQuote(strconv.Itoa(port)), ShellQuote(user)))
			sb.WriteString(`export PGPASSFILE="$__d/pgpass"` + "\n")
		}
		args := []string{"pg_dump", "--inserts"}
		if rawTargetHost != "" {
			args = append(args, "-h", ShellQuote(rawTargetHost))
		}
		args = append(args, "-p", strconv.Itoa(port))
		if conn.Username != "" {
			args = append(args, "-U", ShellQuote(conn.Username))
		}
		args = append(args, "-d", ShellQuote(database), "-t", ShellQuote(table))
		sb.WriteString(strings.Join(args, " ") + "\n")
		script = sb.String()
		stdinData = escapedPw + "\n"

	case "sqlite":
		opts := ParseConnOptions(conn.OptionsJSON)
		if forceGo, _ := m.shouldUseGoSQLite(conn, opts); forceGo {
			return errors.New("use Go SQL export fallback")
		}
		if err := ValidateCLIPathForEngine("sqlite", conn.CLIPath); err != nil {
			return err
		}
		bin := resolveCLIBin(conn.CLIPath, "sqlite3")
		script = fmt.Sprintf("%s %s %s\n", ShellQuote(bin), ShellQuote(conn.DatabaseName), ShellQuote(".dump "+table))

	default:
		return errors.New("no native dump tool")
	}

	sh, err := m.StartStream(ctx, conn, script, stdinData)
	if err != nil {
		return err
	}
	defer sh.Close()

	n, copyErr := io.Copy(w, sh.Stdout)
	waitErr := sh.Wait()
	if copyErr != nil {
		return copyErr
	}
	if waitErr != nil && n == 0 {
		return fmt.Errorf("%v: %s", waitErr, strings.TrimSpace(sh.Stderr.String()))
	}
	return nil
}

// ImportSQLData imports SQL scripts, CSV, JSON, or JSONL files into the target database/table.
func (m *Manager) ImportSQLData(ctx context.Context, conn *model.MiddlewareConnection, database, table, format, conflictMode string, r io.Reader) (*model.SQLImportResult, error) {
	if conn.ReadOnly {
		return nil, errors.New("connection is read-only")
	}
	start := time.Now()
	format = strings.ToLower(strings.TrimSpace(format))
	rawBytes, err := io.ReadAll(io.LimitReader(r, 64<<20)) // 64MB cap
	if err != nil {
		return nil, fmt.Errorf("read upload: %w", err)
	}

	if format == "sql" {
		sqlContent := strings.TrimSpace(string(rawBytes))
		if sqlContent == "" {
			return nil, errors.New("SQL script is empty")
		}
		if blocked, reason := HasClientMetaCommand(sqlContent); blocked {
			return nil, errors.New(reason)
		}
		_, err := m.runSQLInternal(ctx, conn, database, sqlContent, 10, 5*time.Minute)
		if err != nil {
			return &model.SQLImportResult{
				Success:    false,
				DurationMs: time.Since(start).Milliseconds(),
				Errors:     []string{err.Error()},
			}, err
		}
		return &model.SQLImportResult{
			Success:    true,
			DurationMs: time.Since(start).Milliseconds(),
			Message:    "SQL script executed successfully",
		}, nil
	}

	if table == "" {
		return nil, errors.New("target table is required for CSV/JSON import")
	}
	if err := ValidateSQLIdent(table); err != nil {
		return nil, err
	}

	// Parse rows from CSV / JSON / JSONL
	var cols []string
	var rows [][]any

	switch format {
	case "csv":
		cr := csv.NewReader(bytesReader(rawBytes))
		cr.FieldsPerRecord = -1
		cr.LazyQuotes = true
		hdr, err := cr.Read()
		if err != nil {
			return nil, fmt.Errorf("parse CSV header: %w", err)
		}
		if len(hdr) > 0 {
			hdr[0] = strings.TrimPrefix(hdr[0], "\ufeff")
		}
		cols = hdr
		for {
			rec, err := cr.Read()
			if err == io.EOF {
				break
			}
			if err != nil {
				return nil, fmt.Errorf("parse CSV row: %w", err)
			}
			row := make([]any, len(cols))
			for i := range cols {
				if i < len(rec) {
					row[i] = rec[i]
				}
			}
			rows = append(rows, row)
		}

	case "json":
		var objs []map[string]any
		if err := json.Unmarshal(rawBytes, &objs); err != nil {
			return nil, fmt.Errorf("parse JSON array: %w", err)
		}
		cols, rows = objectsToTable(objs)

	case "jsonl":
		var objs []map[string]any
		sc := bufio.NewScanner(bytesReader(rawBytes))
		sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" {
				continue
			}
			var obj map[string]any
			if err := json.Unmarshal([]byte(line), &obj); err != nil {
				return nil, fmt.Errorf("parse JSONL line: %w", err)
			}
			objs = append(objs, obj)
		}
		cols, rows = objectsToTable(objs)

	default:
		return nil, fmt.Errorf("unsupported import format: %s", format)
	}

	if len(cols) == 0 || len(rows) == 0 {
		return &model.SQLImportResult{
			Success:    true,
			DurationMs: time.Since(start).Milliseconds(),
			Message:    "No rows to import",
		}, nil
	}

	// Build batched multi-row INSERT script (500 rows per batch)
	quotedCols := make([]string, len(cols))
	for i, c := range cols {
		if err := ValidateSQLIdent(c); err != nil {
			return nil, fmt.Errorf("invalid column %q: %w", c, err)
		}
		if conn.Engine == "postgres" || conn.Engine == "sqlite" {
			quotedCols[i] = QuotePGIdent(c)
		} else {
			quotedCols[i] = QuoteMySQLIdent(c)
		}
	}

	var qualTable string
	switch conn.Engine {
	case "postgres":
		s, t := splitPGTable(table)
		qualTable = QuotePGIdent(s) + "." + QuotePGIdent(t)
	case "sqlite":
		qualTable = QuotePGIdent(table)
	default:
		if database != "" {
			qualTable = QuoteMySQLIdent(database) + "." + QuoteMySQLIdent(table)
		} else {
			qualTable = QuoteMySQLIdent(table)
		}
	}

	insertVerb := "INSERT INTO"
	if conflictMode == "ignore" {
		switch conn.Engine {
		case "mysql", "starrocks":
			insertVerb = "INSERT IGNORE INTO"
		case "sqlite":
			insertVerb = "INSERT OR IGNORE INTO"
		}
	} else if conflictMode == "replace" {
		switch conn.Engine {
		case "mysql", "starrocks":
			insertVerb = "REPLACE INTO"
		case "sqlite":
			insertVerb = "INSERT OR REPLACE INTO"
		}
	}

	var inserted int64
	var errs []string
	batchSize := 300
	for i := 0; i < len(rows); i += batchSize {
		end := i + batchSize
		if end > len(rows) {
			end = len(rows)
		}
		var sb strings.Builder
		sb.WriteString(insertVerb)
		sb.WriteByte(' ')
		sb.WriteString(qualTable)
		sb.WriteString(" (")
		sb.WriteString(strings.Join(quotedCols, ", "))
		sb.WriteString(") VALUES ")
		for rIdx, row := range rows[i:end] {
			if rIdx > 0 {
				sb.WriteString(", ")
			}
			sb.WriteByte('(')
			for cIdx := range cols {
				if cIdx > 0 {
					sb.WriteString(", ")
				}
				if cIdx >= len(row) || row[cIdx] == nil {
					sb.WriteString("NULL")
				} else {
					sb.WriteString(QuoteSQLStringForEngine(conn.Engine, fmt.Sprint(row[cIdx])))
				}
			}
			sb.WriteByte(')')
		}
		if conn.Engine == "postgres" && conflictMode == "ignore" {
			sb.WriteString(" ON CONFLICT DO NOTHING")
		}
		if conn.Engine != "clickhouse" {
			sb.WriteByte(';')
		}

		if _, err := m.runSQLInternal(ctx, conn, database, sb.String(), 1, 2*time.Minute); err != nil {
			errs = append(errs, fmt.Sprintf("rows %d-%d: %v", i+1, end, err))
			if len(errs) >= 5 {
				break
			}
		} else {
			inserted += int64(end - i)
		}
	}

	failed := int64(len(rows)) - inserted
	return &model.SQLImportResult{
		Success:      len(errs) == 0,
		InsertedRows: inserted,
		FailedRows:   failed,
		DurationMs:   time.Since(start).Milliseconds(),
		Errors:       errs,
		Message:      fmt.Sprintf("Imported %d rows (%d failed)", inserted, failed),
	}, nil
}

func bytesReader(b []byte) io.Reader {
	return strings.NewReader(string(b))
}

func objectsToTable(objs []map[string]any) ([]string, [][]any) {
	colIndex := make(map[string]int)
	var cols []string
	for _, o := range objs {
		for k := range o {
			if _, ok := colIndex[k]; !ok {
				colIndex[k] = len(cols)
				cols = append(cols, k)
			}
		}
	}
	rows := make([][]any, 0, len(objs))
	for _, o := range objs {
		row := make([]any, len(cols))
		for k, v := range o {
			row[colIndex[k]] = v
		}
		rows = append(rows, row)
	}
	return cols, rows
}
