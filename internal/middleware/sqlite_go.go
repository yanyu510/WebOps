package middleware

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	_ "modernc.org/sqlite"

	"webops/internal/model"
)

const maxRemoteSQLiteBytes int64 = 256 << 20 // 256 MiB safety cap for remote SSH sync

func (m *Manager) sqliteCacheKey(conn *model.MiddlewareConnection) string {
	return conn.HostID + "|" + conn.ExecMode + "|" + conn.ContainerName + "|" + strings.TrimSpace(conn.CLIPath)
}

func (m *Manager) isSQLiteCLIMarkedMissing(conn *model.MiddlewareConnection) bool {
	if v, ok := m.sqliteCLIMissing.Load(m.sqliteCacheKey(conn)); ok {
		if ts, ok2 := v.(time.Time); ok2 && time.Since(ts) < 5*time.Minute {
			return true
		}
		m.sqliteCLIMissing.Delete(m.sqliteCacheKey(conn))
	}
	return false
}

func (m *Manager) markSQLiteCLIMissing(conn *model.MiddlewareConnection) {
	m.sqliteCLIMissing.Store(m.sqliteCacheKey(conn), time.Now())
}

// shouldUseGoSQLite decides whether a SQLite connection should run via the embedded pure-Go
// modernc.org/sqlite driver directly (forceGo) and whether CLI-missing errors may fall back to Go.
func (m *Manager) shouldUseGoSQLite(conn *model.MiddlewareConnection, opts ConnOptions) (forceGo bool, allowFallback bool) {
	if conn.Engine != "sqlite" {
		return false, false
	}
	switch strings.ToLower(strings.TrimSpace(opts.SQLiteDriver)) {
	case "cli":
		return false, false
	case "go":
		return true, true
	default: // "auto" or ""
		if conn.ExecMode == "local" {
			return true, true
		}
		if m.isSQLiteCLIMarkedMissing(conn) {
			return true, true
		}
		return false, true
	}
}

func isMissingSQLiteCLIError(exitCode int, stderr, stdout string, err error) bool {
	if exitCode == 127 {
		return true
	}
	combined := strings.ToLower(stderr + "\n" + stdout)
	if err != nil {
		combined += "\n" + strings.ToLower(err.Error())
	}
	return strings.Contains(combined, "sqlite3: not found") ||
		strings.Contains(combined, "sqlite3: command not found") ||
		strings.Contains(combined, "executable file not found") ||
		(strings.Contains(combined, "sqlite3") && strings.Contains(combined, "no such file or directory"))
}

// runSQLiteGo executes SQL against a SQLite database using the built-in pure-Go modernc.org/sqlite driver.
// In local mode it opens the file directly in place; in remote host/docker/podman mode it pulls the file
// (including any -wal sidecar) via SSH, runs in Go, and atomically pushes back with optimistic hash check on writes.
func (m *Manager) runSQLiteGo(ctx context.Context, conn *model.MiddlewareConnection, sqlText string, maxRows int, timeout time.Duration) (*model.SQLQueryResult, error) {
	dbPath := strings.TrimSpace(conn.DatabaseName)
	if dbPath == "" {
		return nil, errors.New("SQLite database file path is required")
	}
	if err := ValidateSingleLineField("database", dbPath, 300); err != nil {
		return nil, err
	}
	if timeout <= 0 {
		opts := ParseConnOptions(conn.OptionsJSON)
		timeout = time.Duration(opts.TimeoutSec) * time.Second
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	queryReadOnly := isSQLiteReadOnlyStatement(sqlText)

	if conn.ExecMode == "local" {
		resolved := expandLocalTilde(dbPath)
		return execSQLiteGoOnFile(runCtx, resolved, sqlText, maxRows, conn.ReadOnly, queryReadOnly)
	}
	return m.runSQLiteGoRemote(runCtx, conn, dbPath, sqlText, maxRows, conn.ReadOnly, queryReadOnly)
}

func expandLocalTilde(p string) string {
	if strings.HasPrefix(p, "~/") {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			return filepath.Join(home, p[2:])
		}
	}
	return p
}

func isSQLiteReadOnlyStatement(sqlText string) bool {
	if IsReadOnlySQL(sqlText) {
		return true
	}
	// PRAGMA read queries (e.g. PRAGMA table_info(...), PRAGMA index_list(...)) are read-only if they don't contain '='
	stmts := splitSQLiteStatements(sqlText)
	if len(stmts) == 0 {
		return true
	}
	for _, s := range stmts {
		u := strings.ToUpper(strings.TrimSpace(stripLeadingSQLComments(s)))
		if strings.HasPrefix(u, "PRAGMA ") && !strings.Contains(u, "=") {
			continue
		}
		if !IsReadOnlySQL(s) {
			return false
		}
	}
	return true
}

func statementReturnsRows(stmt string) bool {
	u := strings.ToUpper(strings.TrimSpace(stripLeadingSQLComments(stmt)))
	if strings.HasPrefix(u, "SELECT") ||
		strings.HasPrefix(u, "WITH") ||
		strings.HasPrefix(u, "EXPLAIN") ||
		strings.HasPrefix(u, "VALUES") {
		return true
	}
	if strings.HasPrefix(u, "PRAGMA") && !strings.Contains(u, "=") {
		return true
	}
	if strings.Contains(u, " RETURNING ") {
		return true
	}
	return false
}

func stripLeadingSQLComments(s string) string {
	for {
		s = strings.TrimSpace(s)
		if strings.HasPrefix(s, "--") {
			if idx := strings.IndexByte(s, '\n'); idx >= 0 {
				s = s[idx+1:]
				continue
			}
			return ""
		}
		if strings.HasPrefix(s, "/*") {
			if idx := strings.Index(s, "*/"); idx >= 0 {
				s = s[idx+2:]
				continue
			}
			return ""
		}
		return s
	}
}

// splitSQLiteStatements splits a SQL script on top-level semicolons while respecting quotes, comments, and BEGIN..END blocks.
func splitSQLiteStatements(sqlText string) []string {
	var stmts []string
	var cur strings.Builder
	inSingle := false
	inDouble := false
	inLineComment := false
	inBlockComment := false
	beginDepth := 0

	flush := func() {
		s := strings.TrimSpace(cur.String())
		cur.Reset()
		if s != "" && strings.TrimSpace(stripLeadingSQLComments(s)) != "" {
			stmts = append(stmts, s)
		}
	}

	n := len(sqlText)
	for i := 0; i < n; i++ {
		ch := sqlText[i]
		next := byte(0)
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
			if ch == '\'' {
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
			if ch == '"' {
				if next == '"' {
					cur.WriteByte(next)
					i++
				} else {
					inDouble = false
				}
			}
			continue
		}

		if ch == '-' && next == '-' {
			inLineComment = true
			cur.WriteByte(ch)
			cur.WriteByte(next)
			i++
			continue
		}
		if ch == '/' && next == '*' {
			inBlockComment = true
			cur.WriteByte(ch)
			cur.WriteByte(next)
			i++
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

		// Track trigger/block BEGIN ... END
		if isWordStart(sqlText, i) {
			if matchKeywordAt(sqlText, i, "BEGIN") {
				// Ignore standalone transaction "BEGIN;" or "BEGIN TRANSACTION"
				after := strings.ToUpper(strings.TrimSpace(sqlText[i+5:]))
				if !strings.HasPrefix(after, ";") && !strings.HasPrefix(after, "TRANSACTION") &&
					!strings.HasPrefix(after, "DEFERRED") && !strings.HasPrefix(after, "IMMEDIATE") &&
					!strings.HasPrefix(after, "EXCLUSIVE") {
					beginDepth++
				}
			} else if matchKeywordAt(sqlText, i, "END") && beginDepth > 0 {
				beginDepth--
			}
		}

		if ch == ';' && beginDepth == 0 {
			flush()
			continue
		}
		cur.WriteByte(ch)
	}
	flush()
	return stmts
}

func isIdentByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}

func isWordStart(s string, idx int) bool {
	if idx == 0 {
		return isIdentByte(s[idx])
	}
	return isIdentByte(s[idx]) && !isIdentByte(s[idx-1])
}

func matchKeywordAt(s string, idx int, kw string) bool {
	end := idx + len(kw)
	if end > len(s) {
		return false
	}
	if !strings.EqualFold(s[idx:end], kw) {
		return false
	}
	if end < len(s) && isIdentByte(s[end]) {
		return false
	}
	return true
}

// encodeSQLiteURIPath percent-encodes characters with special meaning in SQLite file: URIs
// so database file paths cannot inject or override query parameters such as mode=ro.
func encodeSQLiteURIPath(p string) string {
	return strings.NewReplacer("%", "%25", "?", "%3F", "#", "%23").Replace(p)
}

func execSQLiteGoOnFile(ctx context.Context, filePath string, sqlText string, maxRows int, connReadOnly bool, queryReadOnly bool) (*model.SQLQueryResult, error) {
	start := time.Now()
	fileExists := false
	if filePath != ":memory:" {
		if st, err := os.Stat(filePath); err != nil {
			if os.IsNotExist(err) {
				if connReadOnly {
					return nil, fmt.Errorf("SQLite database file not found: %s", filePath)
				}
			} else {
				return nil, err
			}
		} else if st.IsDir() {
			return nil, fmt.Errorf("SQLite path is a directory, not a database file: %s", filePath)
		} else {
			fileExists = true
		}
	}

	openRO := connReadOnly || (queryReadOnly && fileExists)
	dsn := filePath
	if filePath != ":memory:" {
		params := "_pragma=busy_timeout(5000)&_pragma=foreign_keys(ON)"
		if openRO {
			params += "&_pragma=query_only(ON)&mode=ro"
		}
		dsn = fmt.Sprintf("file:%s?%s", encodeSQLiteURIPath(filePath), params)
	}

	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	defer func() {
		if !openRO && filePath != ":memory:" {
			_, _ = db.Exec("PRAGMA wal_checkpoint(TRUNCATE)")
		}
		_ = db.Close()
	}()
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	stmts := splitSQLiteStatements(sqlText)
	if len(stmts) == 0 {
		return &model.SQLQueryResult{
			Columns:    []string{},
			Rows:       [][]any{},
			DurationMs: time.Since(start).Milliseconds(),
		}, nil
	}

	var lastResult *model.SQLQueryResult
	var totalAffected int64

	for _, stmt := range stmts {
		if statementReturnsRows(stmt) {
			rows, err := db.QueryContext(ctx, stmt)
			if err != nil {
				return nil, err
			}
			cols, err := rows.Columns()
			if err != nil {
				_ = rows.Close()
				return nil, err
			}
			res := &model.SQLQueryResult{
				Columns: cols,
				Rows:    [][]any{},
			}
			rawVals := make([]any, len(cols))
			scanArgs := make([]any, len(cols))
			for i := range rawVals {
				scanArgs[i] = &rawVals[i]
			}
			for rows.Next() {
				if maxRows > 0 && len(res.Rows) >= maxRows {
					res.HasMore = true
					res.Truncated = true
					break
				}
				if err := rows.Scan(scanArgs...); err != nil {
					_ = rows.Close()
					return nil, err
				}
				row := make([]any, len(cols))
				for i, v := range rawVals {
					row[i] = normalizeSQLiteGoValue(v)
				}
				res.Rows = append(res.Rows, row)
			}
			if err := rows.Err(); err != nil {
				_ = rows.Close()
				return nil, err
			}
			_ = rows.Close()
			res.RowCount = len(res.Rows)
			lastResult = res
		} else {
			execRes, err := db.ExecContext(ctx, stmt)
			if err != nil {
				return nil, err
			}
			if n, err := execRes.RowsAffected(); err == nil && n > 0 {
				totalAffected += n
			}
		}
	}

	dur := time.Since(start).Milliseconds()
	if lastResult != nil {
		lastResult.DurationMs = dur
		return lastResult, nil
	}
	return &model.SQLQueryResult{
		Columns:    []string{},
		Rows:       [][]any{},
		DurationMs: dur,
		Message:    fmt.Sprintf("OK (%d row(s) affected)", totalAffected),
	}, nil
}

func normalizeSQLiteGoValue(v any) any {
	if v == nil {
		return nil
	}
	switch val := v.(type) {
	case []byte:
		if utf8.Valid(val) && !bytes.ContainsRune(val, '\x00') {
			return string(val)
		}
		if len(val) > 64 {
			return "0x" + hex.EncodeToString(val[:64]) + fmt.Sprintf("... (%d bytes)", len(val))
		}
		return "0x" + hex.EncodeToString(val)
	case int64:
		return strconv.FormatInt(val, 10)
	case float64:
		return strconv.FormatFloat(val, 'f', -1, 64)
	case bool:
		if val {
			return "1"
		}
		return "0"
	case time.Time:
		return val.Format(time.RFC3339)
	default:
		return fmt.Sprint(val)
	}
}

func (m *Manager) runSQLiteGoRemote(ctx context.Context, conn *model.MiddlewareConnection, dbPath string, sqlText string, maxRows int, connReadOnly bool, queryReadOnly bool) (*model.SQLQueryResult, error) {
	// 1. Probe remote file metadata (works over host, docker, podman, sudo, runAsUser)
	metaScript := fmt.Sprintf(`
__db=%s
case "$__db" in "~/"*) __db="$HOME/${__db#~/}" ;; esac
if [ ! -e "$__db" ]; then
  printf '__NO_FILE__ %%s\n' "$__db"
  exit 0
fi
if [ -d "$__db" ]; then
  echo "SQLite path is a directory: $__db" >&2
  exit 1
fi
sz=$(wc -c < "$__db" | tr -d ' ')
wal=0
if [ -f "${__db}-wal" ] && [ -s "${__db}-wal" ]; then wal=1; fi
h=$( (sha256sum "$__db" 2>/dev/null || shasum -a 256 "$__db" 2>/dev/null || cksum "$__db") | awk '{print $1}' )
printf '__META__ %%s %%s %%s %%s\n' "$sz" "$wal" "$h" "$__db"
`, ShellQuote(dbPath))

	metaRes, err := m.Exec(ctx, conn, metaScript, "", 15*time.Second)
	if err != nil {
		msg := strings.TrimSpace(metaRes.Stderr)
		if msg == "" {
			msg = err.Error()
		}
		return nil, fmt.Errorf("inspect remote sqlite file: %s", msg)
	}

	line := strings.TrimSpace(metaRes.Stdout)
	var resolvedPath, origHash string
	var remoteExists bool
	var hasWAL bool

	if strings.HasPrefix(line, "__NO_FILE__ ") {
		resolvedPath = strings.TrimSpace(strings.TrimPrefix(line, "__NO_FILE__ "))
		if connReadOnly || queryReadOnly {
			return nil, fmt.Errorf("SQLite database file not found: %s", resolvedPath)
		}
		remoteExists = false
	} else if strings.HasPrefix(line, "__META__ ") {
		fields := strings.SplitN(strings.TrimPrefix(line, "__META__ "), " ", 4)
		if len(fields) < 4 {
			return nil, fmt.Errorf("unexpected remote sqlite metadata: %q", line)
		}
		sz, _ := strconv.ParseInt(fields[0], 10, 64)
		if sz > maxRemoteSQLiteBytes {
			return nil, fmt.Errorf("remote SQLite file is too large for built-in Go sync (%d MB > 256 MB limit); please install sqlite3 CLI on the target host", sz/(1024*1024))
		}
		hasWAL = fields[1] == "1"
		origHash = fields[2]
		resolvedPath = fields[3]
		remoteExists = true
	} else {
		return nil, fmt.Errorf("failed to stat remote SQLite file: %s", line)
	}

	// 2. Pull remote file (+ optional -wal) into a private 0700 temp directory on the control node
	tmpDir, err := os.MkdirTemp("", "webops-sqlite-go-*")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()
	_ = os.Chmod(tmpDir, 0o700)

	localDB := filepath.Join(tmpDir, "db.sqlite")
	if remoteExists {
		if err := m.pullRemoteFileToLocal(ctx, conn, resolvedPath, localDB); err != nil {
			return nil, fmt.Errorf("fetch remote sqlite file: %w", err)
		}
		if hasWAL {
			_ = m.pullRemoteFileToLocal(ctx, conn, resolvedPath+"-wal", localDB+"-wal")
		}
	}

	// 3. Execute SQL locally using built-in modernc.org/sqlite
	if (connReadOnly || queryReadOnly) && hasWAL {
		// Replay WAL into isolated temp copy first so query_only reads see latest WAL transactions
		if replayDB, rerr := sql.Open("sqlite", fmt.Sprintf("file:%s?_pragma=busy_timeout(5000)", encodeSQLiteURIPath(localDB))); rerr == nil {
			_, _ = replayDB.ExecContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE)")
			_ = replayDB.Close()
		}
	}

	queryRes, err := execSQLiteGoOnFile(ctx, localDB, sqlText, maxRows, connReadOnly, queryReadOnly)
	if err != nil {
		return nil, err
	}

	// 4. For write queries, atomically push checkpointed DB back to remote with optimistic concurrency check
	if !connReadOnly && !queryReadOnly {
		if err := m.pushLocalSQLiteToRemote(ctx, conn, localDB, resolvedPath, remoteExists, origHash); err != nil {
			return nil, fmt.Errorf("sync SQLite changes back to remote host: %w", err)
		}
	}
	return queryRes, nil
}

func (m *Manager) pullRemoteFileToLocal(ctx context.Context, conn *model.MiddlewareConnection, remotePath, localPath string) error {
	sh, err := m.StartStream(ctx, conn, "cat "+ShellQuote(remotePath), "")
	if err != nil {
		return err
	}
	defer sh.Close()

	f, err := os.OpenFile(localPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(f, io.LimitReader(sh.Stdout, maxRemoteSQLiteBytes+1024))
	closeErr := f.Close()
	waitErr := sh.Wait()
	if copyErr != nil {
		return copyErr
	}
	if closeErr != nil {
		return closeErr
	}
	if waitErr != nil {
		msg := strings.TrimSpace(sh.Stderr.String())
		if msg != "" {
			return errors.New(msg)
		}
		return waitErr
	}
	return nil
}

func (m *Manager) pushLocalSQLiteToRemote(ctx context.Context, conn *model.MiddlewareConnection, localPath, remotePath string, existed bool, expectedHash string) error {
	f, err := os.Open(localPath)
	if err != nil {
		return err
	}
	defer f.Close()

	var checkClause string
	if existed && expectedHash != "" {
		checkClause = fmt.Sprintf(`
if [ -f "$__db" ]; then
  cur_h=$( (sha256sum "$__db" 2>/dev/null || shasum -a 256 "$__db" 2>/dev/null || cksum "$__db") | awk '{print $1}' )
  if [ "$cur_h" != %s ]; then
    rm -f "$__tmp"
    echo "remote SQLite file was modified concurrently by another process; please retry" >&2
    exit 40
  fi
fi
`, ShellQuote(expectedHash))
	}

	pushScript := fmt.Sprintf(`set -e
umask 077
__db=%s
__dir=$(dirname "$__db")
__tmp="${__dir}/.webops-sqlite.$$.tmp"
trap 'rm -f "$__tmp"' EXIT INT TERM
cat > "$__tmp"
%s
if [ -f "$__db" ]; then
  chmod --reference="$__db" "$__tmp" 2>/dev/null || {
    __m=$(stat -c '%%a' "$__db" 2>/dev/null || stat -f '%%Lp' "$__db" 2>/dev/null || true)
    if [ -n "$__m" ]; then chmod "$__m" "$__tmp" 2>/dev/null || true; fi
  }
fi
mv -f "$__tmp" "$__db"
rm -f "${__db}-wal" "${__db}-shm"
trap - EXIT INT TERM
`, ShellQuote(remotePath), checkClause)

	res, err := m.ExecWithStdinReader(ctx, conn, pushScript, f, 2*time.Minute)
	if err != nil {
		msg := strings.TrimSpace(res.Stderr)
		if msg == "" {
			msg = err.Error()
		}
		return errors.New(msg)
	}
	return nil
}
