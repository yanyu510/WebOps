package middleware

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"webops/internal/model"
)

func (m *Manager) buildRedisBaseCmd(conn *model.MiddlewareConnection, dbIdx int, hasPw bool) (string, error) {
	if err := ValidateCLIPathForEngine("redis", conn.CLIPath); err != nil {
		return "", err
	}
	if err := ValidateSingleLineField("username", conn.Username, 128); err != nil {
		return "", err
	}
	targetHost := conn.TargetHost
	if targetHost == "" {
		targetHost = "127.0.0.1"
	}
	if err := ValidateHostSpec(targetHost); err != nil {
		return "", err
	}
	port := conn.TargetPort
	if port <= 0 {
		port = 6379
	}
	opts := ParseConnOptions(conn.OptionsJSON)
	extraCLIArgs, err := ParseAndValidateCLIArgs("redis", opts.CLIArgs)
	if err != nil {
		return "", err
	}
	bin := resolveCLIBin(conn.CLIPath, "redis-cli")

	args := []string{ShellQuote(bin), "--no-auth-warning", "-h", ShellQuote(targetHost), "-p", strconv.Itoa(port)}
	if !opts.RedisCluster && dbIdx >= 0 {
		args = append(args, "-n", strconv.Itoa(dbIdx))
	}
	if opts.RedisCluster {
		args = append(args, "-c")
	}
	if opts.TLS {
		args = append(args, "--tls")
	}
	if conn.Username != "" {
		args = append(args, "--user", ShellQuote(conn.Username))
	}
	args = AppendQuotedCLIArgs(args, extraCLIArgs)
	cmd := strings.Join(args, " ")
	if hasPw {
		return `REDISCLI_AUTH="$__pw" ` + cmd, nil
	}
	return cmd, nil
}

func (m *Manager) runRedisScript(ctx context.Context, conn *model.MiddlewareConnection, dbIdx int, body string, extraStdin string, timeout time.Duration) (*RunResult, error) {
	pw, err := m.decryptSecret(conn.PasswordEnc)
	if err != nil {
		return nil, fmt.Errorf("decrypt password: %w", err)
	}
	cleanPw := strings.ReplaceAll(strings.ReplaceAll(pw, "\r", ""), "\n", "")
	baseCmd, err := m.buildRedisBaseCmd(conn, dbIdx, cleanPw != "")
	if err != nil {
		return nil, err
	}

	var sb strings.Builder
	sb.WriteString(mkTempDirPreamble)
	sb.WriteString("IFS= read -r __pw\n")
	sb.WriteString("RCLI() {\n  " + baseCmd + " \"$@\"\n}\n")
	sb.WriteString(body)
	sb.WriteString("\n")

	stdinData := cleanPw + "\n" + extraStdin
	res, runErr := m.Exec(ctx, conn, sb.String(), stdinData, timeout)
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
	// redis-cli sometimes returns exit 0 with (error) ERR ...
	trimmedOut := strings.TrimSpace(res.Stdout)
	if strings.HasPrefix(trimmedOut, "(error) ") || strings.HasPrefix(trimmedOut, "ERR ") || strings.HasPrefix(trimmedOut, "NOAUTH ") || strings.HasPrefix(trimmedOut, "WRONGPASS ") {
		return res, errors.New(trimmedOut)
	}
	return res, nil
}

func (m *Manager) TestRedisConnection(ctx context.Context, conn *model.MiddlewareConnection) *model.MWTestResult {
	start := time.Now()
	opts := ParseConnOptions(conn.OptionsJSON)
	body := `RCLI --raw PING && echo "---INFO---" && RCLI --raw INFO server | grep -E '^(redis_version|redis_mode|valkey_version):' || true`
	res, err := m.runRedisScript(ctx, conn, opts.RedisDB, body, "", 15*time.Second)
	lat := time.Since(start).Milliseconds()
	if err != nil {
		return &model.MWTestResult{Success: false, LatencyMs: lat, Error: err.Error()}
	}
	if !strings.Contains(res.Stdout, "PONG") {
		return &model.MWTestResult{Success: false, LatencyMs: lat, Error: strings.TrimSpace(res.Stdout + " " + res.Stderr)}
	}
	ver := "Redis"
	mode := ""
	for _, line := range strings.Split(res.Stdout, "\n") {
		line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		if strings.HasPrefix(line, "redis_version:") {
			ver = "Redis " + strings.TrimPrefix(line, "redis_version:")
		} else if strings.HasPrefix(line, "valkey_version:") {
			ver = "Valkey " + strings.TrimPrefix(line, "valkey_version:")
		} else if strings.HasPrefix(line, "redis_mode:") {
			mode = strings.TrimPrefix(line, "redis_mode:")
		}
	}
	if mode != "" {
		ver = fmt.Sprintf("%s (%s)", ver, mode)
	}
	return &model.MWTestResult{Success: true, Version: ver, LatencyMs: lat}
}

const redisScanLua = `
local cur = ARGV[1]
local pat = ARGV[2]
local cnt = tonumber(ARGV[3]) or 100
local res = redis.call('SCAN', cur, 'MATCH', pat, 'COUNT', cnt)
local out = { res[1] }
for _, k in ipairs(res[2]) do
  local t = redis.call('TYPE', k)['ok'] or 'unknown'
  local ttl = redis.call('TTL', k)
  local len = 0
  if t == 'string' then len = redis.call('STRLEN', k)
  elseif t == 'hash' then len = redis.call('HLEN', k)
  elseif t == 'list' then len = redis.call('LLEN', k)
  elseif t == 'set' then len = redis.call('SCARD', k)
  elseif t == 'zset' then len = redis.call('ZCARD', k)
  elseif t == 'stream' then len = redis.call('XLEN', k)
  end
  out[#out+1] = k .. '\t' .. t .. '\t' .. tostring(ttl) .. '\t' .. tostring(len)
end
return out
`

// RedisScanKeys performs a single-RTT paginated SCAN returning key names, types, TTLs, and lengths.
func (m *Manager) RedisScanKeys(ctx context.Context, conn *model.MiddlewareConnection, dbIdx int, cursor, pattern string, count int, typeFilter string) (*model.RedisScanResult, error) {
	if cursor == "" {
		cursor = "0"
	}
	if pattern == "" {
		pattern = "*"
	}
	if count <= 0 || count > 500 {
		count = 100
	}
	// Write Lua script into temp dir and run with --eval; fallback to plain SCAN if EVAL disabled
	body := fmt.Sprintf(`cat > "$__d/scan.lua" <<'__WEBOPS_LUA__'
%s
__WEBOPS_LUA__
if out=$(RCLI --raw --eval "$__d/scan.lua" , %s %s %d 2>"$__d/err"); then
  printf '%%s\n' "$out"
else
  # Fallback without Lua EVAL
  RCLI --raw SCAN %s MATCH %s COUNT %d > "$__d/rawscan"
  head -n 1 "$__d/rawscan"
  tail -n +2 "$__d/rawscan" | while IFS= read -r k; do
    [ -z "$k" ] && continue
    t=$(RCLI --raw TYPE "$k" 2>/dev/null || echo unknown)
    ttl=$(RCLI --raw TTL "$k" 2>/dev/null || echo -1)
    printf '%%s\t%%s\t%%s\t0\n' "$k" "$t" "$ttl"
  done
fi`, redisScanLua, ShellQuote(cursor), ShellQuote(pattern), count, ShellQuote(cursor), ShellQuote(pattern), count)

	res, err := m.runRedisScript(ctx, conn, dbIdx, body, "", 20*time.Second)
	if err != nil {
		return nil, err
	}
	return ParseRedisScanOutput(res.Stdout, dbIdx, typeFilter), nil
}

func ParseRedisScanOutput(output string, dbIdx int, typeFilter string) *model.RedisScanResult {
	out := &model.RedisScanResult{
		Cursor: "0",
		Keys:   []model.RedisKeyItem{},
		Done:   true,
		DB:     dbIdx,
	}
	lines := strings.Split(strings.TrimRight(output, "\r\n"), "\n")
	if len(lines) == 0 || strings.TrimSpace(lines[0]) == "" {
		return out
	}
	out.Cursor = strings.TrimSpace(strings.TrimSuffix(lines[0], "\r"))
	out.Done = out.Cursor == "0"
	typeFilter = strings.ToLower(strings.TrimSpace(typeFilter))

	for _, raw := range lines[1:] {
		line := strings.TrimSuffix(raw, "\r")
		if line == "" {
			continue
		}
		parts := strings.Split(line, "\t")
		if len(parts) < 3 {
			continue
		}
		ktype := strings.ToLower(strings.TrimSpace(parts[1]))
		if typeFilter != "" && typeFilter != "all" && ktype != typeFilter {
			continue
		}
		ttl, _ := strconv.ParseInt(strings.TrimSpace(parts[2]), 10, 64)
		var length int64
		if len(parts) >= 4 {
			length, _ = strconv.ParseInt(strings.TrimSpace(parts[3]), 10, 64)
		}
		out.Keys = append(out.Keys, model.RedisKeyItem{
			Key:    parts[0],
			Type:   ktype,
			TTL:    ttl,
			Length: length,
		})
	}
	return out
}

// RedisGetKey retrieves full typed detail of a Redis key.
func (m *Manager) RedisGetKey(ctx context.Context, conn *model.MiddlewareConnection, dbIdx int, key string) (*model.RedisKeyDetail, error) {
	if key == "" {
		return nil, errors.New("key is required")
	}
	// First check TYPE & TTL in one roundtrip
	metaBody := fmt.Sprintf(`t=$(RCLI --raw TYPE %s)
ttl=$(RCLI --raw TTL %s)
printf '%%s\t%%s\n' "$t" "$ttl"`, ShellQuote(key), ShellQuote(key))
	metaRes, err := m.runRedisScript(ctx, conn, dbIdx, metaBody, "", 15*time.Second)
	if err != nil {
		return nil, err
	}
	metaParts := strings.Split(strings.TrimSpace(metaRes.Stdout), "\t")
	ktype := "none"
	var ttl int64 = -2
	if len(metaParts) >= 1 {
		ktype = strings.ToLower(strings.TrimSpace(metaParts[0]))
	}
	if len(metaParts) >= 2 {
		ttl, _ = strconv.ParseInt(strings.TrimSpace(metaParts[1]), 10, 64)
	}
	if ktype == "none" || ktype == "" {
		return nil, fmt.Errorf("key not found: %s", key)
	}

	detail := &model.RedisKeyDetail{
		Key:  key,
		Type: ktype,
		TTL:  ttl,
	}

	switch ktype {
	case "string":
		res, err := m.runRedisScript(ctx, conn, dbIdx, fmt.Sprintf("RCLI --raw GET %s", ShellQuote(key)), "", 15*time.Second)
		if err != nil {
			return nil, err
		}
		val := strings.TrimSuffix(res.Stdout, "\n")
		detail.Value = val
		detail.Length = int64(len(val))

	case "hash":
		// Use --csv or Lua to cleanly separate field/value even if values contain newlines
		lua := `local kv = redis.call('HGETALL', KEYS[1]); local out = {}; for i=1,#kv,2 do out[#out+1] = {kv[i], kv[i+1]} end; return cjson.encode(out)`
		body := fmt.Sprintf(`cat > "$__d/h.lua" <<'__EOF__'
%s
__EOF__
if out=$(RCLI --raw --eval "$__d/h.lua" %s 2>/dev/null); then
  printf 'JSON:%%s\n' "$out"
else
  RCLI --raw HGETALL %s
fi`, lua, ShellQuote(key), ShellQuote(key))
		res, err := m.runRedisScript(ctx, conn, dbIdx, body, "", 15*time.Second)
		if err != nil {
			return nil, err
		}
		entries := make([]map[string]string, 0)
		if strings.HasPrefix(res.Stdout, "JSON:") {
			var pairs [][]string
			if json.Unmarshal([]byte(strings.TrimPrefix(strings.TrimSpace(res.Stdout), "JSON:")), &pairs) == nil {
				for _, p := range pairs {
					if len(p) >= 2 {
						entries = append(entries, map[string]string{"field": p[0], "value": p[1]})
					}
				}
			}
		} else {
			lines := splitRedisRawLines(res.Stdout)
			for i := 0; i+1 < len(lines); i += 2 {
				entries = append(entries, map[string]string{"field": lines[i], "value": lines[i+1]})
			}
		}
		detail.Value = entries
		detail.Length = int64(len(entries))

	case "list":
		lua := `return cjson.encode(redis.call('LRANGE', KEYS[1], 0, 499))`
		body := fmt.Sprintf(`cat > "$__d/l.lua" <<'__EOF__'
%s
__EOF__
if out=$(RCLI --raw --eval "$__d/l.lua" %s 2>/dev/null); then
  printf 'JSON:%%s\n' "$out"
else
  RCLI --raw LRANGE %s 0 499
fi`, lua, ShellQuote(key), ShellQuote(key))
		res, err := m.runRedisScript(ctx, conn, dbIdx, body, "", 15*time.Second)
		if err != nil {
			return nil, err
		}
		var items []string
		if strings.HasPrefix(res.Stdout, "JSON:") {
			_ = json.Unmarshal([]byte(strings.TrimPrefix(strings.TrimSpace(res.Stdout), "JSON:")), &items)
		} else {
			items = splitRedisRawLines(res.Stdout)
		}
		if items == nil {
			items = []string{}
		}
		detail.Value = items
		detail.Length = int64(len(items))

	case "set":
		lua := `return cjson.encode(redis.call('SMEMBERS', KEYS[1]))`
		body := fmt.Sprintf(`cat > "$__d/s.lua" <<'__EOF__'
%s
__EOF__
if out=$(RCLI --raw --eval "$__d/s.lua" %s 2>/dev/null); then
  printf 'JSON:%%s\n' "$out"
else
  RCLI --raw SMEMBERS %s
fi`, lua, ShellQuote(key), ShellQuote(key))
		res, err := m.runRedisScript(ctx, conn, dbIdx, body, "", 15*time.Second)
		if err != nil {
			return nil, err
		}
		var items []string
		if strings.HasPrefix(res.Stdout, "JSON:") {
			_ = json.Unmarshal([]byte(strings.TrimPrefix(strings.TrimSpace(res.Stdout), "JSON:")), &items)
		} else {
			items = splitRedisRawLines(res.Stdout)
		}
		if items == nil {
			items = []string{}
		}
		detail.Value = items
		detail.Length = int64(len(items))

	case "zset":
		lua := `local z = redis.call('ZRANGE', KEYS[1], 0, 499, 'WITHSCORES'); local out = {}; for i=1,#z,2 do out[#out+1] = {z[i], z[i+1]} end; return cjson.encode(out)`
		body := fmt.Sprintf(`cat > "$__d/z.lua" <<'__EOF__'
%s
__EOF__
if out=$(RCLI --raw --eval "$__d/z.lua" %s 2>/dev/null); then
  printf 'JSON:%%s\n' "$out"
else
  RCLI --raw ZRANGE %s 0 499 WITHSCORES
fi`, lua, ShellQuote(key), ShellQuote(key))
		res, err := m.runRedisScript(ctx, conn, dbIdx, body, "", 15*time.Second)
		if err != nil {
			return nil, err
		}
		entries := make([]map[string]any, 0)
		if strings.HasPrefix(res.Stdout, "JSON:") {
			var pairs [][]string
			if json.Unmarshal([]byte(strings.TrimPrefix(strings.TrimSpace(res.Stdout), "JSON:")), &pairs) == nil {
				for _, p := range pairs {
					if len(p) >= 2 {
						sc, _ := strconv.ParseFloat(p[1], 64)
						entries = append(entries, map[string]any{"member": p[0], "score": sc})
					}
				}
			}
		} else {
			lines := splitRedisRawLines(res.Stdout)
			for i := 0; i+1 < len(lines); i += 2 {
				sc, _ := strconv.ParseFloat(lines[i+1], 64)
				entries = append(entries, map[string]any{"member": lines[i], "score": sc})
			}
		}
		detail.Value = entries
		detail.Length = int64(len(entries))

	case "stream":
		lua := `local raw = redis.call('XREVRANGE', KEYS[1], '+', '-', 'COUNT', 100); local out = {}; for _, e in ipairs(raw) do local f = {}; for i=1,#e[2],2 do f[e[2][i]] = e[2][i+1] end; out[#out+1] = {id=e[1], fields=f} end; return cjson.encode(out)`
		body := fmt.Sprintf(`cat > "$__d/st.lua" <<'__EOF__'
%s
__EOF__
RCLI --raw --eval "$__d/st.lua" %s`, lua, ShellQuote(key))
		res, err := m.runRedisScript(ctx, conn, dbIdx, body, "", 15*time.Second)
		if err != nil {
			return nil, err
		}
		var entries []map[string]any
		_ = json.Unmarshal([]byte(strings.TrimSpace(res.Stdout)), &entries)
		if entries == nil {
			entries = []map[string]any{}
		}
		detail.Value = entries
		detail.Length = int64(len(entries))
	}

	return detail, nil
}

func splitRedisRawLines(out string) []string {
	trimmed := strings.TrimSuffix(out, "\n")
	if trimmed == "" {
		return []string{}
	}
	lines := strings.Split(trimmed, "\n")
	for i := range lines {
		lines[i] = strings.TrimSuffix(lines[i], "\r")
	}
	return lines
}

// RedisMutateRequest describes a structured visual write operation on any Redis key type.
type RedisMutateRequest struct {
	DB       int               `json:"db"`
	Key      string            `json:"key" binding:"required"`
	Type     string            `json:"type" binding:"required"` // string, hash, list, set, zset, stream, ttl
	Action   string            `json:"action"`                  // set, add, remove, update, expire
	Value    string            `json:"value,omitempty"`
	OldValue string            `json:"oldValue,omitempty"` // previous member value for inline Set/ZSet updates
	Field    string            `json:"field,omitempty"`
	OldField string            `json:"oldField,omitempty"` // previous field name for inline Hash field rename
	Score    float64           `json:"score,omitempty"`
	Index    int               `json:"index,omitempty"`
	Fields   map[string]string `json:"fields,omitempty"` // for stream XADD
	TTL      *int64            `json:"ttl,omitempty"`    // -1 to persist, >0 to expire
}

func (m *Manager) RedisMutateKey(ctx context.Context, conn *model.MiddlewareConnection, req RedisMutateRequest) error {
	if conn.ReadOnly {
		return errors.New("connection is read-only")
	}
	if req.Key == "" {
		return errors.New("key is required")
	}

	var body string
	var extraStdin string

	switch strings.ToLower(req.Type) {
	case "ttl":
		if req.TTL == nil || *req.TTL < 0 {
			body = fmt.Sprintf("RCLI --raw PERSIST %s", ShellQuote(req.Key))
		} else {
			body = fmt.Sprintf("RCLI --raw EXPIRE %s %d", ShellQuote(req.Key), *req.TTL)
		}

	case "string":
		// Use -x so value is delivered strictly via stdin (safe for multiline JSON / special chars)
		extraStdin = req.Value
		body = fmt.Sprintf(`cat > "$__d/val"
RCLI -x --raw SET %s < "$__d/val"`, ShellQuote(req.Key))
		if req.TTL != nil && *req.TTL > 0 {
			body += fmt.Sprintf("\nRCLI --raw EXPIRE %s %d", ShellQuote(req.Key), *req.TTL)
		} else if req.TTL != nil && *req.TTL < 0 {
			body += fmt.Sprintf("\nRCLI --raw PERSIST %s", ShellQuote(req.Key))
		}

	case "hash":
		if req.Action == "remove" {
			body = fmt.Sprintf("RCLI --raw HDEL %s %s", ShellQuote(req.Key), ShellQuote(req.Field))
		} else {
			if req.Field == "" {
				return errors.New("hash field is required")
			}
			extraStdin = req.Value
			body = fmt.Sprintf(`cat > "$__d/val"
RCLI -x --raw HSET %s %s < "$__d/val"`, ShellQuote(req.Key), ShellQuote(req.Field))
			if req.Action == "update" && req.OldField != "" && req.OldField != req.Field {
				body += fmt.Sprintf(" && RCLI --raw HDEL %s %s", ShellQuote(req.Key), ShellQuote(req.OldField))
			}
		}

	case "list":
		switch req.Action {
		case "lpush":
			extraStdin = req.Value
			body = fmt.Sprintf(`cat > "$__d/val"
RCLI -x --raw LPUSH %s < "$__d/val"`, ShellQuote(req.Key))
		case "update":
			extraStdin = req.Value
			body = fmt.Sprintf(`cat > "$__d/val"
RCLI -x --raw LSET %s %d < "$__d/val"`, ShellQuote(req.Key), req.Index)
		case "remove":
			extraStdin = req.Value
			body = fmt.Sprintf(`cat > "$__d/val"
RCLI -x --raw LREM %s 1 < "$__d/val"`, ShellQuote(req.Key))
		default:
			extraStdin = req.Value
			body = fmt.Sprintf(`cat > "$__d/val"
RCLI -x --raw RPUSH %s < "$__d/val"`, ShellQuote(req.Key))
		}

	case "set":
		if req.Action == "update" {
			if req.OldValue == req.Value {
				return nil
			}
			addBody := fmt.Sprintf(`cat > "$__d/val"
RCLI -x --raw SADD %s < "$__d/val"`, ShellQuote(req.Key))
			if _, err := m.runRedisScript(ctx, conn, req.DB, addBody, req.Value, 15*time.Second); err != nil {
				return err
			}
			if req.OldValue != "" {
				remBody := fmt.Sprintf(`cat > "$__d/val"
RCLI -x --raw SREM %s < "$__d/val"`, ShellQuote(req.Key))
				_, err := m.runRedisScript(ctx, conn, req.DB, remBody, req.OldValue, 15*time.Second)
				return err
			}
			return nil
		}
		extraStdin = req.Value
		if req.Action == "remove" {
			body = fmt.Sprintf(`cat > "$__d/val"
RCLI -x --raw SREM %s < "$__d/val"`, ShellQuote(req.Key))
		} else {
			body = fmt.Sprintf(`cat > "$__d/val"
RCLI -x --raw SADD %s < "$__d/val"`, ShellQuote(req.Key))
		}

	case "zset":
		if req.Action == "update" && req.OldValue != "" && req.OldValue != req.Value {
			addBody := fmt.Sprintf(`cat > "$__d/val"
RCLI -x --raw ZADD %s %s < "$__d/val"`, ShellQuote(req.Key), ShellQuote(strconv.FormatFloat(req.Score, 'f', -1, 64)))
			if _, err := m.runRedisScript(ctx, conn, req.DB, addBody, req.Value, 15*time.Second); err != nil {
				return err
			}
			remBody := fmt.Sprintf(`cat > "$__d/val"
RCLI -x --raw ZREM %s < "$__d/val"`, ShellQuote(req.Key))
			_, err := m.runRedisScript(ctx, conn, req.DB, remBody, req.OldValue, 15*time.Second)
			return err
		}
		extraStdin = req.Value
		if req.Action == "remove" {
			body = fmt.Sprintf(`cat > "$__d/val"
RCLI -x --raw ZREM %s < "$__d/val"`, ShellQuote(req.Key))
		} else {
			body = fmt.Sprintf(`cat > "$__d/val"
RCLI -x --raw ZADD %s %s < "$__d/val"`, ShellQuote(req.Key), ShellQuote(strconv.FormatFloat(req.Score, 'f', -1, 64)))
		}

	case "stream":
		if req.Action == "remove" {
			body = fmt.Sprintf("RCLI --raw XDEL %s %s", ShellQuote(req.Key), ShellQuote(req.Field))
		} else {
			if len(req.Fields) == 0 {
				return errors.New("stream fields are required")
			}
			args := []string{"RCLI", "--raw", "XADD", ShellQuote(req.Key), "'*'"}
			for k, v := range req.Fields {
				args = append(args, ShellQuote(k), ShellQuote(v))
			}
			body = strings.Join(args, " ")
		}

	default:
		return fmt.Errorf("unsupported Redis type: %s", req.Type)
	}

	_, err := m.runRedisScript(ctx, conn, req.DB, body, extraStdin, 15*time.Second)
	return err
}

func (m *Manager) RedisDeleteKeys(ctx context.Context, conn *model.MiddlewareConnection, dbIdx int, keys []string) (int64, error) {
	if conn.ReadOnly {
		return 0, errors.New("connection is read-only")
	}
	if len(keys) == 0 {
		return 0, nil
	}
	args := make([]string, 0, len(keys)+3)
	args = append(args, "RCLI", "--raw", "DEL")
	for _, k := range keys {
		args = append(args, ShellQuote(k))
	}
	res, err := m.runRedisScript(ctx, conn, dbIdx, strings.Join(args, " "), "", 15*time.Second)
	if err != nil {
		return 0, err
	}
	n, _ := strconv.ParseInt(strings.TrimSpace(res.Stdout), 10, 64)
	return n, nil
}

func (m *Manager) RedisExecCommand(ctx context.Context, conn *model.MiddlewareConnection, dbIdx int, commandLine string, isViewer, confirmDangerous bool, username string) (string, int64, error) {
	args, err := ParseRedisCommandLine(strings.TrimSpace(commandLine))
	if err != nil {
		return "", 0, err
	}
	if len(args) == 0 {
		return "", 0, errors.New("command cannot be empty")
	}
	if isViewer || conn.ReadOnly {
		if !IsReadOnlyRedisArgs(args) {
			return "", 0, errors.New("read-only mode: write Redis commands are blocked")
		}
	}
	if !confirmDangerous {
		if danger, reason := IsDangerousRedisArgs(args); danger {
			return "", 0, fmt.Errorf("DANGEROUS_CONFIRM_REQUIRED: %s", reason)
		}
	}

	quoted := make([]string, 0, len(args)+2)
	quoted = append(quoted, "RCLI")
	for _, a := range args {
		quoted = append(quoted, ShellQuote(a))
	}
	res, runErr := m.runRedisScript(ctx, conn, dbIdx, strings.Join(quoted, " "), "", 20*time.Second)
	status := "success"
	errStr := ""
	if runErr != nil {
		status = "error"
		errStr = runErr.Error()
	}
	var dur int64
	if res != nil {
		dur = res.DurationMs
	}
	if conn.ID != "" {
		_ = m.store.AddMWQueryHistory(&model.MWQueryHistory{
			ConnectionID: conn.ID,
			Category:     "redis",
			DatabaseName: fmt.Sprintf("db%d", dbIdx),
			QueryText:    commandLine,
			DurationMs:   dur,
			Status:       status,
			Error:        errStr,
			CreatedBy:    username,
		})
	}
	if runErr != nil {
		return "", dur, runErr
	}
	return res.Stdout, dur, nil
}

func (m *Manager) RedisGetInfo(ctx context.Context, conn *model.MiddlewareConnection, dbIdx int) (*model.RedisInfoSummary, error) {
	body := `RCLI --raw INFO
echo "===SLOWLOG==="
RCLI --raw SLOWLOG GET 20 2>/dev/null || true`
	res, err := m.runRedisScript(ctx, conn, dbIdx, body, "", 15*time.Second)
	if err != nil {
		return nil, err
	}
	return ParseRedisInfoOutput(res.Stdout), nil
}

func ParseRedisInfoOutput(output string) *model.RedisInfoSummary {
	info := &model.RedisInfoSummary{
		Keyspace: make(map[string]string),
		Sections: make(map[string]map[string]string),
		Slowlog:  []model.RedisSlowlogItem{},
	}
	parts := strings.SplitN(output, "===SLOWLOG===", 2)
	infoPart := parts[0]

	curSec := "default"
	var hits, misses int64
	for _, rawLine := range strings.Split(infoPart, "\n") {
		line := strings.TrimSpace(strings.TrimSuffix(rawLine, "\r"))
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "#") {
			curSec = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(line, "#")))
			if _, ok := info.Sections[curSec]; !ok {
				info.Sections[curSec] = make(map[string]string)
			}
			continue
		}
		kv := strings.SplitN(line, ":", 2)
		if len(kv) != 2 {
			continue
		}
		k, v := strings.TrimSpace(kv[0]), strings.TrimSpace(kv[1])
		if _, ok := info.Sections[curSec]; !ok {
			info.Sections[curSec] = make(map[string]string)
		}
		info.Sections[curSec][k] = v

		switch k {
		case "redis_version", "valkey_version":
			if info.Version == "" {
				info.Version = v
			}
		case "redis_mode":
			info.Mode = v
		case "uptime_in_seconds":
			info.UptimeSec, _ = strconv.ParseInt(v, 10, 64)
		case "connected_clients":
			info.ConnectedClients, _ = strconv.ParseInt(v, 10, 64)
		case "used_memory_human":
			info.UsedMemoryHuman = v
		case "used_memory":
			info.UsedMemoryBytes, _ = strconv.ParseInt(v, 10, 64)
		case "keyspace_hits":
			hits, _ = strconv.ParseInt(v, 10, 64)
		case "keyspace_misses":
			misses, _ = strconv.ParseInt(v, 10, 64)
		}
		if curSec == "keyspace" && strings.HasPrefix(k, "db") {
			info.Keyspace[k] = v
			// parse keys=123,...
			for _, seg := range strings.Split(v, ",") {
				if strings.HasPrefix(seg, "keys=") {
					n, _ := strconv.ParseInt(strings.TrimPrefix(seg, "keys="), 10, 64)
					info.TotalKeys += n
				}
			}
		}
	}
	if hits+misses > 0 {
		info.HitRate = float64(hits) * 100.0 / float64(hits+misses)
	}
	return info
}

// RedisExportJSON exports up to `limit` keys matching pattern as a portable JSON bundle.
func (m *Manager) RedisExportJSON(ctx context.Context, conn *model.MiddlewareConnection, dbIdx int, pattern string, limit int) ([]map[string]any, error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	scan, err := m.RedisScanKeys(ctx, conn, dbIdx, "0", pattern, limit, "")
	if err != nil {
		return nil, err
	}
	items := make([]map[string]any, 0, len(scan.Keys))
	for _, k := range scan.Keys {
		d, err := m.RedisGetKey(ctx, conn, dbIdx, k.Key)
		if err != nil {
			continue
		}
		items = append(items, map[string]any{
			"key":   d.Key,
			"type":  d.Type,
			"ttl":   d.TTL,
			"value": d.Value,
		})
	}
	return items, nil
}

// RedisImportJSON imports a JSON bundle exported by RedisExportJSON.
func (m *Manager) RedisImportJSON(ctx context.Context, conn *model.MiddlewareConnection, dbIdx int, entries []map[string]any) (int, error) {
	if conn.ReadOnly {
		return 0, errors.New("connection is read-only")
	}
	imported := 0
	for _, e := range entries {
		key := fmt.Sprint(e["key"])
		ktype := strings.ToLower(fmt.Sprint(e["type"]))
		if key == "" || ktype == "" {
			continue
		}
		var ttlPtr *int64
		if rawTTL, ok := e["ttl"]; ok {
			if f, ok := rawTTL.(float64); ok && f > 0 {
				v := int64(f)
				ttlPtr = &v
			}
		}
		switch ktype {
		case "string":
			if err := m.RedisMutateKey(ctx, conn, RedisMutateRequest{
				DB: dbIdx, Key: key, Type: "string", Value: fmt.Sprint(e["value"]), TTL: ttlPtr,
			}); err == nil {
				imported++
			}
		case "hash":
			if list, ok := e["value"].([]any); ok {
				for _, item := range list {
					if mObj, ok := item.(map[string]any); ok {
						_ = m.RedisMutateKey(ctx, conn, RedisMutateRequest{
							DB: dbIdx, Key: key, Type: "hash", Field: fmt.Sprint(mObj["field"]), Value: fmt.Sprint(mObj["value"]),
						})
					}
				}
				if ttlPtr != nil {
					_ = m.RedisMutateKey(ctx, conn, RedisMutateRequest{DB: dbIdx, Key: key, Type: "ttl", TTL: ttlPtr})
				}
				imported++
			}
		case "list", "set":
			if list, ok := e["value"].([]any); ok {
				for _, item := range list {
					_ = m.RedisMutateKey(ctx, conn, RedisMutateRequest{
						DB: dbIdx, Key: key, Type: ktype, Value: fmt.Sprint(item),
					})
				}
				if ttlPtr != nil {
					_ = m.RedisMutateKey(ctx, conn, RedisMutateRequest{DB: dbIdx, Key: key, Type: "ttl", TTL: ttlPtr})
				}
				imported++
			}
		case "zset":
			if list, ok := e["value"].([]any); ok {
				for _, item := range list {
					if mObj, ok := item.(map[string]any); ok {
						sc, _ := mObj["score"].(float64)
						_ = m.RedisMutateKey(ctx, conn, RedisMutateRequest{
							DB: dbIdx, Key: key, Type: "zset", Value: fmt.Sprint(mObj["member"]), Score: sc,
						})
					}
				}
				if ttlPtr != nil {
					_ = m.RedisMutateKey(ctx, conn, RedisMutateRequest{DB: dbIdx, Key: key, Type: "ttl", TTL: ttlPtr})
				}
				imported++
			}
		}
	}
	return imported, nil
}
