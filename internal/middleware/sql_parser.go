package middleware

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"

	"webops/internal/model"
)

// ParseMySQLTSV parses `mysql --batch --column-names` tab-separated output.
// MySQL escapes \t, \n, \\, \0, and encodes NULL as \N.
func ParseMySQLTSV(output string, maxRows int) *model.SQLQueryResult {
	res := &model.SQLQueryResult{
		Columns: []string{},
		Rows:    [][]any{},
	}
	trimmed := strings.TrimRight(output, "\r\n")
	if trimmed == "" {
		return res
	}
	lines := strings.Split(trimmed, "\n")
	if len(lines) == 0 {
		return res
	}
	header := strings.TrimSuffix(lines[0], "\r")
	cols := strings.Split(header, "\t")
	for i := range cols {
		cols[i] = unescapeMySQLField(cols[i])
	}
	res.Columns = cols

	for _, rawLine := range lines[1:] {
		line := strings.TrimSuffix(rawLine, "\r")
		if line == "" && len(cols) > 1 {
			continue
		}
		if maxRows > 0 && len(res.Rows) >= maxRows {
			res.HasMore = true
			res.Truncated = true
			break
		}
		fields := strings.Split(line, "\t")
		row := make([]any, len(cols))
		for i := 0; i < len(cols); i++ {
			if i >= len(fields) {
				row[i] = nil
				continue
			}
			f := fields[i]
			if f == `\N` {
				row[i] = nil
			} else {
				row[i] = unescapeMySQLField(f)
			}
		}
		res.Rows = append(res.Rows, row)
	}
	res.RowCount = len(res.Rows)
	return res
}

func unescapeMySQLField(s string) string {
	if !strings.ContainsRune(s, '\\') {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			i++
			switch s[i] {
			case 'n':
				b.WriteByte('\n')
			case 'r':
				b.WriteByte('\r')
			case 't':
				b.WriteByte('\t')
			case '0':
				b.WriteByte(0)
			case '\\':
				b.WriteByte('\\')
			default:
				b.WriteByte('\\')
				b.WriteByte(s[i])
			}
		} else {
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

// ParseCSVResult parses RFC-4180 CSV with a header row (e.g. `psql --csv` or `sqlite3 -csv -header`).
func ParseCSVResult(output string, nullSentinel string, maxRows int) (*model.SQLQueryResult, error) {
	res := &model.SQLQueryResult{
		Columns: []string{},
		Rows:    [][]any{},
	}
	trimmed := strings.TrimSpace(output)
	if trimmed == "" {
		return res, nil
	}
	r := csv.NewReader(strings.NewReader(output))
	r.FieldsPerRecord = -1
	r.LazyQuotes = true

	header, err := r.Read()
	if err != nil {
		if err == io.EOF {
			return res, nil
		}
		return nil, err
	}
	// Strip UTF-8 BOM if present
	if len(header) > 0 {
		header[0] = strings.TrimPrefix(header[0], "\ufeff")
	}
	res.Columns = header

	for {
		rec, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return res, err
		}
		if maxRows > 0 && len(res.Rows) >= maxRows {
			res.HasMore = true
			res.Truncated = true
			break
		}
		row := make([]any, len(header))
		for i := 0; i < len(header); i++ {
			if i >= len(rec) {
				row[i] = nil
				continue
			}
			if nullSentinel != "" && rec[i] == nullSentinel {
				row[i] = nil
			} else {
				row[i] = rec[i]
			}
		}
		res.Rows = append(res.Rows, row)
	}
	res.RowCount = len(res.Rows)
	return res, nil
}

// ParseSQLiteJSON parses `sqlite3 -json` output while preserving original column order.
func ParseSQLiteJSON(output string, maxRows int) (*model.SQLQueryResult, error) {
	res := &model.SQLQueryResult{
		Columns: []string{},
		Rows:    [][]any{},
	}
	trimmed := strings.TrimSpace(output)
	if trimmed == "" || trimmed == "[]" {
		return res, nil
	}

	// Preserve key order from the first JSON object using streaming token decoder
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '[' {
		return nil, fmt.Errorf("expected JSON array from sqlite3")
	}

	colIndex := make(map[string]int)
	for dec.More() {
		if maxRows > 0 && len(res.Rows) >= maxRows {
			res.HasMore = true
			res.Truncated = true
			break
		}
		t, err := dec.Token()
		if err != nil {
			return res, err
		}
		if d, ok := t.(json.Delim); !ok || d != '{' {
			return res, fmt.Errorf("expected JSON object row")
		}
		rowMap := make(map[string]any)
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return res, err
			}
			key := fmt.Sprint(keyTok)
			var val any
			if err := dec.Decode(&val); err != nil {
				return res, err
			}
			if _, exists := colIndex[key]; !exists {
				colIndex[key] = len(res.Columns)
				res.Columns = append(res.Columns, key)
			}
			if num, ok := val.(json.Number); ok {
				rowMap[key] = num.String()
			} else {
				rowMap[key] = val
			}
		}
		// consume '}'
		_, _ = dec.Token()

		row := make([]any, len(res.Columns))
		for k, v := range rowMap {
			row[colIndex[k]] = v
		}
		res.Rows = append(res.Rows, row)
	}
	// Normalize earlier rows if later rows added columns
	for i := range res.Rows {
		if len(res.Rows[i]) < len(res.Columns) {
			padded := make([]any, len(res.Columns))
			copy(padded, res.Rows[i])
			res.Rows[i] = padded
		}
	}
	res.RowCount = len(res.Rows)
	return res, nil
}

// ParseClickHouseJSONCompact parses `clickhouse-client --format JSONCompact` output.
func ParseClickHouseJSONCompact(output string, maxRows int) (*model.SQLQueryResult, error) {
	res := &model.SQLQueryResult{
		Columns: []string{},
		Rows:    [][]any{},
	}
	trimmed := strings.TrimSpace(output)
	if trimmed == "" {
		return res, nil
	}
	var payload struct {
		Meta []struct {
			Name string `json:"name"`
			Type string `json:"type"`
		} `json:"meta"`
		Data [][]any `json:"data"`
		Rows int     `json:"rows"`
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.UseNumber()
	if err := dec.Decode(&payload); err != nil {
		return nil, err
	}
	for _, m := range payload.Meta {
		res.Columns = append(res.Columns, m.Name)
	}
	for idx, rawRow := range payload.Data {
		if maxRows > 0 && idx >= maxRows {
			res.HasMore = true
			res.Truncated = true
			break
		}
		row := make([]any, len(res.Columns))
		for i := 0; i < len(res.Columns) && i < len(rawRow); i++ {
			if num, ok := rawRow[i].(json.Number); ok {
				row[i] = num.String()
			} else {
				row[i] = rawRow[i]
			}
		}
		res.Rows = append(res.Rows, row)
	}
	res.RowCount = len(res.Rows)
	return res, nil
}

// FormatResultAsExport converts a SQLQueryResult into CSV (with UTF-8 BOM), JSON, JSONL, or SQL INSERTs.
func FormatResultAsExport(res *model.SQLQueryResult, tableName string, format string, w io.Writer) error {
	return FormatResultAsExportForEngine(res, "mysql", tableName, format, w)
}

// FormatResultAsExportForEngine converts a SQLQueryResult into CSV (with UTF-8 BOM), JSON, JSONL, or dialect-aware SQL INSERTs.
func FormatResultAsExportForEngine(res *model.SQLQueryResult, engine string, tableName string, format string, w io.Writer) error {
	switch strings.ToLower(format) {
	case "csv":
		if _, err := w.Write([]byte("\ufeff")); err != nil {
			return err
		}
		cw := csv.NewWriter(w)
		if err := cw.Write(res.Columns); err != nil {
			return err
		}
		rec := make([]string, len(res.Columns))
		for _, row := range res.Rows {
			for i := range res.Columns {
				if i < len(row) && row[i] != nil {
					rec[i] = fmt.Sprint(row[i])
				} else {
					rec[i] = ""
				}
			}
			if err := cw.Write(rec); err != nil {
				return err
			}
		}
		cw.Flush()
		return cw.Error()

	case "json":
		objs := make([]map[string]any, 0, len(res.Rows))
		for _, row := range res.Rows {
			m := make(map[string]any, len(res.Columns))
			for i, col := range res.Columns {
				if i < len(row) {
					m[col] = row[i]
				} else {
					m[col] = nil
				}
			}
			objs = append(objs, m)
		}
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(objs)

	case "jsonl":
		for _, row := range res.Rows {
			m := make(map[string]any, len(res.Columns))
			for i, col := range res.Columns {
				if i < len(row) {
					m[col] = row[i]
				} else {
					m[col] = nil
				}
			}
			b, err := json.Marshal(m)
			if err != nil {
				return err
			}
			if _, err := w.Write(append(b, '\n')); err != nil {
				return err
			}
		}
		return nil

	case "sql":
		if strings.TrimSpace(tableName) == "" {
			tableName = "exported_table"
		}
		quotedTable := quoteIdentForEngine(engine, strings.TrimSpace(tableName))
		quotedCols := make([]string, len(res.Columns))
		for i, c := range res.Columns {
			quotedCols[i] = quoteIdentForEngine(engine, c)
		}
		colList := strings.Join(quotedCols, ", ")
		var buf bytes.Buffer
		for _, row := range res.Rows {
			buf.Reset()
			buf.WriteString("INSERT INTO ")
			buf.WriteString(quotedTable)
			buf.WriteString(" (")
			buf.WriteString(colList)
			buf.WriteString(") VALUES (")
			for i := range res.Columns {
				if i > 0 {
					buf.WriteString(", ")
				}
				if i >= len(row) || row[i] == nil {
					buf.WriteString("NULL")
				} else {
					valStr := fmt.Sprint(row[i])
					if _, err := strconv.ParseFloat(valStr, 64); err == nil && !strings.HasPrefix(valStr, "0") || valStr == "0" {
						// Keep numbers unquoted only if strictly numeric without leading zero ambiguity
						if isStrictNumeric(valStr) {
							buf.WriteString(valStr)
						} else {
							buf.WriteString(QuoteSQLStringForEngine(engine, valStr))
						}
					} else {
						buf.WriteString(QuoteSQLStringForEngine(engine, valStr))
					}
				}
			}
			buf.WriteString(");\n")
			if _, err := w.Write(buf.Bytes()); err != nil {
				return err
			}
		}
		return nil

	default:
		return fmt.Errorf("unsupported export format: %s", format)
	}
}

func isStrictNumeric(s string) bool {
	if s == "" {
		return false
	}
	if s == "0" {
		return true
	}
	if strings.HasPrefix(s, "0") && !strings.HasPrefix(s, "0.") {
		return false
	}
	_, err := strconv.ParseFloat(s, 64)
	return err == nil
}

func cellToString(v any) string {
	if v == nil {
		return ""
	}
	return fmt.Sprint(v)
}

func cellToInt64(v any) int64 {
	if v == nil {
		return 0
	}
	n, _ := strconv.ParseInt(strings.TrimSpace(fmt.Sprint(v)), 10, 64)
	return n
}
