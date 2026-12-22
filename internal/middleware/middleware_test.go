package middleware

import (
	"bytes"
	"context"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"webops/internal/crypto"
	"webops/internal/db"
	"webops/internal/model"
	"webops/internal/sshmgr"
)

func TestSecurityValidatorsAndClassifiers(t *testing.T) {
	if got := ShellQuote("a'b"); got != `'a'\''b'` {
		t.Fatalf("unexpected ShellQuote: %s", got)
	}
	if err := ValidateCLIPath("/opt/mysql-8.0/bin/mysql"); err != nil {
		t.Fatalf("valid path rejected: %v", err)
	}
	if err := ValidateCLIPath("/usr/bin/mysql; rm -rf /"); err == nil {
		t.Fatal("expected shell injection path to fail")
	}
	if err := ValidateContainerName("mysql_prod-1.0"); err != nil {
		t.Fatalf("valid container rejected: %v", err)
	}
	if err := ValidateContainerName("bad;name"); err == nil {
		t.Fatal("expected bad container name to fail")
	}

	// SQL read-only, client meta-command & dangerous checks
	if !IsReadOnlySQL("-- comment\nSELECT * FROM users;") {
		t.Fatal("SELECT with leading comment should be read-only")
	}
	if IsReadOnlySQL("WITH x AS (DELETE FROM users RETURNING *) SELECT * FROM x;") {
		t.Fatal("CTE with DELETE must NOT be read-only")
	}
	if IsReadOnlySQL("SELECT 1; DROP TABLE users;") {
		t.Fatal("multi-statement with DROP must NOT be read-only")
	}
	// Block CLI meta-command RCE escapes (sqlite3 .shell, psql \!, mysql system)
	if IsReadOnlySQL("SELECT 1\n.shell id") {
		t.Fatal("SQLite .shell escape MUST be blocked in read-only mode")
	}
	if IsReadOnlySQL("SELECT 1\n\\! id") {
		t.Fatal("psql/mysql \\! escape MUST be blocked in read-only mode")
	}
	if ok, _ := HasClientMetaCommand("SELECT 1\nsystem id"); !ok {
		t.Fatal("mysql system meta-command MUST be blocked")
	}
	if IsReadOnlySQL("SELECT * FROM users INTO DUMPFILE '/tmp/x'") {
		t.Fatal("INTO DUMPFILE MUST be blocked in read-only mode")
	}
	if IsReadOnlySQL("SELECT file('/etc/passwd')") {
		t.Fatal("ClickHouse file() MUST be blocked in read-only mode")
	}

	// Engine binary basename allowlist blocks pointing CLIPath to /bin/sh or python
	if err := ValidateCLIPathForEngine("mysql", "/opt/mysql-8.4/bin/mysql"); err != nil {
		t.Fatalf("valid mysql path rejected: %v", err)
	}
	if err := ValidateCLIPathForEngine("mysql", "/bin/sh"); err == nil {
		t.Fatal("expected /bin/sh to be rejected for mysql engine")
	}
	if err := ValidateCLIPathForEngine("sqlite", "/usr/bin/python3"); err == nil {
		t.Fatal("expected python3 to be rejected for sqlite engine")
	}
	if err := ValidateCLIPathForEngine("kafka", "relative/bin"); err == nil {
		t.Fatal("expected relative path to be rejected for kafka bin dir")
	}

	// Discovery rule engine injection blocked
	badCfg := DefaultDiscoveryConfig()
	badCfg.Rules[0].Engine = `mysql"; id #`
	if _, err := NormalizeDiscoveryConfig(badCfg); err == nil {
		t.Fatal("expected injected engine name in discovery config to fail")
	}
	badCfg2 := DefaultDiscoveryConfig()
	badCfg2.Rules[0].Binaries = []string{"sh"}
	if _, err := NormalizeDiscoveryConfig(badCfg2); err == nil {
		t.Fatal("expected non-client binary 'sh' in discovery config to fail")
	}
	if ok, _ := IsDangerousSQL("DELETE FROM orders;"); !ok {
		t.Fatal("DELETE without WHERE should be flagged dangerous")
	}
	if ok, _ := IsDangerousSQL("DELETE FROM orders WHERE id = 1;"); ok {
		t.Fatal("DELETE with WHERE should not be flagged dangerous")
	}
	if ok, _ := IsDangerousSQL("DROP TABLE orders;"); !ok {
		t.Fatal("DROP TABLE should be flagged dangerous")
	}

	// Redis command checks
	args, err := ParseRedisCommandLine(`SET "user:1" "hello world"`)
	if err != nil || len(args) != 3 || args[2] != "hello world" {
		t.Fatalf("unexpected redis args: %#v err=%v", args, err)
	}
	if !IsReadOnlyRedisArgs([]string{"HGETALL", "session:1"}) {
		t.Fatal("HGETALL should be read-only")
	}
	if IsReadOnlyRedisArgs([]string{"SET", "a", "b"}) {
		t.Fatal("SET should not be read-only")
	}
	if ok, _ := IsDangerousRedisArgs([]string{"FLUSHALL"}); !ok {
		t.Fatal("FLUSHALL should be dangerous")
	}
}

func TestParseDiscoveryOutput(t *testing.T) {
	// Test Docker/Podman port parser directly
	ports := ParseDockerPorts("0.0.0.0:3307->3306/tcp, :::3307->3306/tcp, 33060/tcp")
	if len(ports) != 2 {
		t.Fatalf("expected 2 deduplicated ports, got %+v", ports)
	}
	if ports[0].HostPort != 3307 || ports[0].ContainerPort != 3306 || ports[0].HostIP != "0.0.0.0" {
		t.Fatalf("unexpected published port: %+v", ports[0])
	}
	if ports[1].HostPort != 0 || ports[1].ContainerPort != 33060 {
		t.Fatalf("unexpected internal-only port: %+v", ports[1])
	}

	sample := `===PORTS===
3306
9030
6379
9092
22
===HOST_CLI===
HOST	mysql	/usr/bin/mysql	mysql Ver 8.0.36	
HOST	mysql	/opt/mysql-5.7/bin/mysql	mysql Ver 5.7.44	
HOST	starrocks	/usr/bin/mysql	mysql Ver 8.0.36	
HOST	redis	/usr/bin/redis-cli	redis-cli 7.2.4	
HOST	kafka	/opt/kafka/bin		/usr/bin/kcat
===CONTAINERS===
RT_OK	docker
CTR_META	docker	pg-prod	postgres:16	0.0.0.0:15432->5432/tcp, :::15432->5432/tcp
CTR_CLI	docker	pg-prod	postgres	/usr/bin/psql	
CTR_META	docker	kafka-1	bitnami/kafka:3.7	0.0.0.0:29092->9092/tcp, 9093/tcp
CTR_CLI	docker	kafka-1	kafka	/opt/bitnami/kafka/bin	
CTR_META	docker	corp-cache	registry.local/mycache:latest	0.0.0.0:16379->6379/tcp
`
	res := ParseDiscoveryOutput("h1", "node-1", "host", sample)
	if !res.DockerAvailable {
		t.Fatal("expected DockerAvailable=true")
	}
	if len(res.ListeningPorts) != 4 {
		t.Fatalf("expected 4 interesting ports, got %v", res.ListeningPorts)
	}

	foundMultiVer := 0
	foundPG := false
	foundCorpCacheByPort := false
	for _, it := range res.Items {
		if it.Engine == "mysql" && it.ExecMode == "host" {
			foundMultiVer++
		}
		if it.ExecMode == "docker" && it.ContainerName == "pg-prod" && it.Engine == "postgres" {
			foundPG = true
			if len(it.ContainerPorts) != 1 || it.ContainerPorts[0].HostPort != 15432 || it.ContainerPorts[0].ContainerPort != 5432 {
				t.Fatalf("expected external 15432 -> internal 5432 on pg-prod, got %+v", it.ContainerPorts)
			}
			if it.PortHint != 5432 || len(it.MatchedBy) == 0 {
				t.Fatalf("expected PortHint=5432 and MatchedBy reasons, got %+v", it)
			}
		}
		if it.ExecMode == "docker" && it.ContainerName == "corp-cache" && it.Engine == "redis" {
			foundCorpCacheByPort = true
		}
	}
	if foundMultiVer != 2 {
		t.Fatalf("expected 2 distinct mysql host paths, got %d", foundMultiVer)
	}
	if !foundPG {
		t.Fatal("expected docker container pg-prod to be discovered")
	}
	if !foundCorpCacheByPort {
		t.Fatal("expected corp-cache container to match redis by container port 6379")
	}

	// Test custom rule filtering: disable all except redis in keyword-only mode with custom keyword "mycache"
	customCfg := DefaultDiscoveryConfig()
	customCfg.ScanHost = false
	for i := range customCfg.Rules {
		if customCfg.Rules[i].Engine == "redis" {
			customCfg.Rules[i].Enabled = true
			customCfg.Rules[i].MatchMode = "keyword"
			customCfg.Rules[i].Keywords = []string{"mycache"}
		} else {
			customCfg.Rules[i].Enabled = false
		}
	}
	filtered := ParseDiscoveryOutputWithConfig("h1", "node-1", "host", sample, customCfg)
	if len(filtered.Items) != 1 || filtered.Items[0].ContainerName != "corp-cache" {
		t.Fatalf("expected custom keyword rule to match only corp-cache, got %+v", filtered.Items)
	}
}

func TestSQLParsersAndExport(t *testing.T) {
	// MySQL TSV
	tsv := "id\tname\tnote\n1\tAlice\tline1\\nline2\n2\tBob\t\\N\n"
	res := ParseMySQLTSV(tsv, 100)
	if len(res.Columns) != 3 || len(res.Rows) != 2 {
		t.Fatalf("unexpected TSV parse: %+v", res)
	}
	if res.Rows[0][2] != "line1\nline2" || res.Rows[1][2] != nil {
		t.Fatalf("unexpected TSV values: %#v", res.Rows)
	}

	// CSV with PostgreSQL null sentinel
	csvOut := "id,title\n1,\"hello, world\"\n2," + pgNullSentinel + "\n"
	csvRes, err := ParseCSVResult(csvOut, pgNullSentinel, 100)
	if err != nil || len(csvRes.Rows) != 2 || csvRes.Rows[0][1] != "hello, world" || csvRes.Rows[1][1] != nil {
		t.Fatalf("unexpected CSV parse: %+v err=%v", csvRes, err)
	}

	// SQLite JSON
	jsonRes, err := ParseSQLiteJSON(`[{"id":1,"name":"foo","empty":null},{"id":2,"name":"bar","empty":"x"}]`, 100)
	if err != nil || len(jsonRes.Columns) != 3 || jsonRes.Columns[0] != "id" || jsonRes.Columns[1] != "name" {
		t.Fatalf("unexpected SQLite JSON parse: %+v err=%v", jsonRes, err)
	}

	// ClickHouse JSONCompact
	chRes, err := ParseClickHouseJSONCompact(`{"meta":[{"name":"k","type":"String"},{"name":"v","type":"UInt64"}],"data":[["a",42]],"rows":1}`, 100)
	if err != nil || len(chRes.Rows) != 1 || chRes.Rows[0][1] != "42" {
		t.Fatalf("unexpected ClickHouse parse: %+v err=%v", chRes, err)
	}

	// Export CSV & SQL
	var csvBuf, sqlBuf bytes.Buffer
	if err := FormatResultAsExport(res, "users", "csv", &csvBuf); err != nil || !strings.Contains(csvBuf.String(), "Alice") {
		t.Fatalf("CSV export failed: %v", err)
	}
	if err := FormatResultAsExport(res, "users", "sql", &sqlBuf); err != nil || !strings.Contains(sqlBuf.String(), "INSERT INTO `users`") {
		t.Fatalf("SQL export failed: %v %s", err, sqlBuf.String())
	}
}

func TestRedisAndKafkaParsers(t *testing.T) {
	scan := ParseRedisScanOutput("42\nuser:1\tstring\t300\t12\nsess:2\thash\t-1\t4\n", 0, "")
	if scan.Cursor != "42" || scan.Done || len(scan.Keys) != 2 || scan.Keys[1].Type != "hash" {
		t.Fatalf("unexpected Redis scan parse: %+v", scan)
	}

	info := ParseRedisInfoOutput("# Server\nredis_version:7.2.4\nredis_mode:standalone\nuptime_in_seconds:3600\n# Clients\nconnected_clients:5\n# Memory\nused_memory:1048576\nused_memory_human:1.00M\n# Stats\nkeyspace_hits:80\nkeyspace_misses:20\n# Keyspace\ndb0:keys=120,expires=10,avg_ttl=0\n===SLOWLOG===\n")
	if info.Version != "7.2.4" || info.TotalKeys != 120 || info.HitRate < 79.9 || info.HitRate > 80.1 {
		t.Fatalf("unexpected Redis info parse: %+v", info)
	}

	topicsOut := `Topic: orders	TopicId: abc	PartitionCount: 3	ReplicationFactor: 2	Configs: retention.ms=86400000
	Topic: orders	Partition: 0	Leader: 1	Replicas: 1,2	Isr: 1,2
Topic: __consumer_offsets	TopicId: def	PartitionCount: 50	ReplicationFactor: 1	Configs:
`
	topics := ParseKafkaTopicsDescribe(topicsOut, false)
	if len(topics) != 1 || topics[0].Name != "orders" || topics[0].Partitions != 3 {
		t.Fatalf("unexpected Kafka topics parse: %+v", topics)
	}

	detailOut := "===DESC===\n" + topicsOut + "===EARLIEST===\norders:0:10\n===LATEST===\norders:0:35\n===CONFIGS===\n"
	td := ParseKafkaTopicDetail("orders", detailOut)
	if td.TotalMessages != 25 || td.Configs["retention.ms"] != "86400000" {
		t.Fatalf("unexpected topic detail: %+v", td)
	}

	grpOut := "GROUP TOPIC PARTITION CURRENT-OFFSET LOG-END-OFFSET LAG CONSUMER-ID HOST CLIENT-ID\nbilling orders 0 20 35 15 c-1 /10.0.0.1 app-1\n"
	grpRows := ParseKafkaGroupDescribe(grpOut)
	if len(grpRows) != 1 || grpRows[0].Lag != 15 || grpRows[0].ClientID != "app-1" {
		t.Fatalf("unexpected group describe: %+v", grpRows)
	}

	msg, ok := ParseKafkaMessageLine("orders", "CreateTime:1710000000000\tPartition:1\tOffset:99\tk1\t{\"ok\":true}")
	if !ok || msg.Partition != 1 || msg.Offset != 99 || msg.Key != "k1" || msg.Value != `{"ok":true}` {
		t.Fatalf("unexpected kafka console message parse: %+v", msg)
	}

	perf := ParseKafkaPerfOutput("producer", "orders", "1000 records sent, 520.5 records/sec (0.25 MB/sec), 3.4 ms avg latency, 12.1 ms max latency, 3 ms 50th, 7 ms 95th, 10 ms 99th.")
	if perf.Records != 1000 || perf.P95Ms != 7 || perf.MBPerSec != 0.25 {
		t.Fatalf("unexpected perf parse: %+v", perf)
	}
}

func TestLocalSQLiteEndToEnd(t *testing.T) {
	if _, err := exec.LookPath("sqlite3"); err != nil {
		t.Skip("sqlite3 CLI not available on host")
	}
	tmpDir := t.TempDir()
	store, err := db.Open(tmpDir)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer store.Close()

	vault, err := crypto.NewVault(bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatalf("vault: %v", err)
	}
	mgr := NewManager(store, vault, nil)

	sqliteFile := filepath.Join(tmpDir, "demo.db")
	conn := &model.MiddlewareConnection{
		ID:           "c-sqlite",
		Name:         "Local SQLite",
		Category:     "database",
		Engine:       "sqlite",
		ExecMode:     "local",
		DatabaseName: sqliteFile,
	}
	if err := store.CreateMiddlewareConnection(conn); err != nil {
		t.Fatalf("save conn: %v", err)
	}

	ctx := context.Background()
	testRes := mgr.TestSQLConnection(ctx, conn)
	if !testRes.Success || testRes.Version == "" {
		t.Fatalf("sqlite test failed: %+v", testRes)
	}

	// Create table & insert rows
	_, err = mgr.ExecuteSQL(ctx, conn, sqliteFile, "CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT); INSERT INTO items VALUES (1, 'alpha'), (2, 'beta');", 1, 50, false, false, "admin")
	if err != nil {
		t.Fatalf("create/insert failed: %v", err)
	}

	// Viewer must be blocked on write
	if _, err := mgr.ExecuteSQL(ctx, conn, sqliteFile, "INSERT INTO items VALUES (3, 'gamma');", 1, 50, true, false, "viewer"); err == nil {
		t.Fatal("expected viewer write SQL to be blocked")
	}

	// Dangerous SQL must require confirmation
	if _, err := mgr.ExecuteSQL(ctx, conn, sqliteFile, "DELETE FROM items;", 1, 50, false, false, "admin"); err == nil || !strings.Contains(err.Error(), "DANGEROUS_CONFIRM_REQUIRED") {
		t.Fatalf("expected dangerous confirm error, got %v", err)
	}

	// Verify ListSQLDatabases returns the full SQLite path (never stripped to basename)
	// and that even if a caller passes basename/"main", queries still target conn.DatabaseName.
	dbs, err := mgr.ListSQLDatabases(ctx, conn)
	if err != nil || len(dbs) != 1 || dbs[0] != sqliteFile {
		t.Fatalf("expected ListSQLDatabases to return full sqlite path %q, got %v err=%v", sqliteFile, dbs, err)
	}
	tablesFromLabel, err := mgr.ListSQLTables(ctx, conn, "demo.db")
	if err != nil || len(tablesFromLabel) != 1 || tablesFromLabel[0].Name != "items" {
		t.Fatalf("ListSQLTables with basename label must still target conn.DatabaseName, got %+v err=%v", tablesFromLabel, err)
	}
	qFromLabel, err := mgr.ExecuteSQL(ctx, conn, "main", "SELECT id, name FROM items ORDER BY id;", 1, 50, true, false, "viewer")
	if err != nil || qFromLabel.RowCount != 2 {
		t.Fatalf("ExecuteSQL with 'main' label must still target conn.DatabaseName, got %+v err=%v", qFromLabel, err)
	}

	// List tables & detail
	tables, err := mgr.ListSQLTables(ctx, conn, sqliteFile)
	if err != nil || len(tables) != 1 || tables[0].Name != "items" {
		t.Fatalf("unexpected tables: %+v err=%v", tables, err)
	}
	detail, err := mgr.GetSQLTableDetail(ctx, conn, sqliteFile, "items")
	if err != nil || len(detail.Columns) != 2 || !strings.Contains(detail.DDL, "CREATE TABLE items") {
		t.Fatalf("unexpected detail: %+v err=%v", detail, err)
	}

	// Query & Export CSV
	qRes, err := mgr.ExecuteSQL(ctx, conn, sqliteFile, "SELECT id, name FROM items ORDER BY id;", 1, 50, true, false, "viewer")
	if err != nil || qRes.RowCount != 2 || qRes.Rows[0][1] != "alpha" {
		t.Fatalf("unexpected query result: %+v err=%v", qRes, err)
	}

	// Export CSV must reject SQL injection via whereClause
	var badExport bytes.Buffer
	if err := mgr.StreamExportSQL(ctx, conn, sqliteFile, "items", "1=1; DROP TABLE items", "", "csv", &badExport); err == nil {
		t.Fatal("expected malicious whereClause with semicolon to be rejected")
	}
	if _, err := mgr.ExecuteSQL(ctx, conn, sqliteFile, "SELECT 1\n.shell id", 1, 10, false, true, "admin"); err == nil {
		t.Fatal("expected .shell meta-command to be rejected even for admin")
	}

	var exportBuf bytes.Buffer
	if err := mgr.StreamExportSQL(ctx, conn, sqliteFile, "items", "", "", "csv", &exportBuf); err != nil {
		t.Fatalf("export csv failed: %v", err)
	}
	if !strings.Contains(exportBuf.String(), "alpha") || !strings.Contains(exportBuf.String(), "beta") {
		t.Fatalf("unexpected csv export: %s", exportBuf.String())
	}

	// Import CSV
	impRes, err := mgr.ImportSQLData(ctx, conn, sqliteFile, "items", "csv", "ignore", strings.NewReader("id,name\n2,dup\n3,gamma\n"))
	if err != nil || !impRes.Success {
		t.Fatalf("import csv failed: %+v err=%v", impRes, err)
	}
	qRes2, err := mgr.ExecuteSQL(ctx, conn, sqliteFile, "SELECT COUNT(*) AS cnt FROM items;", 1, 10, true, false, "viewer")
	if err != nil || cellToString(qRes2.Rows[0][0]) != "3" {
		t.Fatalf("expected 3 rows after import, got %+v err=%v", qRes2, err)
	}
}

func TestSudoAndRunAsUserSupport(t *testing.T) {
	// 1. ValidateRunAsUser
	for _, good := range []string{"", "postgres", "www-data", "mysql_1", "1000"} {
		if err := ValidateRunAsUser("host", good); err != nil {
			t.Fatalf("expected valid OS user %q, got %v", good, err)
		}
	}
	if err := ValidateRunAsUser("docker", "postgres:postgres"); err != nil {
		t.Fatalf("expected valid docker user:group, got %v", err)
	}
	for _, bad := range []string{"-root", "postgres;id", "pg user", "a'b", "root\nid", "postgres:postgres"} {
		if err := ValidateRunAsUser("host", bad); err == nil {
			t.Fatalf("expected invalid OS user %q to be rejected", bad)
		}
	}

	// 2. Docker exec -u wrapping + host escalation split
	dockerConn := &model.MiddlewareConnection{
		Engine:        "postgres",
		ExecMode:      "docker",
		ContainerName: "pg-main",
		OptionsJSON:   `{"useSudo":true,"runAsUser":"postgres"}`,
	}
	opts := ParseConnOptions(dockerConn.OptionsJSON)
	wrapped, err := wrapForExecMode(dockerConn, opts, "psql -c 'SELECT 1'")
	if err != nil {
		t.Fatalf("wrapForExecMode docker failed: %v", err)
	}
	if !strings.Contains(wrapped, "docker exec -i -u 'postgres' 'pg-main' sh -c") {
		t.Fatalf("unexpected docker wrap: %s", wrapped)
	}
	hSudo, hUser := resolveHostEscalation(dockerConn, opts)
	if !hSudo || hUser != "" {
		t.Fatalf("expected docker host escalation (true, ''), got (%v, %q)", hSudo, hUser)
	}

	// 3. Host mode escalation
	hostConn := &model.MiddlewareConnection{
		Engine:      "postgres",
		ExecMode:    "host",
		OptionsJSON: `{"runAsUser":"postgres"}`,
	}
	hOpts := ParseConnOptions(hostConn.OptionsJSON)
	hSudo, hUser = resolveHostEscalation(hostConn, hOpts)
	if !hSudo || hUser != "postgres" {
		t.Fatalf("expected host escalation (true, 'postgres'), got (%v, %q)", hSudo, hUser)
	}

	// 4. PostgreSQL empty TargetHost omits -h for local Unix socket peer auth (`sudo -u postgres psql`)
	vault, err := crypto.NewVault(bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatalf("vault: %v", err)
	}
	mgr := NewManager(nil, vault, nil)
	pgLocalConn := &model.MiddlewareConnection{
		Engine:       "postgres",
		ExecMode:     "host",
		TargetHost:   "",
		TargetPort:   5432,
		Username:     "postgres",
		DatabaseName: "postgres",
		OptionsJSON:  `{"useSudo":true,"runAsUser":"postgres"}`,
	}
	script, _, err := mgr.buildSQLRunner(pgLocalConn, "postgres", "SELECT 1;", "")
	if err != nil {
		t.Fatalf("buildSQLRunner pg local socket failed: %v", err)
	}
	if strings.Contains(script, " -h ") {
		t.Fatalf("expected psql without -h for local Unix socket peer auth, got:\n%s", script)
	}
	if !strings.Contains(script, "-p 5432 -U 'postgres'") {
		t.Fatalf("expected -p 5432 -U 'postgres' in psql script, got:\n%s", script)
	}

	// 5. SSH PrepareSudoCommandWithStdin preserves inner stdin payload after SUDO_ASKPASS line 1
	sshMgr := sshmgr.NewManager(nil, vault)
	encPw, err := vault.Encrypt("ssh-secret-pw")
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	nonRootPwHost := &model.Host{Username: "ubuntu", PasswordEnc: encPw}
	wCmd, wStdin := sshMgr.PrepareSudoCommandWithStdin(nonRootPwHost, "inner-cmd", "db-pw\nSELECT 1;\n", true, "postgres")
	if !strings.Contains(wCmd, "SUDO_ASKPASS") || !strings.Contains(wCmd, "command sudo -A -H -u 'postgres' sh -c") {
		t.Fatalf("unexpected sudo -A -H -u wrapper:\n%s", wCmd)
	}
	if wStdin != "ssh-secret-pw\ndb-pw\nSELECT 1;\n" {
		t.Fatalf("unexpected wrapped stdin: %q", wStdin)
	}

	// Key-only non-root host uses sudo -n -H -u without modifying stdin
	keyHost := &model.Host{Username: "ubuntu"}
	wCmd2, wStdin2 := sshMgr.PrepareSudoCommandWithStdin(keyHost, "inner-cmd", "db-pw\nSELECT 1;\n", true, "postgres")
	if !strings.Contains(wCmd2, "sudo -n -H -u 'postgres' sh -c") || wStdin2 != "db-pw\nSELECT 1;\n" {
		t.Fatalf("unexpected key-only sudo wrapper: cmd=%s stdin=%q", wCmd2, wStdin2)
	}

	// Verify POSIX sh line-1 read preserves remaining pipe stdin for child commands
	pipeCmd := exec.Command("sh", "-c", "IFS= read -r __p; sh -c 'IFS= read -r __d; cat' ")
	pipeCmd.Stdin = strings.NewReader("ssh-secret\ndb-secret\nSELECT 42;\n")
	out, err := pipeCmd.CombinedOutput()
	if err != nil || strings.TrimSpace(string(out)) != "SELECT 42;" {
		t.Fatalf("expected POSIX sh read + child stdin preservation to output 'SELECT 42;', got %q err=%v", string(out), err)
	}
}

func TestInlineSQLRowUpdate(t *testing.T) {
	// 1. Validate SQL generation across engines
	mysqlSQL, err := buildUpdateRowSQL("mysql", "appdb", SQLUpdateRowRequest{
		Table: "users",
		Set:   map[string]any{"name": "O'Brien", "bio": nil},
		Where: map[string]any{"id": "42", "deleted_at": nil},
	})
	if err != nil {
		t.Fatalf("mysql buildUpdateRowSQL failed: %v", err)
	}
	if mysqlSQL != "UPDATE `appdb`.`users` SET `bio` = NULL, `name` = 'O''Brien' WHERE `deleted_at` IS NULL AND `id` = '42' LIMIT 1;" {
		t.Fatalf("unexpected mysql update SQL: %s", mysqlSQL)
	}

	pgSQL, err := buildUpdateRowSQL("postgres", "appdb", SQLUpdateRowRequest{
		Table: "public.users",
		Set:   map[string]any{"email": "a@b.com"},
		Where: map[string]any{"id": "7"},
	})
	if err != nil {
		t.Fatalf("postgres buildUpdateRowSQL failed: %v", err)
	}
	if pgSQL != `UPDATE "public"."users" SET "email" = 'a@b.com' WHERE "id" = '7';` {
		t.Fatalf("unexpected postgres update SQL: %s", pgSQL)
	}

	chSQL, err := buildUpdateRowSQL("clickhouse", "analytics", SQLUpdateRowRequest{
		Table:       "events",
		Set:         map[string]any{"score": "99.5", "tag": "vip"},
		Where:       map[string]any{"id": float64(10)},
		ColumnTypes: map[string]string{"score": "Float64", "id": "UInt64"},
	})
	if err != nil {
		t.Fatalf("clickhouse buildUpdateRowSQL failed: %v", err)
	}
	if chSQL != "ALTER TABLE `analytics`.`events` UPDATE `score` = 99.5, `tag` = 'vip' WHERE `id` = 10 SETTINGS mutations_sync = 1;" {
		t.Fatalf("unexpected clickhouse update SQL: %s", chSQL)
	}

	// Reject empty WHERE or malicious identifiers
	if _, err := buildUpdateRowSQL("mysql", "appdb", SQLUpdateRowRequest{
		Table: "users",
		Set:   map[string]any{"name": "x"},
		Where: map[string]any{},
	}); err == nil {
		t.Fatal("expected empty WHERE to be rejected")
	}
	if _, err := buildUpdateRowSQL("mysql", "appdb", SQLUpdateRowRequest{
		Table: "users; DROP TABLE users",
		Set:   map[string]any{"name": "x"},
		Where: map[string]any{"id": "1"},
	}); err == nil {
		t.Fatal("expected SQL injection table name to be rejected")
	}

	// 2. End-to-end SQLite inline update
	if _, err := exec.LookPath("sqlite3"); err != nil {
		t.Skip("sqlite3 CLI not available")
	}
	tmpDir := t.TempDir()
	store, err := db.Open(tmpDir)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer store.Close()
	vault, err := crypto.NewVault(bytes.Repeat([]byte{2}, 32))
	if err != nil {
		t.Fatalf("vault: %v", err)
	}
	mgr := NewManager(store, vault, nil)
	sqliteFile := filepath.Join(tmpDir, "inline.db")
	conn := &model.MiddlewareConnection{
		ID:           "c-inline",
		Name:         "Inline SQLite",
		Category:     "database",
		Engine:       "sqlite",
		ExecMode:     "local",
		DatabaseName: sqliteFile,
	}
	if err := store.CreateMiddlewareConnection(conn); err != nil {
		t.Fatalf("save conn: %v", err)
	}
	ctx := context.Background()
	if _, err := mgr.ExecuteSQL(ctx, conn, sqliteFile, "CREATE TABLE notes (id INTEGER PRIMARY KEY, title TEXT, body TEXT); INSERT INTO notes VALUES (1, 'hello', 'world');", 1, 10, false, false, "admin"); err != nil {
		t.Fatalf("seed sqlite: %v", err)
	}
	// Viewer must be rejected
	if _, err := mgr.UpdateSQLRow(ctx, conn, SQLUpdateRowRequest{
		Database: sqliteFile,
		Table:    "notes",
		Set:      map[string]any{"title": "hacked"},
		Where:    map[string]any{"id": float64(1)},
	}, true, "viewer"); err == nil {
		t.Fatal("expected viewer inline update to be blocked")
	}
	// Admin updates title and sets body = NULL
	uRes, err := mgr.UpdateSQLRow(ctx, conn, SQLUpdateRowRequest{
		Database: sqliteFile,
		Table:    "notes",
		Set:      map[string]any{"title": "updated 'quoted'", "body": nil},
		Where:    map[string]any{"id": float64(1)},
	}, false, "admin")
	if err != nil || !uRes.Success {
		t.Fatalf("UpdateSQLRow failed: %+v err=%v", uRes, err)
	}
	qRes, err := mgr.ExecuteSQL(ctx, conn, sqliteFile, "SELECT title, body FROM notes WHERE id = 1;", 1, 10, true, false, "admin")
	if err != nil || qRes.RowCount != 1 || qRes.Rows[0][0] != "updated 'quoted'" || qRes.Rows[0][1] != nil {
		t.Fatalf("unexpected row after inline update: %+v err=%v", qRes, err)
	}

	// Verify dialect-aware SQL INSERT export (PostgreSQL uses double quotes, MySQL uses backticks) & CSV BOM
	var pgBuf, csvBuf bytes.Buffer
	if err := FormatResultAsExportForEngine(qRes, "postgres", "public.notes", "sql", &pgBuf); err != nil {
		t.Fatalf("postgres sql export failed: %v", err)
	}
	if !strings.Contains(pgBuf.String(), `INSERT INTO "public"."notes" ("title", "body") VALUES ('updated ''quoted''', NULL);`) {
		t.Fatalf("unexpected postgres sql export: %s", pgBuf.String())
	}
	if err := FormatResultAsExportForEngine(qRes, "postgres", "public.notes", "csv", &csvBuf); err != nil {
		t.Fatalf("csv export failed: %v", err)
	}
	if !strings.HasPrefix(csvBuf.String(), "\ufefftitle,body\n") {
		t.Fatalf("expected UTF-8 BOM CSV header, got: %q", csvBuf.String())
	}
}

func TestCLIArgsValidationAndHelpProbe(t *testing.T) {
	// 1. Tokenizing & validation (quotes, multiline, normal flags)
	toks, err := ParseAndValidateCLIArgs("mysql", "--connect-timeout=10\n--socket \"/var/run/mysqld/my sock.sock\" --compress")
	if err != nil {
		t.Fatalf("valid mysql args rejected: %v", err)
	}
	if len(toks) != 4 || toks[0] != "--connect-timeout=10" || toks[1] != "--socket" || toks[2] != "/var/run/mysqld/my sock.sock" || toks[3] != "--compress" {
		t.Fatalf("unexpected parsed tokens: %#v", toks)
	}

	// 2. Dangerous RCE / file-write flags MUST be blocked
	for _, bad := range []string{"--pager=sh", "--tee=/tmp/x", "-cmd '.shell id'", "-init /tmp/x", "-e 'SELECT 1'", "--pset=pager=sh", "-P pager=sh"} {
		eng := "mysql"
		if strings.Contains(bad, "cmd") || strings.Contains(bad, "init") {
			eng = "sqlite"
		} else if strings.Contains(bad, "pager") && !strings.HasPrefix(bad, "--pager") {
			eng = "postgres"
		}
		if _, err := ParseAndValidateCLIArgs(eng, bad); err == nil {
			t.Fatalf("expected dangerous flag %q (%s) to be blocked", bad, eng)
		}
	}

	// 3. Help output parser across MySQL / Redis / SQLite styles
	sampleHelp := `
  -S, --socket=name       The socket file to use for connection.
  --connect-timeout=#     Number of seconds before connection timeout.
  --pager[=name]          Pager to use to display results.
  -C, --compress          Use compression in server/client protocol.
  -s <socket>             Server socket (overrides hostname and port).
  -readonly               open the database read-only
`
	opts := ParseCLIHelpOptions("mysql", sampleHelp)
	found := map[string]MWCLIOption{}
	for _, o := range opts {
		found[o.Flag] = o
	}
	if _, ok := found["--socket"]; !ok || !found["--socket"].TakesValue || found["--socket"].ShortFlag != "-S" {
		t.Fatalf("expected --socket with short -S, got %+v", found["--socket"])
	}
	if _, ok := found["--connect-timeout"]; !ok || !found["--connect-timeout"].TakesValue {
		t.Fatalf("expected --connect-timeout taking value, got %+v", found["--connect-timeout"])
	}
	if _, ok := found["--compress"]; !ok || found["--compress"].TakesValue {
		t.Fatalf("expected boolean --compress, got %+v", found["--compress"])
	}
	if _, blockedStillPresent := found["--pager"]; blockedStillPresent {
		t.Fatal("blocked flag --pager MUST NOT appear in detected options")
	}

	// 4. End-to-end local sqlite3 --help probe
	if _, err := exec.LookPath("sqlite3"); err == nil {
		vault, _ := crypto.NewVault(bytes.Repeat([]byte{3}, 32))
		mgr := NewManager(nil, vault, nil)
		res, err := mgr.ProbeCLIOptions(context.Background(), &model.MiddlewareConnection{
			Engine:   "sqlite",
			ExecMode: "local",
		})
		if err != nil {
			t.Fatalf("ProbeCLIOptions sqlite failed: %v", err)
		}
		if !res.Detected || len(res.Options) < 3 {
			t.Fatalf("expected detected sqlite3 options, got %+v", res)
		}
	}
}

func TestPureGoSQLiteWithoutCLI(t *testing.T) {
	// 1. Statement splitter handles quotes, comments, and triggers
	stmts := splitSQLiteStatements(`
-- leading comment
CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT);
INSERT INTO t1 VALUES (1, 'a;b''c'); /* block ; comment */
CREATE TRIGGER tr1 AFTER INSERT ON t1 BEGIN UPDATE t1 SET val = 'ok' WHERE id = NEW.id; END;
SELECT id, val FROM t1;
`)
	if len(stmts) != 4 {
		t.Fatalf("expected 4 statements, got %d: %#v", len(stmts), stmts)
	}

	// 2. Full end-to-end CRUD / metadata / inline update / export / import using built-in Go driver ONLY
	// Even with a nonexistent sqlite3 CLI path, everything must succeed via modernc.org/sqlite.
	tmpDir := t.TempDir()
	store, err := db.Open(tmpDir)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer store.Close()
	vault, _ := crypto.NewVault(bytes.Repeat([]byte{4}, 32))
	mgr := NewManager(store, vault, nil)

	dbFile := filepath.Join(tmpDir, "purego.db")
	conn := &model.MiddlewareConnection{
		ID:           "c-go-sqlite",
		Name:         "Pure-Go SQLite",
		Category:     "database",
		Engine:       "sqlite",
		ExecMode:     "local",
		CLIPath:      "/nonexistent/sqlite3",
		DatabaseName: dbFile,
		OptionsJSON:  `{"sqliteDriver":"go"}`,
	}
	if err := store.CreateMiddlewareConnection(conn); err != nil {
		t.Fatalf("save conn: %v", err)
	}

	ctx := context.Background()
	// Read-only connection on non-existent file must report file not found (never silently create empty DB)
	roConn := *conn
	roConn.ReadOnly = true
	missingTest := mgr.TestSQLConnection(ctx, &roConn)
	if missingTest.Success {
		t.Fatalf("expected missing SQLite file to fail read-only connection probe")
	}

	// Multi-statement create + insert
	if _, err := mgr.ExecuteSQL(ctx, conn, dbFile, "CREATE TABLE products (id INTEGER PRIMARY KEY, name TEXT NOT NULL, price REAL, note TEXT); INSERT INTO products VALUES (1, 'GPU-A', 99.5, 'in stock'), (2, 'GPU-B', 199.0, NULL);", 1, 50, false, false, "admin"); err != nil {
		t.Fatalf("create/insert pure-go sqlite failed: %v", err)
	}

	// TestSQLConnection reports (Go) version
	testRes := mgr.TestSQLConnection(ctx, conn)
	if !testRes.Success || !strings.Contains(testRes.Version, "(Go)") {
		t.Fatalf("expected Go SQLite version, got %+v", testRes)
	}

	// Tables & table detail (PK detection + DDL)
	tables, err := mgr.ListSQLTables(ctx, conn, dbFile)
	if err != nil || len(tables) != 1 || tables[0].Name != "products" {
		t.Fatalf("ListSQLTables failed: %+v err=%v", tables, err)
	}
	detail, err := mgr.GetSQLTableDetail(ctx, conn, dbFile, "products")
	if err != nil || len(detail.Columns) != 4 || detail.Columns[0].Key != "PRI" || !strings.Contains(detail.DDL, "CREATE TABLE products") {
		t.Fatalf("GetSQLTableDetail failed: %+v err=%v", detail, err)
	}

	// Inline update via UpdateSQLRow
	if _, err := mgr.UpdateSQLRow(ctx, conn, SQLUpdateRowRequest{
		Database: dbFile,
		Table:    "products",
		Set:      map[string]any{"name": "GPU-A-Pro", "note": nil},
		Where:    map[string]any{"id": "1"},
	}, false, "admin"); err != nil {
		t.Fatalf("UpdateSQLRow pure-go failed: %v", err)
	}
	qRes, err := mgr.ExecuteSQL(ctx, conn, dbFile, "SELECT id, name, note FROM products ORDER BY id;", 1, 50, true, false, "viewer")
	if err != nil || qRes.RowCount != 2 || qRes.Rows[0][1] != "GPU-A-Pro" || qRes.Rows[0][2] != nil {
		t.Fatalf("unexpected query result: %+v err=%v", qRes, err)
	}

	// Export SQL & CSV via Go driver
	var sqlOut, csvOut bytes.Buffer
	if err := mgr.StreamExportSQL(ctx, conn, dbFile, "products", "", "", "sql", &sqlOut); err != nil {
		t.Fatalf("StreamExportSQL sql failed: %v", err)
	}
	if !strings.Contains(sqlOut.String(), `INSERT INTO "products"`) || !strings.Contains(sqlOut.String(), `'GPU-A-Pro'`) {
		t.Fatalf("unexpected sql export: %s", sqlOut.String())
	}
	if err := mgr.StreamExportSQL(ctx, conn, dbFile, "products", "", "", "csv", &csvOut); err != nil {
		t.Fatalf("StreamExportSQL csv failed: %v", err)
	}
	if !strings.Contains(csvOut.String(), "GPU-A-Pro") {
		t.Fatalf("unexpected csv export: %s", csvOut.String())
	}

	// Import CSV
	impRes, err := mgr.ImportSQLData(ctx, conn, dbFile, "products", "csv", "ignore", strings.NewReader("id,name,price,note\n3,GPU-C,299.5,new\n"))
	if err != nil || !impRes.Success {
		t.Fatalf("ImportSQLData failed: %+v err=%v", impRes, err)
	}
	cntRes, err := mgr.ExecuteSQL(ctx, conn, dbFile, "SELECT COUNT(*) FROM products;", 1, 10, true, false, "viewer")
	if err != nil || cellToString(cntRes.Rows[0][0]) != "3" {
		t.Fatalf("expected 3 rows after import, got %+v err=%v", cntRes, err)
	}
}

func TestSecurityFixesRegression(t *testing.T) {
	// 1. CLIArgs: attached short flags, bundled clusters, target/credential overrides, and positional args MUST be blocked
	blockedCases := []struct {
		engine string
		args   string
	}{
		{"mysql", "-esystem id"},
		{"mysql", "-Ce 'system id'"},
		{"mysql", "-h1.2.3.4"},
		{"mysql", "--host=attacker.example.com"},
		{"mysql", "-P3306"},
		{"mysql", "--plugin-dir=/tmp/evil"},
		{"mysql", "--local-infile=1"},
		{"mysql", "--defaults-file=/tmp/my.cnf"},
		{"mysql", "--defaults-extra-file=/tmp/my.cnf"},
		{"mysql", "--compress evil_db"},
		{"mysql", "-- --connect-timeout=5"},
		{"postgres", `-c\! id`},
		{"postgres", `-qc '\! id'`},
		{"postgres", "-f/tmp/evil.sql"},
		{"postgres", "-o/tmp/out"},
		{"postgres", "-L/tmp/log"},
		{"postgres", "-Ppager=sh"},
		{"postgres", "--dbname=other"},
		{"postgres", `"host=evil.com user=root"`},
		{"postgres", `--quiet "host=evil.com"`},
		{"clickhouse", "-q 'SELECT 1'"},
		{"clickhouse", "-qSELECT 1"},
		{"clickhouse", "--queries-file=/tmp/q.sql"},
		{"clickhouse", "--config-file=/tmp/c.xml"},
		{"clickhouse", "-s evil"},
		{"redis", "-u redis://attacker:6379"},
		{"redis", "-h 10.0.0.9"},
		{"redis", "-a secret"},
		{"redis", "--pipe"},
		{"redis", "--rdb /tmp/dump.rdb"},
		{"redis", "--tls FLUSHALL"},
		{"redis", "-c FLUSHALL"},
		{"redis", "-cFLUSHALL"},
		{"redis", "FLUSHALL"},
		{"sqlite", "-A"},
		{"sqlite", "-vfs unix-none"},
		{"sqlite", "-output /tmp/out"},
		{"sqlite", "-readonly /etc/other.db"},
		{"sqlite", "/etc/other.db"},
		{"kafka", "--bootstrap-server evil:9092"},
	}
	for _, tc := range blockedCases {
		if _, err := ParseAndValidateCLIArgs(tc.engine, tc.args); err == nil {
			t.Fatalf("expected CLIArgs %q (%s) to be blocked, but it succeeded", tc.args, tc.engine)
		}
	}

	// Legitimate CLI flags across all engines MUST still pass
	allowedCases := []struct {
		engine string
		args   string
	}{
		{"mysql", "--connect-timeout=10 -S /var/run/mysqld/mysqld.sock --ssl-mode=REQUIRED -C"},
		{"postgres", "--set=statement_timeout=15000 -v ON_ERROR_STOP=1 -X -q -1 -b"},
		{"clickhouse", "--connect_timeout=10 --max_execution_time=60 -s --accept-invalid-certificate"},
		{"redis", "-s /var/run/redis/redis.sock --tls --insecure -3 -c"},
		{"sqlite", "-readonly -bail -nofollow -batch"},
		{"kafka", "--command-config /etc/kafka/client.properties"},
	}
	for _, tc := range allowedCases {
		if _, err := ParseAndValidateCLIArgs(tc.engine, tc.args); err != nil {
			t.Fatalf("expected valid CLIArgs %q (%s) to pass, got error: %v", tc.args, tc.engine, err)
		}
	}

	// 2. Backslash SQL escaping in MySQL/StarRocks/ClickHouse vs standard SQL in Postgres/SQLite
	mysqlUpd, err := buildUpdateRowSQL("mysql", "appdb", SQLUpdateRowRequest{
		Table: "files",
		Set:   map[string]any{"path": `C:\temp\`, "note": `a\'b`},
		Where: map[string]any{"id": "1"},
	})
	if err != nil {
		t.Fatalf("mysql backslash buildUpdateRowSQL failed: %v", err)
	}
	wantMySQL := "UPDATE `appdb`.`files` SET `note` = 'a\\\\''b', `path` = 'C:\\\\temp\\\\' WHERE `id` = '1' LIMIT 1;"
	if mysqlUpd != wantMySQL {
		t.Fatalf("mysql backslash escaping mismatch:\ngot:  %s\nwant: %s", mysqlUpd, wantMySQL)
	}

	pgUpd, err := buildUpdateRowSQL("postgres", "appdb", SQLUpdateRowRequest{
		Table: "files",
		Set:   map[string]any{"path": `C:\temp\`},
		Where: map[string]any{"id": "1"},
	})
	if err != nil {
		t.Fatalf("postgres backslash buildUpdateRowSQL failed: %v", err)
	}
	if pgUpd != `UPDATE "files" SET "path" = 'C:\temp\' WHERE "id" = '1';` {
		t.Fatalf("postgres should not double backslashes, got: %s", pgUpd)
	}

	var mysqlExp bytes.Buffer
	err = FormatResultAsExportForEngine(&model.SQLQueryResult{
		Columns: []string{"path"},
		Rows:    [][]any{{`C:\`}},
	}, "mysql", "files", "sql", &mysqlExp)
	if err != nil {
		t.Fatalf("mysql sql export failed: %v", err)
	}
	if !strings.Contains(mysqlExp.String(), `'C:\\'`) {
		t.Fatalf("expected backslash-escaped MySQL INSERT literal, got: %s", mysqlExp.String())
	}

	// 3. Pure-Go SQLite URI parameter injection MUST NOT bypass read-only mode
	if got := encodeSQLiteURIPath("/tmp/a?mode=rwc#frag%20.db"); got != "/tmp/a%3Fmode=rwc%23frag%2520.db" {
		t.Fatalf("unexpected encodeSQLiteURIPath: %q", got)
	}
	tmpDir := t.TempDir()
	trickyFile := filepath.Join(tmpDir, "tricky?mode=rwc#.db")
	ctx := context.Background()
	if _, err := execSQLiteGoOnFile(ctx, trickyFile, "CREATE TABLE t (id INTEGER PRIMARY KEY); INSERT INTO t VALUES (1);", 10, false, false); err != nil {
		t.Fatalf("create tricky sqlite file failed: %v", err)
	}
	// Attempting a write with connReadOnly=true on the `?mode=rwc#` filename MUST fail
	if _, err := execSQLiteGoOnFile(ctx, trickyFile, "INSERT INTO t VALUES (2);", 10, true, false); err == nil {
		t.Fatal("expected read-only SQLite write on filename with '?mode=rwc#' to be rejected")
	}
	// Reading must still work cleanly
	roRes, err := execSQLiteGoOnFile(ctx, trickyFile, "SELECT id FROM t;", 10, true, true)
	if err != nil || roRes.RowCount != 1 {
		t.Fatalf("expected read-only SELECT on tricky filename to return 1 row, got %+v err=%v", roRes, err)
	}

	// 4. PrepareSudoCommandWithStdin MUST strip embedded CR/LF in SSH password so stdin cannot split/leak
	vault, _ := crypto.NewVault(bytes.Repeat([]byte{9}, 32))
	sshMgr := sshmgr.NewManager(nil, vault)
	encDirtyPw, _ := vault.Encrypt("line1\nline2\r\n")
	_, wrappedStdin := sshMgr.PrepareSudoCommandWithStdin(&model.Host{Username: "ubuntu", PasswordEnc: encDirtyPw}, "cmd", "inner-secret\n", true, "postgres")
	if wrappedStdin != "line1line2\ninner-secret\n" {
		t.Fatalf("expected embedded CR/LF stripped from sudo password line, got %q", wrappedStdin)
	}
}
