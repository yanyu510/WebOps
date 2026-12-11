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
	if err := FormatResultAsExport(res, "users", "sql", &sqlBuf); err != nil || !strings.Contains(sqlBuf.String(), "INSERT INTO users") {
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
