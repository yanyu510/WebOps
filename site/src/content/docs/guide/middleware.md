---
title: 数据与中间件工作台
description: 添加数据库连接，浏览数据，并管理 Redis 或 Kafka。
---

## 添加连接

打开 **数据与中间件工作台**，选择引擎（支持 **MySQL / StarRocks / PostgreSQL / SQLite / ClickHouse / Redis / Valkey / Kafka**），可使用一键自动探测或手动填写目标地址、认证信息与主机/容器/本机执行模式。

- **提权与用户切换**：支持开启 `sudo` 或指定运行用户（如 `postgres` 实现 `sudo -u postgres psql` 对等认证，或 `docker exec -u`）。
- **命令行参数配置**：支持点击打开参数弹窗自动探测远端 `--help` 参数项，并在文本框中微调附加参数（内置危险参数拦截）。
- **内置纯 Go SQLite 引擎**：目标主机未安装 `sqlite3` 命令行时，自动使用内嵌 `modernc.org/sqlite` 直接操作本地或远端 SQLite 文件。
- 左侧连接列表卡片清晰标注所属主机并支持按主机筛选；仅需查看数据时可开启只读模式。

## 选择工作区

| 类型 | 常见操作 |
| --- | --- |
| SQL | 对象树拖拽插入表/字段、语法高亮与补全、**选中文本执行**、表格与纵向单行视图**直接行内编辑**、CSV/SQL/JSON/JSONL 导入导出。 |
| Redis / Valkey | 单次往返分页 `SCAN`、6 种数据结构可视化与行内编辑、TTL 管理、快捷命令台及导出导入。 |
| Kafka | Topic 与消费组管理、两步安全 Offset 重置（`--dry-run` → `--execute`）、消息查询、WebSocket Live Tail 与官方压测。 |

顶部还提供 **进入命令行** 按钮，可一键在 WebOps 终端中直达已鉴权的交互式原生客户端会话。
