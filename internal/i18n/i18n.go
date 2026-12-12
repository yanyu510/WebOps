package i18n

import (
	"fmt"
	"strings"
)

const (
	LangZH = "zh-CN"
	LangEN = "en"
)

// Normalize converts an explicit locale or HTTP Accept-Language header value
// into a supported canonical locale ("zh-CN" or "en").
func Normalize(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return LangZH
	}
	for _, part := range strings.Split(raw, ",") {
		tag := strings.TrimSpace(strings.SplitN(part, ";", 2)[0])
		lower := strings.ToLower(tag)
		switch {
		case strings.HasPrefix(lower, "en"):
			return LangEN
		case strings.HasPrefix(lower, "zh"):
			return LangZH
		}
	}
	return LangZH
}

// IsEnglish reports whether the normalized locale is English.
func IsEnglish(lang string) bool {
	return Normalize(lang) == LangEN
}

// L selects between Chinese and English inline strings based on lang.
func L(lang, zh, en string) string {
	if IsEnglish(lang) {
		return en
	}
	return zh
}

// T resolves a message key for the given locale and formats optional arguments.
func T(lang, key string, args ...any) string {
	dict := zhCatalog
	if IsEnglish(lang) {
		dict = enCatalog
	}
	tpl, ok := dict[key]
	if !ok {
		if fallback, ok2 := enCatalog[key]; ok2 {
			tpl = fallback
		} else if fallback, ok3 := zhCatalog[key]; ok3 {
			tpl = fallback
		} else {
			tpl = key
		}
	}
	if len(args) > 0 {
		return fmt.Sprintf(tpl, args...)
	}
	return tpl
}

// BuiltinPlaybookText returns localized name and description for built-in playbooks.
// If the ID is not a built-in playbook, ok is false.
func BuiltinPlaybookText(lang, id string) (name, desc string, ok bool) {
	entry, exists := builtinPlaybooks[id]
	if !exists {
		return "", "", false
	}
	if IsEnglish(lang) {
		return entry.enName, entry.enDesc, true
	}
	return entry.zhName, entry.zhDesc, true
}

type builtinPlaybookEntry struct {
	zhName string
	zhDesc string
	enName string
	enDesc string
}

var builtinPlaybooks = map[string]builtinPlaybookEntry{
	"builtin-sys-inspect": {
		zhName: "系统健康与环境巡检",
		zhDesc: "检查主机名、内核、CPU、内存、磁盘、开放端口与负载情况",
		enName: "System Health & Environment Inspection",
		enDesc: "Check hostname, kernel, CPU, memory, disk usage, open ports, and system load",
	},
	"builtin-gpu-check": {
		zhName: "NVIDIA GPU / CUDA 环境检查",
		zhDesc: "检测 GPU 型号、驱动版本、显存、温度及 NCCL/InfiniBand 设备状态",
		enName: "NVIDIA GPU & CUDA Environment Check",
		enDesc: "Inspect GPU models, driver versions, VRAM, temperatures, and NCCL/InfiniBand devices",
	},
	"builtin-docker-status": {
		zhName: "Docker 运行状态巡检",
		zhDesc: "检查 Docker 守护进程、运行中容器与镜像空间占用",
		enName: "Docker Runtime Inspection",
		enDesc: "Check Docker daemon version, running containers, and image disk usage",
	},
	"builtin-ssh-harden": {
		zhName: "SSH 安全状态检查",
		zhDesc: "检查 sshd 配置（Root 登录、密码认证、授权公钥数量）",
		enName: "SSH Security Posture Check",
		enDesc: "Audit sshd effective settings (Root login, password auth, authorized key count)",
	},
	"builtin-time-sync": {
		zhName: "集群时间同步检查",
		zhDesc: "核查各节点 UTC/本地时间与 chrony/systemd-timesyncd 同步状态",
		enName: "Cluster Time Synchronization Check",
		enDesc: "Verify UTC/local time and chrony/systemd-timesyncd sync status across nodes",
	},
}

var zhCatalog = map[string]string{
	// General & Auth
	"api.not_found":              "API 接口不存在",
	"auth.missing_token":         "缺少认证令牌，请先登录",
	"auth.invalid_token":         "认证令牌无效、已过期或已被注销，请重新登录",
	"auth.csrf_blocked":          "安全校验未通过（CSRF 防护拦截），请刷新页面后重试",
	"auth.forbidden":             "权限不足，无法执行此操作",
	"auth.admin_only_user":       "仅管理员可创建用户",
	"auth.already_initialized":   "WebOps 已完成初始化，请直接登录",
	"auth.setup_credentials_len": "用户名长度至少 2 位",
	"auth.rate_limited":          "验证失败次数过多，请 5 分钟后再试",
	"auth.invalid_credentials":   "用户名或密码错误",
	"auth.user_not_found":        "用户不存在",
	"auth.old_password_wrong":    "原密码不正确",
	"auth.invalid_role":          "无效的角色，仅支持 admin、operator 或 viewer",
	"auth.password_too_short":    "密码长度至少需要 10 位",
	"auth.password_too_long":     "密码长度不能超过 72 字节",
	"auth.password_too_weak":     "密码必须包含大写字母、小写字母、数字、特殊字符中的至少 3 类",
	"auth.password_contains_user": "密码不能包含用户名",
	"auth.password_common_weak":  "密码过于常见，请更换更复杂的强密码",
	"auth.mfa_invalid_challenge": "双因素验证会话已过期或无效，请重新输入账号密码",
	"auth.mfa_invalid_code":      "动态验证码或恢复码错误，或该验证码已被使用",
	"auth.mfa_setup_expired":     "2FA 绑定会话已过期，请重新生成二维码",
	"auth.mfa_already_enabled":   "当前账号已开启双因素认证",
	"auth.mfa_not_enabled":       "当前账号尚未开启双因素认证",
	"auth.ticket_invalid_path":   "仅支持为 WebSocket 或文件下载接口签发一次性票据",
	"auth.passkey_rp_invalid":    "Passkey 需要通过 localhost 或域名（HTTPS）访问，不支持纯 IP 地址",
	"auth.passkey_challenge_exp": "Passkey 验证会话已过期或无效，请重试",
	"auth.passkey_verify_failed": "Passkey 加密校验失败，请重试",
	"auth.passkey_not_found":     "未找到对应的 Passkey 凭据",
	"auth.passkey_duplicate":     "该设备的 Passkey 已经注册过",
	"auth.passkey_only_required": "该账号已开启「仅支持 Passkey 登录」，请点击下方「使用 Passkey 登录」",
	"auth.passkey_only_need_one": "请先至少绑定 1 个 Passkey，再开启「仅支持 Passkey 登录」",
	"auth.passkey_delete_last":   "已开启「仅支持 Passkey 登录」，请先取消勾选或再绑定一台设备后再删除最后一个 Passkey",
	"setup.default_cluster_name": "默认集群",
	"setup.default_cluster_desc": "默认服务器分组",
	"setup.audit_summary":        "初始化 WebOps 控制节点",

	// Hosts & Inventory
	"host.not_found":              "主机不存在",
	"host.invalid_addr":           "主机地址无效",
	"host.addr_leading_dash":      "主机地址不能以 '-' 开头",
	"host.addr_invalid_char":      "主机地址包含非法字符",
	"host.invalid_username":       "SSH 用户名无效",
	"host.username_invalid_char":  "SSH 用户名包含非法字符",
	"host.invalid_port":           "SSH 端口必须在 1 到 65535 之间",
	"host.select_at_least_one":    "请至少选择一台目标主机",
	"host.no_valid_selected":      "未找到有效的目标主机",
	"host.batch_import_summary":   "导入 %d 台主机",
	"sshkey.not_found":            "SSH 密钥不存在",
	"sshkey.mesh_min_hosts":       "请至少选择 2 台主机配置集群互信",

	// Terminal, History & AI
	"terminal.empty_command":      "命令不能为空",
	"terminal.invalid_id":         "无效的记录 ID",
	"ai.invalid_base_url":         "AI 接口地址必须是有效的 http:// 或 https:// URL",

	// Files & Transfers
	"file.path_required":          "文件路径不能为空",
	"file.paths_required":         "请至少选择一个文件或目录",
	"file.remote_path_required":   "远程路径不能为空",
	"file.no_file_provided":       "请至少选择一个上传文件",
	"file.invalid_path":           "无效的文件路径",
	"transfer.not_found":          "传输任务不存在",
	"transfer.stopped":            "传输任务已停止",
	"transfer.paused":             "传输任务已暂停",
	"transfer.invalid_file_index": "无效的文件索引",
	"transfer.invalid_offset":     "无效的分片偏移量",
	"transfer.staging_incomplete": "服务端暂存文件不完整，请先继续上传剩余分片",
	"transfer.no_pending_hosts":   "没有待分发的目标主机",
	"transfer.no_resumable_hosts": "未找到可恢复的目标主机",
	"transfer.staging_expired":    "暂存文件已过期或不完整，请重新上传",
	"transfer.no_retry_hosts":     "没有需要重试的未完成主机",
	"transfer.min_one_file":       "请至少选择一个上传文件",

	// Playbooks & Tasks
	"playbook.cannot_delete":      "内置副本无法删除，或副本不存在",
	"task.not_found":              "任务不存在",
	"task.clear_summary":          "清空 %d 条执行记录",

	// Network & Firewall
	"firewall.snapshot_not_found": "防火墙版本快照不存在",
	"network.matrix_min_hosts":    "请至少选择 2 台主机进行连通性矩阵检测",
}

var enCatalog = map[string]string{
	// General & Auth
	"api.not_found":              "API endpoint not found",
	"auth.missing_token":         "Missing authorization token, please sign in",
	"auth.invalid_token":         "Invalid, expired, or revoked session token, please sign in again",
	"auth.csrf_blocked":          "Security check failed (CSRF protection); please reload and try again",
	"auth.forbidden":             "Insufficient permissions for this operation",
	"auth.admin_only_user":       "Only administrators can create users",
	"auth.already_initialized":   "WebOps is already initialized",
	"auth.setup_credentials_len": "Username must be at least 2 characters",
	"auth.rate_limited":          "Too many failed authentication attempts, please try again in 5 minutes",
	"auth.invalid_credentials":   "Invalid username or password",
	"auth.user_not_found":        "User not found",
	"auth.old_password_wrong":    "Current password is incorrect",
	"auth.invalid_role":          "Invalid role: must be admin, operator, or viewer",
	"auth.password_too_short":    "Password must be at least 10 characters long",
	"auth.password_too_long":     "Password must be at most 72 bytes long",
	"auth.password_too_weak":     "Password must include at least 3 of: uppercase, lowercase, digits, and symbols",
	"auth.password_contains_user": "Password must not contain the username",
	"auth.password_common_weak":  "Password is too common; please choose a stronger one",
	"auth.mfa_invalid_challenge": "2FA verification session expired or invalid, please sign in again",
	"auth.mfa_invalid_code":      "Invalid or already-used 2FA code or recovery code",
	"auth.mfa_setup_expired":     "2FA setup session expired, please generate a new QR code",
	"auth.mfa_already_enabled":   "Two-factor authentication is already enabled",
	"auth.mfa_not_enabled":       "Two-factor authentication is not enabled",
	"auth.ticket_invalid_path":   "One-time tickets are only issued for WebSocket or download endpoints",
	"auth.passkey_rp_invalid":    "Passkeys require localhost or a domain name over HTTPS (raw IP addresses are not supported by browsers)",
	"auth.passkey_challenge_exp": "Passkey verification session expired or invalid, please try again",
	"auth.passkey_verify_failed": "Passkey cryptographic verification failed, please try again",
	"auth.passkey_not_found":     "Passkey credential not found",
	"auth.passkey_duplicate":     "This Passkey is already registered",
	"auth.passkey_only_required": "This account enforces Passkey-only sign-in; password login is disabled",
	"auth.passkey_only_need_one": "Register at least one Passkey before enabling Passkey-only sign-in",
	"auth.passkey_delete_last":   "Cannot delete your last Passkey while Passkey-only sign-in is enabled; disable it or add another Passkey first",
	"setup.default_cluster_name": "Default Cluster",
	"setup.default_cluster_desc": "Default server group",
	"setup.audit_summary":        "Initialized WebOps control node",

	// Hosts & Inventory
	"host.not_found":              "Host not found",
	"host.invalid_addr":           "Invalid host address",
	"host.addr_leading_dash":      "Host address cannot start with '-'",
	"host.addr_invalid_char":      "Invalid character in host address",
	"host.invalid_username":       "Invalid SSH username",
	"host.username_invalid_char":  "Invalid character in SSH username",
	"host.invalid_port":           "SSH port must be between 1 and 65535",
	"host.select_at_least_one":    "Please select at least one target host",
	"host.no_valid_selected":      "No valid target hosts selected",
	"host.batch_import_summary":   "Imported %d hosts",
	"sshkey.not_found":            "SSH key not found",
	"sshkey.mesh_min_hosts":       "Please select at least 2 hosts for cluster mesh",

	// Terminal, History & AI
	"terminal.empty_command":      "Command cannot be empty",
	"terminal.invalid_id":         "Invalid history record ID",
	"ai.invalid_base_url":         "baseUrl must be a valid http:// or https:// URL",

	// Files & Transfers
	"file.path_required":          "Path is required",
	"file.paths_required":         "At least one path is required",
	"file.remote_path_required":   "Remote path is required",
	"file.no_file_provided":       "Please provide at least one file",
	"file.invalid_path":           "Invalid file path",
	"transfer.not_found":          "Transfer job not found",
	"transfer.stopped":            "Transfer job has been stopped",
	"transfer.paused":             "Transfer job is paused",
	"transfer.invalid_file_index": "Invalid fileIndex",
	"transfer.invalid_offset":     "Invalid chunk offset",
	"transfer.staging_incomplete": "Staged files are incomplete, continue uploading remaining chunks first",
	"transfer.no_pending_hosts":   "No pending target hosts to distribute",
	"transfer.no_resumable_hosts": "No resumable target hosts found",
	"transfer.staging_expired":    "Staged files expired or incomplete, please re-upload",
	"transfer.no_retry_hosts":     "No unfinished hosts to retry",
	"transfer.min_one_file":       "At least one file is required",

	// Playbooks & Tasks
	"playbook.cannot_delete":      "Cannot delete built-in or missing playbook",
	"task.not_found":              "Task not found",
	"task.clear_summary":          "Cleared %d task runs",

	// Network & Firewall
	"firewall.snapshot_not_found": "Firewall version snapshot not found",
	"network.matrix_min_hosts":    "Please select at least 2 hosts for connectivity matrix check",
}
