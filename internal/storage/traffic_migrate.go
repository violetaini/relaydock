package storage

import (
	"context"
	"fmt"
	"log"
	"strings"
)

func (r *TrafficRepository) migrate() error {
	if err := r.migrateCoreTrafficAndUsers(); err != nil {
		return err
	}
	if err := r.migrateInvitesSubscriptionsNodes(); err != nil {
		return err
	}
	if err := r.migrateSettingsAndExternal(); err != nil {
		return err
	}
	if err := r.migrateRulesAndOverrides(); err != nil {
		return err
	}
	if err := r.migrateSystemAndRemoteServers(); err != nil {
		return err
	}
	if err := r.migrateBatchAndTrafficSnapshots(); err != nil {
		return err
	}
	if err := r.migrateTemplatesProvidersCertificates(); err != nil {
		return err
	}
	if err := r.migrateSubaccountsAndSnapshots(); err != nil {
		return err
	}
	return r.migrateIntradayTraffic()
}

func (r *TrafficRepository) migrateCoreTrafficAndUsers() error {
	const trafficSchema = `
CREATE TABLE IF NOT EXISTS traffic_records (
    date TEXT PRIMARY KEY,
    total_limit INTEGER NOT NULL,
    total_used INTEGER NOT NULL,
    total_remaining INTEGER NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
`

	if _, err := r.db.Exec(trafficSchema); err != nil {
		return fmt.Errorf("migrate traffic_records: %w", err)
	}

	// 节点测速结果。source: master_local(主控本机) / 预留 home_tester。
	const speedTestResultsSchema = `
CREATE TABLE IF NOT EXISTS speed_test_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    node_id INTEGER NOT NULL,
    node_name TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL DEFAULT 'master_local',
    down_mbps REAL NOT NULL DEFAULT 0,
    latency_ms INTEGER NOT NULL DEFAULT -1,
    test_bytes INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'ok',
    error TEXT NOT NULL DEFAULT '',
    tested_by TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_speed_test_node ON speed_test_results(node_id);
`
	if _, err := r.db.Exec(speedTestResultsSchema); err != nil {
		return fmt.Errorf("migrate speed_test_results: %w", err)
	}
	// 出口 IP 列(老库幂等加列):测速时经代理回显的对端 IP,用于核对出站链路是否符合预期。
	if err := r.ensureTableColumn("speed_test_results", "egress_ip", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return fmt.Errorf("migrate speed_test_results.egress_ip: %w", err)
	}

	// 家用测速端:反向 WS 连入主控,凭 token_hash 认证。
	const speedTestersSchema = `
CREATE TABLE IF NOT EXISTS speed_testers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL DEFAULT '',
    token_hash TEXT NOT NULL UNIQUE,
    created_by TEXT NOT NULL DEFAULT '',
    last_seen TIMESTAMP,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
`
	if _, err := r.db.Exec(speedTestersSchema); err != nil {
		return fmt.Errorf("migrate speed_testers: %w", err)
	}

	// 服务器线路测速与节点代理测速语义不同，独立存储，避免 node_id=0 污染节点最新结果。
	const lineSpeedTestResultsSchema = `
CREATE TABLE IF NOT EXISTS line_speedtest_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target_kind TEXT NOT NULL CHECK (target_kind IN ('master', 'remote')),
    server_id INTEGER NOT NULL DEFAULT 0,
    server_name TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'running' CHECK (status IN ('running', 'ok', 'failed')),
    error TEXT NOT NULL DEFAULT '',
    ping_ms REAL NOT NULL DEFAULT 0,
    download_mbps REAL NOT NULL DEFAULT 0,
    upload_mbps REAL NOT NULL DEFAULT 0,
    jitter_ms REAL,
    packet_loss_percent REAL,
    isp TEXT NOT NULL DEFAULT '',
    egress_ip TEXT NOT NULL DEFAULT '',
    test_server TEXT NOT NULL DEFAULT '',
    server_location TEXT NOT NULL DEFAULT '',
    implementation TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    completed_at TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_line_speedtest_target
    ON line_speedtest_results(target_kind, server_id, id DESC);
`
	if _, err := r.db.Exec(lineSpeedTestResultsSchema); err != nil {
		return fmt.Errorf("migrate line_speedtest_results: %w", err)
	}
	// 异步任务无法跨主控进程恢复。启动时把遗留 running 明确收口，避免前端永久轮询。
	if _, err := r.db.Exec(`UPDATE line_speedtest_results
		SET status = 'failed', error = '主控重启，测速任务未完成', completed_at = CURRENT_TIMESTAMP
		WHERE status = 'running'`); err != nil {
		return fmt.Errorf("recover stale line speedtest jobs: %w", err)
	}

	const userTrafficRecordsSchema = `
CREATE TABLE IF NOT EXISTS user_traffic_records (
    username TEXT NOT NULL,
    date TEXT NOT NULL,
    total_limit INTEGER NOT NULL,
    total_used INTEGER NOT NULL,
    total_remaining INTEGER NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (username, date)
);
`
	if _, err := r.db.Exec(userTrafficRecordsSchema); err != nil {
		return fmt.Errorf("migrate user_traffic_records: %w", err)
	}
	if _, err := r.db.Exec(`CREATE TABLE IF NOT EXISTS user_billed_traffic_daily (
		date TEXT PRIMARY KEY,
		billed_bytes INTEGER NOT NULL
	)`); err != nil {
		return fmt.Errorf("migrate user_billed_traffic_daily: %w", err)
	}

	const userTokenSchema = `
CREATE TABLE IF NOT EXISTS user_tokens (
    username TEXT PRIMARY KEY,
    token TEXT NOT NULL,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
`

	if _, err := r.db.Exec(userTokenSchema); err != nil {
		return fmt.Errorf("migrate user_tokens: %w", err)
	}

	// 每用户 API 令牌(供 MCP / 程序化访问)。与订阅 token、全局 api_token 隔离;
	// 库里只存 token 的 sha256(token_hash),明文仅创建时返回一次。鉴权时按 hash 解析出 username,
	// 权限完全等同该用户登录态(普通用户令牌调 admin 接口会被 RequireAdmin 拦截)。
	const userAPITokenSchema = `
CREATE TABLE IF NOT EXISTS user_api_tokens (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    username     TEXT NOT NULL,
    name         TEXT NOT NULL DEFAULT '',
    token_hash   TEXT NOT NULL UNIQUE,
    created_at   TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_used_at TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_user_api_tokens_username ON user_api_tokens(username);
`
	if _, err := r.db.Exec(userAPITokenSchema); err != nil {
		return fmt.Errorf("migrate user_api_tokens: %w", err)
	}

	// 如果 user_short_code 列不存在，则将其添加到 user_tokens 表中（3 字符代码）
	if err := r.ensureUserTokenColumn("user_short_code", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}

	// 为user_short_code创建唯一索引（仅适用于非空值）
	if _, err := r.db.Exec(`CREATE UNIQUE INDEX IF NOT EXISTS idx_user_tokens_user_short_code ON user_tokens(user_short_code) WHERE user_short_code != '';`); err != nil {
		return fmt.Errorf("create user_short_code index: %w", err)
	}

	// 为没有用户短代码的现有用户生成用户短代码
	if err := r.generateMissingUserShortCodes(); err != nil {
		return fmt.Errorf("generate missing user short codes: %w", err)
	}

	const sessionSchema = `
CREATE TABLE IF NOT EXISTS sessions (
    token TEXT PRIMARY KEY,
    username TEXT NOT NULL,
    expires_at TIMESTAMP NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    auth_epoch INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS idx_sessions_username ON sessions(username);
CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions(expires_at);
`

	if _, err := r.db.Exec(sessionSchema); err != nil {
		return fmt.Errorf("migrate sessions: %w", err)
	}
	if err := r.ensureTableColumn("sessions", "auth_epoch", "INTEGER NOT NULL DEFAULT 1"); err != nil {
		return fmt.Errorf("migrate sessions.auth_epoch: %w", err)
	}
	// Sessions created before credential/session revocation was made atomic may
	// survive a password change. Epoch 1 is also the column default so a brief
	// rollback to an older binary cannot mint sessions that a later upgrade trusts.
	if _, err := r.db.Exec(`DELETE FROM sessions WHERE auth_epoch < ?`, currentAuthSessionEpoch); err != nil {
		return fmt.Errorf("revoke legacy sessions: %w", err)
	}

	const userSchema = `
CREATE TABLE IF NOT EXISTS users (
    username TEXT PRIMARY KEY,
    password_hash TEXT NOT NULL,
    email TEXT,
    nickname TEXT,
    avatar_url TEXT,
    role TEXT NOT NULL DEFAULT 'user',
    is_active INTEGER NOT NULL DEFAULT 1,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
`

	if _, err := r.db.Exec(userSchema); err != nil {
		return fmt.Errorf("migrate users: %w", err)
	}

	if err := r.ensureUserColumn("email", "TEXT"); err != nil {
		return err
	}

	// users.email 反查索引 — ResolveUsernameByEmail 在 collector 每个 tick 对每个 email 都查一次,
	// 用户量上百时全表扫累积可观。email 字段允许 NULL,索引会忽略 NULL 行,体积小。
	if _, err := r.db.Exec(`CREATE INDEX IF NOT EXISTS idx_users_email ON users(email)`); err != nil {
		return fmt.Errorf("create idx_users_email: %w", err)
	}

	if err := r.ensureUserColumn("nickname", "TEXT"); err != nil {
		return err
	}

	if err := r.ensureUserColumn("avatar_url", "TEXT"); err != nil {
		return err
	}

	if err := r.syncNicknames(); err != nil {
		return err
	}

	if err := r.ensureUserColumn("role", "TEXT NOT NULL DEFAULT 'user'"); err != nil {
		return err
	}

	if err := r.ensureUserColumn("is_active", "INTEGER NOT NULL DEFAULT 1"); err != nil {
		return err
	}

	if err := r.ensureUserColumn("remark", "TEXT"); err != nil {
		return err
	}
	if err := r.ensureUserColumn("is_over_limit", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureUserColumn("over_limit_revoke_pending", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureUserColumn("totp_secret", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	if err := r.ensureUserColumn("totp_enabled", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureUserColumn("recovery_codes", "TEXT NOT NULL DEFAULT '[]'"); err != nil {
		return err
	}

	// 给历史遗留、从未登录的用户补建 user_tokens(含 user_short_code),否则用户管理看不到订阅链接。
	// 必须在 users 与 user_tokens 表都建好后跑;新用户由 CreateUser 即时补齐。
	if err := r.ensureAllUsersHaveTokens(); err != nil {
		return fmt.Errorf("ensure all users have tokens: %w", err)
	}

	// === Telegram bot 相关 ===
	// users 加 3 列:tg_id / tg_handle / 绑定时间。tg_id 用 INTEGER 是因为 TG userId 是 int64,
	// 部分唯一索引(WHERE telegram_id IS NOT NULL)允许多用户都 NULL,但已绑必须唯一。
	if err := r.ensureUserColumn("telegram_id", "INTEGER"); err != nil {
		return err
	}
	if err := r.ensureUserColumn("telegram_username", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	if err := r.ensureUserColumn("telegram_bound_at", "TIMESTAMP"); err != nil {
		return err
	}
	// 用户自助通知开关(/notify on):默认关,开启后 bot 每日推流量 + 临期到期提醒。
	if err := r.ensureUserColumn("tg_notify_enabled", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	// 每月按 reset_day 自动重置流量周期 — 用 last_reset_at 防止 enforcer 同一天反复触发 reset
	if err := r.ensureUserColumn("last_reset_at", "TIMESTAMP"); err != nil {
		return err
	}
	if _, err := r.db.Exec(`CREATE UNIQUE INDEX IF NOT EXISTS idx_users_telegram_id ON users(telegram_id) WHERE telegram_id IS NOT NULL;`); err != nil {
		return fmt.Errorf("create telegram_id index: %w", err)
	}
	return nil
}

func (r *TrafficRepository) migrateInvitesSubscriptionsNodes() error {
	// invite_codes:邀请码主表。kind=new 创建新账号,kind=bind 绑定到已有账号。
	// 设计要点:revoked + used_count < max_uses + expires_at(若设)未到 三者都满足才算"可用"。
	// package_id 仅 kind=new 时有用;kind=bind 必须填 bind_username,锁定到一个具体账号。
	const inviteCodeSchema = `
CREATE TABLE IF NOT EXISTS invite_codes (
    code           TEXT PRIMARY KEY,
    kind           TEXT NOT NULL CHECK (kind IN ('new', 'bind')),
    bind_username  TEXT NOT NULL DEFAULT '',
    created_by     TEXT NOT NULL,
    package_id     INTEGER,
    max_uses       INTEGER NOT NULL DEFAULT 1,
    used_count     INTEGER NOT NULL DEFAULT 0,
    expires_at     TIMESTAMP,
    revoked        INTEGER NOT NULL DEFAULT 0,
    remark         TEXT NOT NULL DEFAULT '',
    created_at     TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    duration_months INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_invite_codes_created_by ON invite_codes(created_by);
CREATE INDEX IF NOT EXISTS idx_invite_codes_kind ON invite_codes(kind);
`
	if _, err := r.db.Exec(inviteCodeSchema); err != nil {
		return fmt.Errorf("migrate invite_codes: %w", err)
	}
	// 老库补列(已存在则忽略错误):kind=new 注册时账号有效期 = now + N 月。
	_, _ = r.db.Exec("ALTER TABLE invite_codes ADD COLUMN duration_months INTEGER NOT NULL DEFAULT 0")
	if err := r.ensureTableColumn("invite_codes", "purpose", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	if err := r.ensureTableColumn("invite_codes", "allow_package_change", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}

	// invite_code_uses:邀请码使用记录(单次邀请码 max_uses=1 时唯一,但多次邀请码允许多行)。
	// 主键 (code, username) 防止同一用户重复消耗同一码。
	const inviteCodeUsesSchema = `
CREATE TABLE IF NOT EXISTS invite_code_uses (
    code       TEXT NOT NULL,
    username   TEXT NOT NULL,
    tg_id      INTEGER,
    used_at    TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (code, username)
);
CREATE INDEX IF NOT EXISTS idx_invite_code_uses_username ON invite_code_uses(username);
`
	if _, err := r.db.Exec(inviteCodeUsesSchema); err != nil {
		return fmt.Errorf("migrate invite_code_uses: %w", err)
	}
	if _, err := r.db.Exec(tgInviteAttemptsSchema); err != nil {
		return fmt.Errorf("migrate TG invite attempts: %w", err)
	}

	// tg_audit:所有 TG 操作审计(注册/绑定/解绑/admin 命令)。
	// 用于排查"TG 账号被盗后接管"事件;默认 90 天 retention(扫描任务可后续加)。
	const tgAuditSchema = `
CREATE TABLE IF NOT EXISTS tg_audit (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    tg_id     INTEGER,
    username  TEXT NOT NULL DEFAULT '',
    action    TEXT NOT NULL,
    detail    TEXT NOT NULL DEFAULT '',
    at        TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_tg_audit_tg_id ON tg_audit(tg_id);
CREATE INDEX IF NOT EXISTS idx_tg_audit_username ON tg_audit(username);
CREATE INDEX IF NOT EXISTS idx_tg_audit_at ON tg_audit(at);
`
	if _, err := r.db.Exec(tgAuditSchema); err != nil {
		return fmt.Errorf("migrate tg_audit: %w", err)
	}

	if err := migrateOAuthIdentities(r.db); err != nil {
		return fmt.Errorf("migrate user_oauth_identities: %w", err)
	}

	const historySchema = `
CREATE TABLE IF NOT EXISTS rule_versions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    filename TEXT NOT NULL,
    version INTEGER NOT NULL,
    content TEXT NOT NULL,
    created_by TEXT NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(filename, version)
);
`

	if _, err := r.db.Exec(historySchema); err != nil {
		return fmt.Errorf("migrate rule_versions: %w", err)
	}

	const subscriptionSchema = `
CREATE TABLE IF NOT EXISTS subscription_links (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    type TEXT NOT NULL DEFAULT '',
    description TEXT,
    rule_filename TEXT NOT NULL,
    buttons TEXT NOT NULL DEFAULT '[]',
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(name)
);
`

	if _, err := r.db.Exec(subscriptionSchema); err != nil {
		return fmt.Errorf("migrate subscription_links: %w", err)
	}

	// 如果不存在，则将short_url列添加到subscription_links表中
	if err := r.ensureSubscriptionLinkColumn("short_url", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}

	// 为short_url创建唯一索引（仅适用于非空值）
	if _, err := r.db.Exec(`CREATE UNIQUE INDEX IF NOT EXISTS idx_subscription_links_short_url ON subscription_links(short_url) WHERE short_url != '';`); err != nil {
		return fmt.Errorf("create short_url index: %w", err)
	}

	const nodesSchema = `
CREATE TABLE IF NOT EXISTS nodes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL,
    raw_url TEXT NOT NULL,
    node_name TEXT NOT NULL,
    protocol TEXT NOT NULL,
    parsed_config TEXT NOT NULL,
    clash_config TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    tag TEXT NOT NULL DEFAULT '手动输入',
    tags TEXT NOT NULL DEFAULT '[]',
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_nodes_username ON nodes(username);
CREATE INDEX IF NOT EXISTS idx_nodes_protocol ON nodes(protocol);
CREATE INDEX IF NOT EXISTS idx_nodes_enabled ON nodes(enabled);
`

	if _, err := r.db.Exec(nodesSchema); err != nil {
		return fmt.Errorf("migrate nodes: %w", err)
	}

	// 如果现有节点表不存在，则将标签列添加到现有节点表中
	if err := r.ensureNodeColumn("tag", "TEXT NOT NULL DEFAULT '手动输入'"); err != nil {
		return err
	}

	// 多标签支持 — 兼容旧版架构:tag 是单标签兼容入口,tags 是 JSON 数组多标签。
	// 启动时一次性把已有 tag 同步进 tags(幂等):tags 为空 '[]' 且 tag 非空时,把 tag 包成单元素 JSON 数组。
	// 注意 SQL 字符串拼接里反斜杠转义:REPLACE 把 tag 内部的 " 转成 \" ,防止 JSON 解析失败。
	if err := r.ensureNodeColumn("tags", "TEXT NOT NULL DEFAULT '[]'"); err != nil {
		return err
	}
	_, _ = r.db.Exec(`UPDATE nodes SET tags = '["' || REPLACE(tag, '"', '\"') || '"]'
                      WHERE (tags = '[]' OR tags = '') AND tag != '' AND tag IS NOT NULL`)

	// 如果不存在，则将original_server列添加到现有节点表中
	if err := r.ensureNodeColumn("original_server", "TEXT"); err != nil {
		return err
	}

	// IP 解析功能专用列：记录解析为 IP 前的原始域名（与 original_server 区分，后者是服务器名/路由键）
	if err := r.ensureNodeColumn("original_domain", "TEXT"); err != nil {
		return err
	}

	// 如果 inbound_tag 列不存在，则将其添加到现有节点表中
	if err := r.ensureNodeColumn("inbound_tag", "TEXT"); err != nil {
		return err
	}
	if err := r.ensureNodeColumn("inbound_mutation_id", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	if err := r.ensureNodeColumn("chain_proxy_node_id", "INTEGER"); err != nil {
		return err
	}

	// 路由出站(routed node)字段:把一条 routing rule + 一个 outbound 当作虚拟节点
	// 挂在物理父节点下,被套餐绑定后自动给用户开子账号并加入 rule.user 数组。
	// node_type = 'physical' (默认) | 'routed' | 'forwarded'
	if err := r.ensureNodeColumn("node_type", "TEXT NOT NULL DEFAULT 'physical'"); err != nil {
		return err
	}
	if err := r.ensureNodeColumn("parent_node_id", "INTEGER"); err != nil {
		return err
	}
	if err := r.ensureNodeColumn("routed_outbound_tag", "TEXT"); err != nil {
		return err
	}
	if err := r.ensureNodeColumn("routed_outbound_json", "TEXT"); err != nil {
		return err
	}
	if err := r.ensureNodeColumn("routed_rule_marktag", "TEXT"); err != nil {
		return err
	}
	if err := r.ensureNodeColumn("routed_admin_email", "TEXT"); err != nil {
		return err
	}
	if err := r.ensureNodeColumn("routed_admin_credential", "TEXT"); err != nil {
		return err
	}
	// routed_owner: 'shared' (默认, 管理员创建, 进入套餐池) | 'user' (普通用户私有路由出站)
	if err := r.ensureNodeColumn("routed_owner", "TEXT NOT NULL DEFAULT 'shared'"); err != nil {
		return err
	}

	// 中转(relay):节点配置中转后,clash server/port 指向中转地址,这两列记原服务器地址/端口,
	// 用于列表展示「原服务器」+ 取消中转时还原。relay_orig_server 非空 ⟺ 该节点已配置中转。
	if err := r.ensureNodeColumn("relay_orig_server", "TEXT"); err != nil {
		return err
	}
	if err := r.ensureNodeColumn("relay_orig_port", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureNodeColumn("outbound_policy_json", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}

	const nodeSecretsSchema = `
CREATE TABLE IF NOT EXISTS node_secrets (
    node_id INTEGER PRIMARY KEY,
    kind TEXT NOT NULL,
    ciphertext TEXT NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TRIGGER IF NOT EXISTS trg_nodes_delete_secret
AFTER DELETE ON nodes
BEGIN
    DELETE FROM node_secrets WHERE node_id = OLD.id;
END;
`
	if _, err := r.db.Exec(nodeSecretsSchema); err != nil {
		return fmt.Errorf("migrate node secrets: %w", err)
	}

	// 确保列存在后创建标签索引
	if _, err := r.db.Exec(`CREATE INDEX IF NOT EXISTS idx_nodes_tag ON nodes(tag);`); err != nil {
		return fmt.Errorf("create tag index: %w", err)
	}
	if _, err := r.db.Exec(`CREATE INDEX IF NOT EXISTS idx_nodes_type ON nodes(node_type);`); err != nil {
		return fmt.Errorf("create node_type index: %w", err)
	}
	if _, err := r.db.Exec(`CREATE INDEX IF NOT EXISTS idx_nodes_parent ON nodes(parent_node_id);`); err != nil {
		return fmt.Errorf("create parent_node_id index: %w", err)
	}

	const subscribeFilesSchema = `
CREATE TABLE IF NOT EXISTS subscribe_files (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    description TEXT,
    url TEXT NOT NULL,
    type TEXT NOT NULL CHECK (type IN ('create','import','upload','package')),
    filename TEXT NOT NULL,
    expire_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(name)
);
CREATE INDEX IF NOT EXISTS idx_subscribe_files_type ON subscribe_files(type);
`

	if _, err := r.db.Exec(subscribeFilesSchema); err != nil {
		return fmt.Errorf("migrate subscribe_files: %w", err)
	}
	if err := r.ensureUniqueSubscribeFilenames(); err != nil {
		return err
	}

	// 用户-订阅关联表（多对多关系）
	// 关联到 subscribe_files 表
	const userSubscriptionsSchema = `
CREATE TABLE IF NOT EXISTS user_subscriptions (
    username TEXT NOT NULL,
    subscription_id INTEGER NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (username, subscription_id),
    FOREIGN KEY(username) REFERENCES users(username) ON DELETE CASCADE,
    FOREIGN KEY(subscription_id) REFERENCES subscribe_files(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_user_subscriptions_username ON user_subscriptions(username);
CREATE INDEX IF NOT EXISTS idx_user_subscriptions_subscription_id ON user_subscriptions(subscription_id);
`

	if _, err := r.db.Exec(userSubscriptionsSchema); err != nil {
		return fmt.Errorf("migrate user_subscriptions: %w", err)
	}
	if err := r.ensureTableColumn("user_subscriptions", "source_type", "TEXT NOT NULL DEFAULT 'manual'"); err != nil {
		return fmt.Errorf("migrate user_subscriptions.source_type: %w", err)
	}
	if err := r.ensureTableColumn("user_subscriptions", "source_package_id", "INTEGER DEFAULT NULL"); err != nil {
		return fmt.Errorf("migrate user_subscriptions.source_package_id: %w", err)
	}
	return nil
}

func (r *TrafficRepository) migrateSettingsAndExternal() error {
	const userSettingsSchema = `
CREATE TABLE IF NOT EXISTS user_settings (
    username TEXT PRIMARY KEY,
    force_sync_external INTEGER NOT NULL DEFAULT 0,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(username) REFERENCES users(username) ON DELETE CASCADE
);
`

	if _, err := r.db.Exec(userSettingsSchema); err != nil {
		return fmt.Errorf("migrate user_settings: %w", err)
	}

	// 如果不存在，则将 match_rule 列添加到 user_settings 表中
	if err := r.ensureUserSettingsColumn("match_rule", "TEXT NOT NULL DEFAULT 'node_name'"); err != nil {
		return err
	}

	// 如果 user_settings 表不存在，则将其添加到 user_settings 表中
	if err := r.ensureUserSettingsColumn("cache_expire_minutes", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}

	// 如果不存在，则将sync_traffic列添加到user_settings表中
	if err := r.ensureUserSettingsColumn("sync_traffic", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}

	// 如果不存在，则将sync_scope列添加到user_settings表中
	if err := r.ensureUserSettingsColumn("sync_scope", "TEXT NOT NULL DEFAULT 'saved_only'"); err != nil {
		return err
	}

	// 如果不存在，则将 keep_node_name 列添加到 user_settings 表中
	if err := r.ensureUserSettingsColumn("keep_node_name", "INTEGER NOT NULL DEFAULT 1"); err != nil {
		return err
	}

	const externalSubscriptionsSchema = `
CREATE TABLE IF NOT EXISTS external_subscriptions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL,
    name TEXT NOT NULL,
    url TEXT NOT NULL,
    node_count INTEGER NOT NULL DEFAULT 0,
    last_sync_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(username) REFERENCES users(username) ON DELETE CASCADE,
    UNIQUE(username, url)
);
CREATE INDEX IF NOT EXISTS idx_external_subscriptions_username ON external_subscriptions(username);
CREATE INDEX IF NOT EXISTS idx_external_subscriptions_url ON external_subscriptions(url);
`

	if _, err := r.db.Exec(externalSubscriptionsSchema); err != nil {
		return fmt.Errorf("migrate external_subscriptions: %w", err)
	}

	// 将流量字段添加到 external_subscriptions 表
	if err := r.ensureExternalSubscriptionColumn("upload", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureExternalSubscriptionColumn("download", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureExternalSubscriptionColumn("total", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureExternalSubscriptionColumn("expire", "TIMESTAMP"); err != nil {
		return err
	}
	if err := r.ensureExternalSubscriptionColumn("user_agent", "TEXT NOT NULL DEFAULT 'clash-meta/2.4.0'"); err != nil {
		return err
	}
	if err := r.ensureExternalSubscriptionColumn("traffic_mode", "TEXT NOT NULL DEFAULT 'both'"); err != nil {
		return err
	}

	// 将 custom_rules_enabled 添加到 user_settings 表
	if err := r.ensureUserSettingsColumn("custom_rules_enabled", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}

	// 将enable_short_link添加到user_settings表
	if err := r.ensureUserSettingsColumn("enable_short_link", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}

	// 将 use_new_template_system 添加到 user_settings 表（默认 true）
	if err := r.ensureUserSettingsColumn("use_new_template_system", "INTEGER NOT NULL DEFAULT 1"); err != nil {
		return err
	}

	// 将enable_proxy_provider添加到user_settings表中
	if err := r.ensureUserSettingsColumn("enable_proxy_provider", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}

	// 将node_name_filter添加到user_settings表（正则表达式过滤节点名称）
	if err := r.ensureUserSettingsColumn("node_name_filter", "TEXT NOT NULL DEFAULT '剩余|流量|到期|订阅|时间|重置'"); err != nil {
		return err
	}

	// 将node_order添加到user_settings表（用于显示顺序的节点ID的JSON数组）
	if err := r.ensureUserSettingsColumn("node_order", "TEXT NOT NULL DEFAULT '[]'"); err != nil {
		return err
	}

	// 同步外部订阅时拼接订阅元信息(剩余流量/天数)到节点名。
	if err := r.ensureUserSettingsColumn("append_sub_info", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}

	// 将调试日志记录字段添加到 user_settings 表
	if err := r.ensureUserSettingsColumn("debug_enabled", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureUserSettingsColumn("debug_log_path", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	if err := r.ensureUserSettingsColumn("debug_started_at", "TIMESTAMP"); err != nil {
		return err
	}

	// 将 file_short_code 列添加到 subscribe_files 表（3 字符代码）
	if err := r.ensureSubscribeFileColumn("file_short_code", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}

	// 将 expire_at 列添加到 subscribe_files 表
	if err := r.ensureSubscribeFileColumn("expire_at", "TIMESTAMP"); err != nil {
		return err
	}

	// 在 subscribe_files 中为 file_short_code 创建唯一索引（仅适用于非空值）
	if _, err := r.db.Exec(`CREATE UNIQUE INDEX IF NOT EXISTS idx_subscribe_files_file_short_code ON subscribe_files(file_short_code) WHERE file_short_code != '';`); err != nil {
		return fmt.Errorf("create subscribe_files file_short_code index: %w", err)
	}

	// 为没有的现有 subscribe_files 生成文件短代码
	if err := r.generateMissingFileShortCodes(); err != nil {
		return fmt.Errorf("generate missing file short codes: %w", err)
	}

	// 自定义短码支持
	if err := r.ensureSubscribeFileColumn("custom_short_code", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	if _, err := r.db.Exec(`CREATE UNIQUE INDEX IF NOT EXISTS idx_subscribe_files_custom_short_code ON subscribe_files(custom_short_code) WHERE custom_short_code != '';`); err != nil {
		return fmt.Errorf("create subscribe_files custom_short_code index: %w", err)
	}
	if err := r.ensureUserTokenColumn("custom_user_short_code", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	if _, err := r.db.Exec(`CREATE UNIQUE INDEX IF NOT EXISTS idx_user_tokens_custom_user_short_code ON user_tokens(custom_user_short_code) WHERE custom_user_short_code != '';`); err != nil {
		return fmt.Errorf("create custom_user_short_code index: %w", err)
	}

	// 为全局设置创建system_config表
	const systemConfigSchema = `
CREATE TABLE IF NOT EXISTS system_config (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    proxy_groups_source_url TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
`
	if _, err := r.db.Exec(systemConfigSchema); err != nil {
		return fmt.Errorf("migrate system_config: %w", err)
	}

	// 确保 system_config 恰好只有一行（单例模式）
	const ensureSystemConfigRow = `
INSERT INTO system_config (id, proxy_groups_source_url)
SELECT 1, ''
WHERE NOT EXISTS (SELECT 1 FROM system_config WHERE id = 1);
`
	if _, err := r.db.Exec(ensureSystemConfigRow); err != nil {
		return fmt.Errorf("seed system_config: %w", err)
	}

	// 将 client_compatibility_mode 列添加到 system_config 表
	if err := r.ensureSystemConfigColumn("client_compatibility_mode", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}

	if err := r.ensureSystemConfigColumn("enable_short_link", "INTEGER NOT NULL DEFAULT 1"); err != nil {
		return err
	}

	if err := r.ensureSystemConfigColumn("speed_collect_interval", "INTEGER NOT NULL DEFAULT 3"); err != nil {
		return err
	}
	if err := r.ensureSystemConfigColumn("traffic_collect_interval", "INTEGER NOT NULL DEFAULT 60"); err != nil {
		return err
	}
	if err := r.ensureSystemConfigColumn("traffic_check_interval", "INTEGER NOT NULL DEFAULT 120"); err != nil {
		return err
	}
	if err := r.ensureSystemConfigColumn("heartbeat_interval", "INTEGER NOT NULL DEFAULT 30"); err != nil {
		return err
	}
	if err := r.ensureSystemConfigColumn("agent_log_enabled", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}

	if err := r.ensureSystemConfigColumn("notify_enabled", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureSystemConfigColumn("telegram_bot_token", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	if err := r.ensureSystemConfigColumn("telegram_chat_id", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	if err := r.ensureSystemConfigColumn("notify_login", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureSystemConfigColumn("notify_subscribe_fetch", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureSystemConfigColumn("notify_daily_traffic", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureSystemConfigColumn("notify_server_offline", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureSystemConfigColumn("notify_server_online", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureSystemConfigColumn("notify_traffic_threshold", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureSystemConfigColumn("notify_daily_traffic_time", "TEXT NOT NULL DEFAULT '08:00'"); err != nil {
		return err
	}
	if err := r.ensureSystemConfigColumn("notify_traffic_threshold_percent", "INTEGER NOT NULL DEFAULT 80"); err != nil {
		return err
	}

	// Phase 2: 9 个新通知开关 + 2 个数值参数(默认全 false / 默认值)
	if err := r.ensureSystemConfigColumn("notify_traffic_threshold_80", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureSystemConfigColumn("notify_over_limit", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureSystemConfigColumn("notify_package_expiring", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureSystemConfigColumn("notify_package_expiring_days", "INTEGER NOT NULL DEFAULT 3"); err != nil {
		return err
	}
	if err := r.ensureSystemConfigColumn("notify_package_expired", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureSystemConfigColumn("notify_user_registered", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureSystemConfigColumn("notify_telegram_bound", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureSystemConfigColumn("notify_cert_result", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureSystemConfigColumn("notify_agent_long_offline", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureSystemConfigColumn("notify_agent_long_offline_minutes", "INTEGER NOT NULL DEFAULT 30"); err != nil {
		return err
	}
	if err := r.ensureSystemConfigColumn("notify_device_limit_exceeded", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	return nil
}

func (r *TrafficRepository) migrateRulesAndOverrides() error {
	const customRulesSchema = `
CREATE TABLE IF NOT EXISTS custom_rules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    type TEXT NOT NULL CHECK (type IN ('dns','rules','rule-providers')),
    mode TEXT NOT NULL CHECK (mode IN ('replace','prepend','append')),
    content TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(name, type)
);
CREATE INDEX IF NOT EXISTS idx_custom_rules_type ON custom_rules(type);
CREATE INDEX IF NOT EXISTS idx_custom_rules_enabled ON custom_rules(enabled);
`

	if _, err := r.db.Exec(customRulesSchema); err != nil {
		return fmt.Errorf("migrate custom_rules: %w", err)
	}

	// 迁移现有的 custom_rules 表以支持"追加"模式
	if err := r.migrateCustomRulesAppendMode(); err != nil {
		return fmt.Errorf("migrate custom_rules append mode: %w", err)
	}

	// 将 auto_sync_custom_rules 列添加到 subscribe_files 表
	if err := r.ensureSubscribeFileColumn("auto_sync_custom_rules", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureSubscribeFileColumn("template_filename", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	if err := r.ensureSubscribeFileColumn("selected_custom_rule_ids", "TEXT NOT NULL DEFAULT '[]'"); err != nil {
		return err
	}
	if err := r.ensureSubscribeFileColumn("selected_override_script_ids", "TEXT NOT NULL DEFAULT '[]'"); err != nil {
		return err
	}
	if err := r.ensureSubscribeFileColumn("selected_tags", "TEXT NOT NULL DEFAULT '[]'"); err != nil {
		return err
	}
	// 节点选择(取代 selected_tags 的精确粒度;非空 → 按 ID 过滤;空 → 回退 selected_tags 兼容老数据)
	if err := r.ensureSubscribeFileColumn("selected_node_ids", "TEXT NOT NULL DEFAULT '[]'"); err != nil {
		return err
	}
	if err := r.ensureSubscribeFileColumn("stats_server_ids", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	if err := r.ensureSubscribeFileColumn("traffic_limit", "REAL"); err != nil {
		return err
	}
	if err := r.ensureSubscribeFileColumn("sort_order", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureSubscribeFileColumn("raw_output", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureSubscribeFileColumn("created_by", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	if err := r.ensureSubscribeFileColumn("auto_update_interval", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureSubscribeFileColumn("last_sync_at", "DATETIME"); err != nil {
		return err
	}

	if err := r.ensureSubscribeFileColumn("generation_config", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	if _, err := r.db.Exec(`CREATE TABLE IF NOT EXISTS subscription_node_health (
 owner TEXT NOT NULL, fingerprint TEXT NOT NULL, failures INTEGER NOT NULL DEFAULT 0,
 checked_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP, latency REAL NOT NULL DEFAULT 0,
 PRIMARY KEY(owner,fingerprint))`); err != nil {
		return err
	}

	// 老 schema 的 subscribe_files.type CHECK 只允许 ('create','import','upload')，
	// 但代码层（subscribe_files.go SubscribeTypePackage）已经在写 'package'，导致 PackageAssign
	// 的 autoGenerateSubscription 写入失败。这里 idempotent rebuild 加上 'package'。
	if err := r.ensureSubscribeFileTypeAllowsPackage(); err != nil {
		return fmt.Errorf("migrate subscribe_files type CHECK: %w", err)
	}

	// 用户权限功能:custom_rules 加 created_by 列(custom_rules 表已在前面创建)。
	// templates 的 created_by 迁移下移到 templates 建表之后(见下方),否则全新库会因表未建而报错。
	// (override_scripts 已有 username, subscribe_files 已有 created_by。)历史行 created_by='' 视为 admin 创建。
	if err := r.ensureTableColumn("custom_rules", "created_by", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return fmt.Errorf("migrate custom_rules.created_by: %w", err)
	}

	// 创建 custom_rule_applications 表用于跟踪应用的内容
	const customRuleApplicationsSchema = `
CREATE TABLE IF NOT EXISTS custom_rule_applications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    subscribe_file_id INTEGER NOT NULL,
    custom_rule_id INTEGER NOT NULL,
    rule_type TEXT NOT NULL,
    rule_mode TEXT NOT NULL,
    applied_content TEXT NOT NULL,
    content_hash TEXT NOT NULL,
    applied_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (subscribe_file_id) REFERENCES subscribe_files(id) ON DELETE CASCADE,
    FOREIGN KEY (custom_rule_id) REFERENCES custom_rules(id) ON DELETE CASCADE,
    UNIQUE(subscribe_file_id, custom_rule_id, rule_type)
);
CREATE INDEX IF NOT EXISTS idx_custom_rule_applications_file ON custom_rule_applications(subscribe_file_id);
CREATE INDEX IF NOT EXISTS idx_custom_rule_applications_rule ON custom_rule_applications(custom_rule_id);
`

	if _, err := r.db.Exec(customRuleApplicationsSchema); err != nil {
		return fmt.Errorf("migrate custom_rule_applications: %w", err)
	}

	const overrideScriptsSchema = `
CREATE TABLE IF NOT EXISTS override_scripts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL,
    name TEXT NOT NULL,
    hook TEXT NOT NULL,
    content TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    sort_order INTEGER NOT NULL DEFAULT 0,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_override_scripts_username ON override_scripts(username);
CREATE INDEX IF NOT EXISTS idx_override_scripts_hook ON override_scripts(hook);
`
	if _, err := r.db.Exec(overrideScriptsSchema); err != nil {
		return fmt.Errorf("migrate override_scripts: %w", err)
	}

	if err := r.ensureSystemConfigColumn("enable_override_scripts", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return fmt.Errorf("ensure enable_override_scripts column: %w", err)
	}
	if err := r.ensureSystemConfigColumn("subscription_output_format", "TEXT NOT NULL DEFAULT 'yaml'"); err != nil {
		return fmt.Errorf("ensure subscription_output_format column: %w", err)
	}
	if err := r.ensureSystemConfigColumn("silent_mode", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return fmt.Errorf("ensure silent_mode column: %w", err)
	}
	if err := r.ensureSystemConfigColumn("silent_mode_timeout", "INTEGER NOT NULL DEFAULT 15"); err != nil {
		return err
	}
	if err := r.ensureSystemConfigColumn("enable_management_features", "INTEGER NOT NULL DEFAULT 1"); err != nil {
		return err
	}
	if err := r.ensureSystemConfigColumn("enable_root_short_links", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureSystemConfigColumn("default_template_filename", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	// 节点名称倍率前缀:订阅生成时把套餐内 multiplier != 1 的节点 name 前缀加上 "{left}{mult}{right}"
	if err := r.ensureSystemConfigColumn("node_name_multiplier_prefix_enabled", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureSystemConfigColumn("node_name_multiplier_left", "TEXT NOT NULL DEFAULT '「'"); err != nil {
		return err
	}
	if err := r.ensureSystemConfigColumn("node_name_multiplier_right", "TEXT NOT NULL DEFAULT '」'"); err != nil {
		return err
	}

	const xrayServersSchema = `
CREATE TABLE IF NOT EXISTS xray_servers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    host TEXT NOT NULL,
    port INTEGER NOT NULL,
    description TEXT,
    is_local INTEGER NOT NULL DEFAULT 0,
    is_primary INTEGER NOT NULL DEFAULT 0,
    process_id INTEGER NOT NULL DEFAULT 0,
    config_path TEXT,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(host, port)
);
CREATE INDEX IF NOT EXISTS idx_xray_servers_is_local ON xray_servers(is_local);
`

	if _, err := r.db.Exec(xrayServersSchema); err != nil {
		return fmt.Errorf("migrate xray_servers: %w", err)
	}

	// 如果不存在，则将 is_primary 列添加到 xray_servers（对于现有数据库）
	_, _ = r.db.Exec("ALTER TABLE xray_servers ADD COLUMN is_primary INTEGER NOT NULL DEFAULT 0")

	// 确保列存在后为 is_primary 创建索引
	_, _ = r.db.Exec("CREATE INDEX IF NOT EXISTS idx_xray_servers_is_primary ON xray_servers(is_primary)")

	// 添加流量限制并重置列到 xray_servers（如果不存在）
	_, _ = r.db.Exec("ALTER TABLE xray_servers ADD COLUMN traffic_limit INTEGER NOT NULL DEFAULT 0")
	_, _ = r.db.Exec("ALTER TABLE xray_servers ADD COLUMN traffic_reset_day INTEGER NOT NULL DEFAULT 0")
	_, _ = r.db.Exec("ALTER TABLE xray_servers ADD COLUMN traffic_used_offset INTEGER NOT NULL DEFAULT 0")

	// 包表 - 存储包模板
	const packagesSchema = `
CREATE TABLE IF NOT EXISTS packages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    description TEXT,
    traffic_limit_bytes INTEGER NOT NULL DEFAULT 0,
    cycle_days INTEGER NOT NULL DEFAULT 30,
    is_reset INTEGER NOT NULL DEFAULT 0,
    reset_day INTEGER NOT NULL DEFAULT 1,
    node_traffic_reset_period TEXT NOT NULL DEFAULT 'monthly',
    nodes TEXT DEFAULT '[]',
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_packages_name ON packages(name);
`

	if _, err := r.db.Exec(packagesSchema); err != nil {
		return fmt.Errorf("migrate packages: %w", err)
	}
	if err := r.ensureTableColumn("packages", "node_traffic_reset_period", "TEXT NOT NULL DEFAULT 'monthly'"); err != nil {
		return fmt.Errorf("migrate package node traffic reset period: %w", err)
	}

	// 如果不存在，则将节点列添加到包表中
	_, _ = r.db.Exec("ALTER TABLE packages ADD COLUMN nodes TEXT DEFAULT '[]'")

	// 如果不存在，则将 short_code 列添加到包表中
	_, _ = r.db.Exec("ALTER TABLE packages ADD COLUMN short_code TEXT DEFAULT ''")
	// Optional entitlement bundle entries. Existing packages remain node-only.
	if err := r.ensureTableColumn("packages", "server_grants", "TEXT NOT NULL DEFAULT '[]'"); err != nil {
		return fmt.Errorf("migrate package server grants: %w", err)
	}
	if err := r.ensureTableColumn("packages", "forwarding_grants", "TEXT NOT NULL DEFAULT '[]'"); err != nil {
		return fmt.Errorf("migrate package forwarding grants: %w", err)
	}
	if err := r.ensureTableColumn("packages", "node_module_traffic_limit_bytes", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return fmt.Errorf("migrate package node module traffic limit: %w", err)
	}
	if err := r.ensureTableColumn("packages", "server_module_traffic_limit_bytes", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return fmt.Errorf("migrate package server module traffic limit: %w", err)
	}
	if err := r.ensureTableColumn("packages", "forwarding_module_traffic_limit_bytes", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return fmt.Errorf("migrate package forwarding module traffic limit: %w", err)
	}
	if err := r.ensureTableColumn("packages", "subscribe_module_traffic_limit_bytes", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return fmt.Errorf("migrate package subscribe module traffic limit: %w", err)
	}
	if err := r.ensureTableColumn("packages", "subscribe_multipliers", "TEXT NOT NULL DEFAULT '{}'"); err != nil {
		return fmt.Errorf("migrate package subscribe multipliers: %w", err)
	}
	if err := r.ensureTableColumn("packages", "subscribe_speed_limits", "TEXT NOT NULL DEFAULT '{}'"); err != nil {
		return fmt.Errorf("migrate package subscribe speed limits: %w", err)
	}
	if err := r.ensureTableColumn("packages", "subscribe_traffic_limits", "TEXT NOT NULL DEFAULT '{}'"); err != nil {
		return fmt.Errorf("migrate package subscribe traffic limits: %w", err)
	}
	if err := r.ensureTableColumn("packages", "subscribe_device_limits", "TEXT NOT NULL DEFAULT '{}'"); err != nil {
		return fmt.Errorf("migrate package subscribe device limits: %w", err)
	}

	// 节点倍率(套餐级 per-node):JSON {"<node_id>": multiplier}。空 = 全部按 1.0
	_, _ = r.db.Exec("ALTER TABLE packages ADD COLUMN node_multipliers TEXT DEFAULT '{}'")

	// 为已有 package 补全短码
	if err := r.generateMissingPackageShortCodes(); err != nil {
		return fmt.Errorf("generate missing package short codes: %w", err)
	}

	// 如果不存在，则将 package_id 列添加到用户表中
	const addPackageIDColumn = `
ALTER TABLE users ADD COLUMN package_id INTEGER REFERENCES packages(id) ON DELETE SET NULL;
`
	// 如果列已存在则忽略错误
	_, _ = r.db.Exec(addPackageIDColumn)

	// 添加包裹分配跟踪字段（如果不存在）
	const addPackageFields = `
ALTER TABLE users ADD COLUMN package_start_date TIMESTAMP;
ALTER TABLE users ADD COLUMN package_end_date TIMESTAMP;
`
	_, _ = r.db.Exec("ALTER TABLE users ADD COLUMN package_start_date TIMESTAMP")
	_, _ = r.db.Exec("ALTER TABLE users ADD COLUMN package_end_date TIMESTAMP")
	_, _ = r.db.Exec("ALTER TABLE users ADD COLUMN is_reset INTEGER NOT NULL DEFAULT 0")
	_, _ = r.db.Exec("ALTER TABLE users ADD COLUMN reset_day INTEGER NOT NULL DEFAULT 1")
	if err := r.ensureTableColumn("users", "node_traffic_reset_period", "TEXT NOT NULL DEFAULT 'monthly'"); err != nil {
		return fmt.Errorf("migrate user node traffic reset period: %w", err)
	}
	return nil
}

func (r *TrafficRepository) migrateSystemAndRemoteServers() error {
	// 系统设置表 - 存储全局系统配置
	const systemSettingsSchema = `
CREATE TABLE IF NOT EXISTS system_settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
`
	if _, err := r.db.Exec(systemSettingsSchema); err != nil {
		return fmt.Errorf("迁移 system_settings: %w", err)
	}

	// 如果不存在则初始化 API token
	if err := r.initializeAPIToken(); err != nil {
		return fmt.Errorf("初始化 api token: %w", err)
	}

	// 远程服务器表 - 存储远程 RelayDock Agent 实例
	const remoteServersSchema = `
CREATE TABLE IF NOT EXISTS remote_servers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    token TEXT NOT NULL UNIQUE,
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'connected', 'offline')),
    last_heartbeat TIMESTAMP,
    ip_address TEXT,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_remote_servers_token ON remote_servers(token);
CREATE INDEX IF NOT EXISTS idx_remote_servers_status ON remote_servers(status);
`
	if _, err := r.db.Exec(remoteServersSchema); err != nil {
		return fmt.Errorf("migrate remote_servers: %w", err)
	}

	// 安装事务锁跨进程持久化，避免 Agent 首连/scan_result 的自动配置在安装脚本
	// 尚可能回滚时改写 Xray 或 Nginx。nonce 只保存 SHA-256；ready_at 表示主控
	// 已完成管理面探测，prepared_at 表示 desired state 已下发，completed_at 是
	// 支持 Finalize 网络重试的完成墓碑。
	const remoteServerInstallationsSchema = `
CREATE TABLE IF NOT EXISTS remote_server_installations (
    server_id INTEGER PRIMARY KEY,
    nonce_hash TEXT NOT NULL CHECK (length(nonce_hash) = 64),
    started_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    ready_at INTEGER,
    prepared_at INTEGER,
    completed_at INTEGER,
    rolling_back_at INTEGER,
    aborted_at INTEGER,
    FOREIGN KEY (server_id) REFERENCES remote_servers(id) ON DELETE CASCADE
);
`
	if _, err := r.db.Exec(remoteServerInstallationsSchema); err != nil {
		return fmt.Errorf("migrate remote_server_installations: %w", err)
	}
	if err := r.ensureTableColumn("remote_server_installations", "prepared_at", "INTEGER"); err != nil {
		return fmt.Errorf("migrate remote_server_installations.prepared_at: %w", err)
	}
	if err := r.ensureTableColumn("remote_server_installations", "completed_at", "INTEGER"); err != nil {
		return fmt.Errorf("migrate remote_server_installations.completed_at: %w", err)
	}
	if err := r.ensureTableColumn("remote_server_installations", "rolling_back_at", "INTEGER"); err != nil {
		return fmt.Errorf("migrate remote_server_installations.rolling_back_at: %w", err)
	}
	if err := r.ensureTableColumn("remote_server_installations", "aborted_at", "INTEGER"); err != nil {
		return fmt.Errorf("migrate remote_server_installations.aborted_at: %w", err)
	}
	if err := r.ensureTableColumn("remote_server_installations", "started_at", "INTEGER"); err != nil {
		return fmt.Errorf("migrate remote_server_installations.started_at: %w", err)
	}
	// Legacy in-flight rows predate renewable leases. Their original start time
	// cannot be recovered, so pin it to their existing expiry rather than grant
	// them a fresh two-hour renewal window after an upgrade.
	if _, err := r.db.Exec(`UPDATE remote_server_installations SET started_at = expires_at WHERE started_at IS NULL`); err != nil {
		return fmt.Errorf("backfill remote_server_installations.started_at: %w", err)
	}

	// Admin-issued install commands carry a five-minute, single-consumption
	// download ticket. Only its SHA-256 digest is persisted; the long-lived node
	// token is never embedded in the command copied into shell history.
	const remoteServerInstallTicketsSchema = `
CREATE TABLE IF NOT EXISTS remote_server_install_tickets (
    ticket_hash TEXT PRIMARY KEY CHECK (length(ticket_hash) = 64),
    server_id INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    consumed_at INTEGER,
    FOREIGN KEY (server_id) REFERENCES remote_servers(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_remote_server_install_tickets_server
    ON remote_server_install_tickets(server_id, expires_at);
`
	if _, err := r.db.Exec(remoteServerInstallTicketsSchema); err != nil {
		return fmt.Errorf("migrate remote_server_install_tickets: %w", err)
	}

	if _, err := r.db.Exec(remoteProbeSwitchSchema); err != nil {
		return fmt.Errorf("migrate probe switches: %w", err)
	}

	// 添加新列以进行重启检测和令牌刷新
	if err := r.ensureRemoteServerColumn("boot_time", "TIMESTAMP"); err != nil {
		return err
	}
	if err := r.ensureRemoteServerColumn("xray_boot_time", "TIMESTAMP"); err != nil {
		return err
	}
	if err := r.ensureRemoteServerColumn("boot_count", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureRemoteServerColumn("xray_boot_count", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureRemoteServerColumn("token_expires_at", "TIMESTAMP"); err != nil {
		return err
	}
	if err := r.ensureRemoteServerColumn("last_token_refresh", "TIMESTAMP"); err != nil {
		return err
	}
	// 混合流量同步的连接模式字段
	if err := r.ensureRemoteServerColumn("connection_mode", "TEXT NOT NULL DEFAULT 'push'"); err != nil {
		return err
	}
	if err := r.ensureRemoteServerColumn("pull_address", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	if err := r.ensureRemoteServerColumn("pull_port", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureRemoteServerColumn("pull_token", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	if err := r.ensureRemoteServerColumn("last_pull_at", "TIMESTAMP"); err != nil {
		return err
	}
	// 自动回退字段
	if err := r.ensureRemoteServerColumn("push_fail_count", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureRemoteServerColumn("last_push_fail", "TIMESTAMP"); err != nil {
		return err
	}
	if err := r.ensureRemoteServerColumn("fallback_to_pull", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureRemoteServerColumn("fallback_at", "TIMESTAMP"); err != nil {
		return err
	}
	// 实时速度场
	if err := r.ensureRemoteServerColumn("current_upload_speed", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureRemoteServerColumn("current_download_speed", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureRemoteServerColumn("speed_updated_at", "TIMESTAMP"); err != nil {
		return err
	}
	// X 射线状态字段（来自扫描）
	if err := r.ensureRemoteServerColumn("xray_running", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureRemoteServerColumn("xray_version", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	if err := r.ensureRemoteServerColumn("xray_scanned_at", "TIMESTAMP"); err != nil {
		return err
	}
	if err := r.ensureRemoteServerColumn("install_platform", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	if err := r.ensureRemoteServerColumn("listen_port", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureRemoteServerColumn("traffic_limit", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureRemoteServerColumn("traffic_reset_day", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureRemoteServerColumn("domain", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	// dual-stack IPv6 字段 — master HTTP 反向请求 v4 失败时 fallback 试 v6
	if err := r.ensureRemoteServerColumn("ip_address_v6", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	// IPv6 启用开关(管理员控制)。默认 1(启用)保持历史行为:已有服务器不受影响。
	if err := r.ensureRemoteServerColumn("ipv6_enabled", "INTEGER NOT NULL DEFAULT 1"); err != nil {
		return err
	}
	// 上下线通知容忍阈值防抖:offline_since=检测到离线的时刻;offline_notified=本次离线周期是否已发下线通知。
	if err := r.ensureRemoteServerColumn("offline_since", "TIMESTAMP"); err != nil {
		return err
	}
	if err := r.ensureRemoteServerColumn("offline_notified", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	// WARP 安装状态 — agent 在 auth/heartbeat 时上报,master 用于 server 卡片 W badge 显示
	if err := r.ensureRemoteServerColumn("warp_installed", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	// 双令牌系统字段
	if err := r.ensureRemoteServerColumn("agent_token", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	if err := r.ensureRemoteServerColumn("agent_token_expires_at", "TIMESTAMP"); err != nil {
		return err
	}
	if err := r.ensureRemoteServerColumn("last_agent_token_refresh", "TIMESTAMP"); err != nil {
		return err
	}
	// 443端口模式（nginx隧道）
	if err := r.ensureRemoteServerColumn("use_443", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	// 单独保存安装时的接管授权。历史 steal_mode 默认值曾是 tunnel，不能据此
	// 推断允许重装脚本接管 443；已有记录安全地迁移为关闭。
	if err := r.ensureRemoteServerColumn("steal_self", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureRemoteServerColumn("steal_mode", "TEXT NOT NULL DEFAULT 'tunnel'"); err != nil {
		return err
	}
	if err := r.ensureRemoteServerColumn("nginx_mode", "TEXT NOT NULL DEFAULT 'managed'"); err != nil {
		return err
	}
	if err := r.ensureRemoteServerColumn("site_type", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	if err := r.ensureRemoteServerColumn("site_value", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	if err := r.ensureRemoteServerColumn("time_offset_seconds", "INTEGER"); err != nil {
		return err
	}
	if err := r.ensureRemoteServerColumn("xray_mode", "TEXT NOT NULL DEFAULT 'external'"); err != nil {
		return err
	}
	// External-mode Agent installation can intentionally finish before Xray is
	// present. Keep the deferred first configuration durable so a failed panel
	// deployment can be retried without treating it as an ordinary core update.
	if err := r.ensureRemoteServerColumn("xray_bootstrap_pending", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureRemoteServerColumn("traffic_used_offset", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	// 服务器层流量统计规则: both / upload / download
	// 影响节点流量聚合该服务器贡献的方向,用户流量仍按套餐 traffic_mode 算,二者独立。
	if err := r.ensureRemoteServerColumn("sort_order", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureRemoteServerColumn("traffic_stats_mode", "TEXT NOT NULL DEFAULT 'both'"); err != nil {
		return err
	}
	if err := r.ensureRemoteServerColumn("country_code", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	// traffic_source 决定 server.traffic_used 的数据源:
	//   'xray'(默认,向后兼容)  → SUM(node_traffic.uplink+downlink),跟现有口径一致
	//   'system'               → 服务器系统级网卡累计 RX/TX,跟 VPS 计费口径一致
	// 节点视图 / 用户视图 / 套餐 enforcement 永远走 xray 维度,不受此字段影响。
	if err := r.ensureRemoteServerColumn("traffic_source", "TEXT NOT NULL DEFAULT 'xray'"); err != nil {
		return err
	}
	// 系统流量 cycle 累计(reset_day 触发时归零)+ 上次 agent 上报快照(用于算 delta 与 reboot 检测)
	if err := r.ensureRemoteServerColumn("system_rx_cycle", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureRemoteServerColumn("system_tx_cycle", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureRemoteServerColumn("system_last_seen_rx", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureRemoteServerColumn("system_last_seen_tx", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	// system_boot_time_unix 跟 agent 上报的 boot_time_unix 对比,变化 = 系统重启,重建基线不计 delta;
	// 不变但 rx_total 倒退 = 单次 /proc 异常,跳一次也不计 delta(防止瞬时回滚导致错误大 delta)。
	if err := r.ensureRemoteServerColumn("system_boot_time_unix", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureRemoteServerColumn("system_traffic_updated_at", "TIMESTAMP"); err != nil {
		return err
	}

	// DDNS 自动同步:agent 上报 IP 变化时,通过 DNS provider API 把 pull_address 域名的 A/AAAA 记录指到新 IP
	// ddns_provider_id=0 → 自动模式(用 FindCertificateForDomain 找匹配的通配符证书,取其 dns_provider_id)
	// ddns_provider_id>0 → 显式指定 DNS provider
	if err := r.ensureRemoteServerColumn("ddns_enabled", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureRemoteServerColumn("ddns_provider_id", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureRemoteServerColumn("ddns_last_synced_at", "TIMESTAMP"); err != nil {
		return err
	}
	if err := r.ensureRemoteServerColumn("ddns_last_error", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	if err := r.ensureRemoteServerColumn("ddns_pending", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	// 服务器按 traffic_reset_day 自动重置流量时,记录上次重置时间(防同月反复)
	if err := r.ensureRemoteServerColumn("last_traffic_reset_at", "TIMESTAMP"); err != nil {
		return err
	}
	// 默认自动更新 Agent (1=开启, 0=关闭)
	if err := r.ensureRemoteServerColumn("auto_update_agent", "INTEGER NOT NULL DEFAULT 1"); err != nil {
		return err
	}
	// 服务器账单与剩余价值统计字段（对齐 Komari）
	if err := r.ensureRemoteServerColumn("billing_price", "REAL NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureRemoteServerColumn("billing_currency", "TEXT NOT NULL DEFAULT '$'"); err != nil {
		return err
	}
	if err := r.ensureRemoteServerColumn("billing_cycle", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := r.ensureRemoteServerColumn("billing_expired_at", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	if err := r.ensureRemoteServerColumn("billing_auto_renewal", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	// 服务器软删除回收站字段
	if err := r.ensureRemoteServerColumn("deleted_at", "TIMESTAMP"); err != nil {
		return err
	}
	if err := r.ensureRemoteServerColumn("purge_after", "TIMESTAMP"); err != nil {
		return err
	}
	if err := r.ensureRemoteServerColumn("delete_reason", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	_, _ = r.db.Exec(`CREATE INDEX IF NOT EXISTS idx_remote_servers_deleted_at ON remote_servers(deleted_at)`)
	if err := r.migrateWebSSH(); err != nil {
		return err
	}
	if err := r.migrateMonitoring(); err != nil {
		return err
	}
	if err := r.migrateHostInfo(); err != nil {
		return err
	}

	// 套餐总限速/总流量列保留用于数据库和旧客户端兼容，但产品模型已改为
	// 资源明细额度。启动迁移会清除历史聚合值，避免旧值继续被误展示或执行。
	_, _ = r.db.Exec("ALTER TABLE packages ADD COLUMN speed_limit_mbps REAL NOT NULL DEFAULT 0")
	_, _ = r.db.Exec("ALTER TABLE packages ADD COLUMN device_limit INTEGER NOT NULL DEFAULT 0")
	_, _ = r.db.Exec("ALTER TABLE packages ADD COLUMN auto_speed_limit_json TEXT DEFAULT ''")
	_, _ = r.db.Exec("ALTER TABLE packages ADD COLUMN traffic_mode TEXT NOT NULL DEFAULT 'oneway'")
	_, _ = r.db.Exec("ALTER TABLE packages ADD COLUMN template_filename TEXT NOT NULL DEFAULT ''")

	// 用户限速覆写字段
	_, _ = r.db.Exec("ALTER TABLE users ADD COLUMN speed_limit_override REAL")
	_, _ = r.db.Exec("ALTER TABLE users ADD COLUMN device_limit_override INTEGER")

	// 用户套餐总流量覆写(bytes)。NULL=继承套餐,0=显式不限,>0=覆写值。
	// 不设 DEFAULT,让历史用户迁移后保持既有的套餐口径。
	if err := r.ensureUserColumn("traffic_limit_override", "INTEGER"); err != nil {
		return err
	}

	// 套餐/用户 per-node 限速 + 客户端数(map[node_id] → 值;0=显式不限速,不含 key=继承上层)
	_, _ = r.db.Exec("ALTER TABLE packages ADD COLUMN node_speed_limits TEXT DEFAULT '{}'")
	_, _ = r.db.Exec("ALTER TABLE packages ADD COLUMN node_traffic_limits TEXT DEFAULT '{}'")
	_, _ = r.db.Exec("ALTER TABLE packages ADD COLUMN node_device_limits TEXT DEFAULT '{}'")
	if err := r.ensureTableColumn("packages", "subscribe_file_ids", "TEXT NOT NULL DEFAULT '[]'"); err != nil {
		return fmt.Errorf("migrate packages.subscribe_file_ids: %w", err)
	}
	if err := r.ensureTableColumn("packages", "block_cn_ip", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return fmt.Errorf("migrate packages.block_cn_ip: %w", err)
	}
	if err := r.ensureTableColumn("packages", "outbound_policy_json", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return fmt.Errorf("migrate packages.outbound_policy_json: %w", err)
	}
	if err := r.ensureTableColumn("packages", "outbound_scope_mode", "TEXT NOT NULL DEFAULT 'all'"); err != nil {
		return fmt.Errorf("migrate packages.outbound_scope_mode: %w", err)
	}
	if err := r.ensureTableColumn("packages", "outbound_node_ids", "TEXT NOT NULL DEFAULT '[]'"); err != nil {
		return fmt.Errorf("migrate packages.outbound_node_ids: %w", err)
	}
	if err := r.ensureTableColumn("packages", "outbound_server_ids", "TEXT NOT NULL DEFAULT '[]'"); err != nil {
		return fmt.Errorf("migrate packages.outbound_server_ids: %w", err)
	}
	if err := r.ensureTableColumn("packages", "outbound_policies_json", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return fmt.Errorf("migrate packages.outbound_policies_json: %w", err)
	}
	_, _ = r.db.Exec("ALTER TABLE users ADD COLUMN node_speed_limit_overrides TEXT DEFAULT '{}'")
	_, _ = r.db.Exec("ALTER TABLE users ADD COLUMN node_device_limit_overrides TEXT DEFAULT '{}'")
	if err := r.ensureUserColumn("node_traffic_limit_overrides", "TEXT NOT NULL DEFAULT '{}'"); err != nil {
		return fmt.Errorf("migrate users.node_traffic_limit_overrides: %w", err)
	}
	if _, err := r.db.Exec("UPDATE packages SET traffic_limit_bytes = 0, speed_limit_mbps = 0, auto_speed_limit_json = '' WHERE traffic_limit_bytes != 0 OR speed_limit_mbps != 0 OR COALESCE(auto_speed_limit_json, '') != ''"); err != nil {
		return fmt.Errorf("normalize legacy package aggregate limits: %w", err)
	}
	if _, err := r.db.Exec("UPDATE users SET traffic_limit_override = NULL, speed_limit_override = NULL WHERE traffic_limit_override IS NOT NULL OR speed_limit_override IS NOT NULL"); err != nil {
		return fmt.Errorf("clear legacy user aggregate limits: %w", err)
	}
	return nil
}

func (r *TrafficRepository) migrateBatchAndTrafficSnapshots() error {
	// 批量入站表 - 跟踪跨多个服务器批量添加的入站
	const batchInboundsSchema = `
CREATE TABLE IF NOT EXISTS batch_inbounds (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    batch_id TEXT NOT NULL,
    tag TEXT NOT NULL,
    server_id INTEGER NOT NULL,
    protocol TEXT NOT NULL,
    port INTEGER NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (server_id) REFERENCES xray_servers(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_batch_inbounds_batch_id ON batch_inbounds(batch_id);
CREATE INDEX IF NOT EXISTS idx_batch_inbounds_server_id ON batch_inbounds(server_id);
CREATE INDEX IF NOT EXISTS idx_batch_inbounds_tag ON batch_inbounds(tag);
`
	if _, err := r.db.Exec(batchInboundsSchema); err != nil {
		return fmt.Errorf("migrate batch_inbounds: %w", err)
	}

	// 批量出站表 - 跟踪跨多个服务器批量添加的出站
	const batchOutboundsSchema = `
CREATE TABLE IF NOT EXISTS batch_outbounds (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    batch_id TEXT NOT NULL,
    tag TEXT NOT NULL,
    server_id INTEGER NOT NULL,
    protocol TEXT NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (server_id) REFERENCES xray_servers(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_batch_outbounds_batch_id ON batch_outbounds(batch_id);
CREATE INDEX IF NOT EXISTS idx_batch_outbounds_server_id ON batch_outbounds(server_id);
CREATE INDEX IF NOT EXISTS idx_batch_outbounds_tag ON batch_outbounds(tag);
`
	if _, err := r.db.Exec(batchOutboundsSchema); err != nil {
		return fmt.Errorf("migrate batch_outbounds: %w", err)
	}

	// 节点流量表 - 存储每个服务器的入站/出站流量
	const nodeTrafficSchema = `
CREATE TABLE IF NOT EXISTS node_traffic (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    server_id INTEGER NOT NULL,
    tag TEXT NOT NULL,
    type TEXT NOT NULL CHECK (type IN ('inbound', 'outbound')),
    uplink INTEGER NOT NULL DEFAULT 0,
    downlink INTEGER NOT NULL DEFAULT 0,
    total_uplink INTEGER NOT NULL DEFAULT 0,
    total_downlink INTEGER NOT NULL DEFAULT 0,
    last_uplink INTEGER NOT NULL DEFAULT 0,
    last_downlink INTEGER NOT NULL DEFAULT 0,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(server_id, tag, type),
    FOREIGN KEY (server_id) REFERENCES xray_servers(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_node_traffic_server_id ON node_traffic(server_id);
CREATE INDEX IF NOT EXISTS idx_node_traffic_tag ON node_traffic(tag);
CREATE INDEX IF NOT EXISTS idx_node_traffic_type ON node_traffic(type);
`
	if _, err := r.db.Exec(nodeTrafficSchema); err != nil {
		return fmt.Errorf("migrate node_traffic: %w", err)
	}

	// 用户流量表 - 存储每个服务器的用户流量
	const userTrafficSchema = `
CREATE TABLE IF NOT EXISTS user_traffic (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    server_id INTEGER NOT NULL,
    username TEXT NOT NULL,
    uplink INTEGER NOT NULL DEFAULT 0,
    downlink INTEGER NOT NULL DEFAULT 0,
    total_uplink INTEGER NOT NULL DEFAULT 0,
    total_downlink INTEGER NOT NULL DEFAULT 0,
    last_uplink INTEGER NOT NULL DEFAULT 0,
    last_downlink INTEGER NOT NULL DEFAULT 0,
    cycle_start TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(server_id, username),
    FOREIGN KEY (server_id) REFERENCES xray_servers(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_user_traffic_server_id ON user_traffic(server_id);
CREATE INDEX IF NOT EXISTS idx_user_traffic_username ON user_traffic(username);
`
	if _, err := r.db.Exec(userTrafficSchema); err != nil {
		return fmt.Errorf("migrate user_traffic: %w", err)
	}

	// user_email_traffic 跟 user_traffic 字段完全对齐,只是 key 换成 email — 保留 Xray stats 的
	// per-client 维度。collector 同一次循环里同时 UPSERT user_traffic(按 username 聚合,套餐扣减
	// 等热路径继续走它)和 user_email_traffic(per-email,前端 drilldown 等细粒度场景用)。
	// 必须在下面 rateCols 给本表加列之前建表,否则全新安装首启会报 no such table。
	const userEmailTrafficSchema = `
CREATE TABLE IF NOT EXISTS user_email_traffic (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    server_id INTEGER NOT NULL,
    email TEXT NOT NULL,
    uplink INTEGER NOT NULL DEFAULT 0,
    downlink INTEGER NOT NULL DEFAULT 0,
    total_uplink INTEGER NOT NULL DEFAULT 0,
    total_downlink INTEGER NOT NULL DEFAULT 0,
    last_uplink INTEGER NOT NULL DEFAULT 0,
    last_downlink INTEGER NOT NULL DEFAULT 0,
    cycle_base_uplink INTEGER NOT NULL DEFAULT 0,
    cycle_base_downlink INTEGER NOT NULL DEFAULT 0,
    billable_bytes INTEGER NOT NULL DEFAULT 0,
    billable_fraction REAL NOT NULL DEFAULT 0,
    billable_initialized INTEGER NOT NULL DEFAULT 0,
    billable_username TEXT NOT NULL DEFAULT '',
    cycle_start TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(server_id, email),
    FOREIGN KEY (server_id) REFERENCES xray_servers(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_user_email_traffic_server_id ON user_email_traffic(server_id);
CREATE INDEX IF NOT EXISTS idx_user_email_traffic_email ON user_email_traffic(email);
`
	if _, err := r.db.Exec(userEmailTrafficSchema); err != nil {
		return fmt.Errorf("migrate user_email_traffic: %w", err)
	}
	// 周期基线:月度重置时把 uplink/downlink 的当前值抬进 cycle_base_*,判定/展示只看 (uplink - base)。
	// 相比直接把 uplink 清零,这样保住了 total_* 的历史累计,也不需要动 collector 的 delta 逻辑。
	// 存量行 base=0 → 增量 == 当前累计值,与升级前行为完全一致。
	_, _ = r.db.Exec("ALTER TABLE user_email_traffic ADD COLUMN cycle_base_uplink INTEGER NOT NULL DEFAULT 0")
	_, _ = r.db.Exec("ALTER TABLE user_email_traffic ADD COLUMN cycle_base_downlink INTEGER NOT NULL DEFAULT 0")
	// 计费用量在采集时按当时的套餐模式和节点倍率固化。存量行 initialized=0，
	// 首次采集/读取时按迁移时规则建立一次基线，之后套餐变更只影响新增流量。
	_, _ = r.db.Exec("ALTER TABLE user_email_traffic ADD COLUMN billable_bytes INTEGER NOT NULL DEFAULT 0")
	_, _ = r.db.Exec("ALTER TABLE user_email_traffic ADD COLUMN billable_fraction REAL NOT NULL DEFAULT 0")
	_, _ = r.db.Exec("ALTER TABLE user_email_traffic ADD COLUMN billable_initialized INTEGER NOT NULL DEFAULT 0")
	_, _ = r.db.Exec("ALTER TABLE user_email_traffic ADD COLUMN billable_username TEXT NOT NULL DEFAULT ''")

	// 流量快照表 - 存储每日流量快照以了解历史趋势
	const trafficSnapshotsSchema = `
CREATE TABLE IF NOT EXISTS traffic_snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    server_id INTEGER NOT NULL,
    date TEXT NOT NULL,
    inbound_uplink INTEGER NOT NULL DEFAULT 0,
    inbound_downlink INTEGER NOT NULL DEFAULT 0,
    outbound_uplink INTEGER NOT NULL DEFAULT 0,
    outbound_downlink INTEGER NOT NULL DEFAULT 0,
    user_uplink INTEGER NOT NULL DEFAULT 0,
    user_downlink INTEGER NOT NULL DEFAULT 0,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(server_id, date),
    FOREIGN KEY (server_id) REFERENCES xray_servers(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_traffic_snapshots_server_id ON traffic_snapshots(server_id);
CREATE INDEX IF NOT EXISTS idx_traffic_snapshots_date ON traffic_snapshots(date);
`
	if _, err := r.db.Exec(trafficSnapshotsSchema); err != nil {
		return fmt.Errorf("migrate traffic_snapshots: %w", err)
	}

	const nodeTrafficSnapshotsSchema = `
CREATE TABLE IF NOT EXISTS node_traffic_snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    server_id INTEGER NOT NULL,
    tag TEXT NOT NULL,
    date TEXT NOT NULL,
    uplink INTEGER NOT NULL DEFAULT 0,
    downlink INTEGER NOT NULL DEFAULT 0,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(server_id, tag, date)
);
CREATE INDEX IF NOT EXISTS idx_node_traffic_snapshots_date ON node_traffic_snapshots(date);
`
	if _, err := r.db.Exec(nodeTrafficSnapshotsSchema); err != nil {
		return fmt.Errorf("migrate node_traffic_snapshots: %w", err)
	}

	// 老库快照表无 type 列 → 前端 serverOverviewList 无法过滤,sum(inbound+outbound snap) 远大于
	// sum(inbound live) → 减出负数 clamp 0 → 全部 server 今日/本周流量显示 0。
	// 兜底:ADD COLUMN type DEFAULT 'inbound' + 用 node_traffic 当前 (server_id, tag, type) 映射 backfill。
	// 已删除节点对应的历史 snapshot 行保持默认值 — server 视图也展示不到这些 tag,影响可忽略。
	if err := r.ensureTableColumn("node_traffic_snapshots", "type", "TEXT NOT NULL DEFAULT 'inbound'"); err != nil {
		return fmt.Errorf("ensure node_traffic_snapshots.type column: %w", err)
	}

	// backfill 与 rebuild 必须配套:
	// - 老 UNIQUE(server_id, tag, date) 下,(server,tag,date) 只能有一行 → UPDATE type 安全
	// - 新 UNIQUE(server_id, tag, type, date) 下,inbound/outbound 两行可共存 → 再跑 backfill
	//   会把 inbound 行 type 改成 outbound,撞上已存在的 outbound 行 → UNIQUE 冲突,启动失败
	// 所以:只在「即将 rebuild」时跑 backfill,且必须在 rebuild 之前(rebuild 会把 type 搬到新表)
	needsRebuild, err := r.nodeTrafficSnapshotsNeedsRebuild()
	if err != nil {
		log.Printf("[Migrate] check node_traffic_snapshots unique: %v", err)
	} else if needsRebuild {
		const backfillNodeSnapshotType = `
UPDATE node_traffic_snapshots AS s
SET type = (
    SELECT nt.type FROM node_traffic nt
    WHERE nt.server_id = s.server_id AND nt.tag = s.tag
    LIMIT 1
)
WHERE EXISTS (
    SELECT 1 FROM node_traffic nt
    WHERE nt.server_id = s.server_id AND nt.tag = s.tag AND nt.type = 'outbound'
)`
		if _, err := r.db.Exec(backfillNodeSnapshotType); err != nil {
			return fmt.Errorf("backfill node_traffic_snapshots.type: %w", err)
		}

		// 历史 bug:UNIQUE(server_id, tag, date) 没含 type → 同 (server, tag, date) 但不同 type
		// (一个 tag 同时是 inbound 和 outbound,常见于 routed 节点)的两行 INSERT 时,后者 ON CONFLICT
		// UPDATE 覆盖前者,snapshot 表只剩一行,字段值是「后插入那条 type 的数值」。
		// 前端按 type 分别查 baseline 时,某 type 的 baseline 拿到对手 type 的数值(uplink/downlink 错位),
		// downlink 被错位 baseline 减成 0 → 「下行 0」假象。
		// 修复:rebuild table 把 UNIQUE 改成 (server_id, tag, type, date)。
		log.Printf("[Migrate] node_traffic_snapshots UNIQUE missing type column, rebuilding table")
		if err := r.rebuildNodeTrafficSnapshots(); err != nil {
			return fmt.Errorf("rebuild node_traffic_snapshots: %w", err)
		}
	}

	const userTrafficSnapshotsSchema = `
CREATE TABLE IF NOT EXISTS user_traffic_snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    server_id INTEGER NOT NULL,
    username TEXT NOT NULL,
    date TEXT NOT NULL,
    uplink INTEGER NOT NULL DEFAULT 0,
    downlink INTEGER NOT NULL DEFAULT 0,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(server_id, username, date)
);
CREATE INDEX IF NOT EXISTS idx_user_traffic_snapshots_date ON user_traffic_snapshots(date);
`
	if _, err := r.db.Exec(userTrafficSnapshotsSchema); err != nil {
		return fmt.Errorf("migrate user_traffic_snapshots: %w", err)
	}

	// 用户-邮箱级流量快照 — 与 user_email_traffic 同粒度(server_id, email,其中 email=<username>__<inbound_tag>)。
	// 节点详情(node-users)/用户详情(user-nodes)按时间范围算"用户在某节点的增量"时,减这张表的 baseline。
	// user_traffic_snapshots 只到 username 级、且口径是 user_traffic 表,粒度和源都对不上详情(详情走 user_email_traffic),
	// 所以单独建一张 email 级快照表。存 cycle-delta(uplink/downlink),跟 user_email_traffic 一致。
	const userEmailTrafficSnapshotsSchema = `
CREATE TABLE IF NOT EXISTS user_email_traffic_snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    server_id INTEGER NOT NULL,
    email TEXT NOT NULL,
    date TEXT NOT NULL,
    uplink INTEGER NOT NULL DEFAULT 0,
    downlink INTEGER NOT NULL DEFAULT 0,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(server_id, email, date)
);
CREATE INDEX IF NOT EXISTS idx_user_email_traffic_snapshots_date ON user_email_traffic_snapshots(date);
`
	if _, err := r.db.Exec(userEmailTrafficSnapshotsSchema); err != nil {
		return fmt.Errorf("migrate user_email_traffic_snapshots: %w", err)
	}

	// 服务器系统级流量快照 — daily snapshot 之 system 维度。
	// 每天 00:00 跟 node_traffic_snapshots / user_traffic_snapshots 一起拍,记下"此刻的 rx_cycle / tx_cycle"。
	// 前端服务器视图 traffic_source='system' 模式下用 (当前 cycle - 该日 baseline) 算今日/本周/本月增量,
	// 跟 xray path 的 node snapshot 减法语义一致 — UI 三个时间按钮在 system 模式下也能工作。
	const serverSystemTrafficSnapshotsSchema = `
CREATE TABLE IF NOT EXISTS server_system_traffic_snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    server_id INTEGER NOT NULL,
    date TEXT NOT NULL,
    rx_cycle INTEGER NOT NULL DEFAULT 0,
    tx_cycle INTEGER NOT NULL DEFAULT 0,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(server_id, date)
);
CREATE INDEX IF NOT EXISTS idx_server_system_traffic_snapshots_date ON server_system_traffic_snapshots(date);
`
	if _, err := r.db.Exec(serverSystemTrafficSnapshotsSchema); err != nil {
		return fmt.Errorf("migrate server_system_traffic_snapshots: %w", err)
	}

	// ACL4SSR 规则配置模板表
	const templatesSchema = `
CREATE TABLE IF NOT EXISTS templates (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    category TEXT NOT NULL DEFAULT 'clash' CHECK (category IN ('clash','surge')),
    template_url TEXT NOT NULL DEFAULT '',
    rule_source TEXT NOT NULL DEFAULT '',
    use_proxy INTEGER NOT NULL DEFAULT 0,
    enable_include_all INTEGER NOT NULL DEFAULT 0,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(name)
);
CREATE INDEX IF NOT EXISTS idx_templates_category ON templates(category);
`

	if _, err := r.db.Exec(templatesSchema); err != nil {
		return fmt.Errorf("migrate templates: %w", err)
	}
	return nil
}

func (r *TrafficRepository) migrateTemplatesProvidersCertificates() error {
	// 用户权限功能:templates 加 created_by 列(必须在 templates 建表之后,否则全新库会"no such table")。
	if err := r.ensureTableColumn("templates", "created_by", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return fmt.Errorf("migrate templates.created_by: %w", err)
	}

	// 代理提供商配置表
	const proxyProviderConfigsSchema = `
CREATE TABLE IF NOT EXISTS proxy_provider_configs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL,
    external_subscription_id INTEGER NOT NULL,
    name TEXT NOT NULL,
    type TEXT NOT NULL DEFAULT 'http',
    interval INTEGER DEFAULT 3600,
    proxy TEXT DEFAULT 'DIRECT',
    size_limit INTEGER DEFAULT 0,
    header TEXT,
    health_check_enabled INTEGER DEFAULT 1,
    health_check_url TEXT DEFAULT 'https://www.gstatic.com/generate_204',
    health_check_interval INTEGER DEFAULT 300,
    health_check_timeout INTEGER DEFAULT 5000,
    health_check_lazy INTEGER DEFAULT 1,
    health_check_expected_status INTEGER DEFAULT 204,
    filter TEXT,
    exclude_filter TEXT,
    exclude_type TEXT,
    geo_ip_filter TEXT,
    override TEXT,
    process_mode TEXT DEFAULT 'client',
    access_token_hash TEXT NOT NULL DEFAULT '',
    access_token_ciphertext TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (external_subscription_id) REFERENCES external_subscriptions(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_proxy_provider_configs_username ON proxy_provider_configs(username);
CREATE INDEX IF NOT EXISTS idx_proxy_provider_configs_external_subscription_id ON proxy_provider_configs(external_subscription_id);
`
	if _, err := r.db.Exec(proxyProviderConfigsSchema); err != nil {
		return fmt.Errorf("migrate proxy_provider_configs: %w", err)
	}

	// 添加 geo_ip_filter 列（为旧数据库迁移）
	if err := r.ensureProxyProviderConfigColumn("geo_ip_filter", "TEXT"); err != nil {
		return fmt.Errorf("ensure geo_ip_filter column: %w", err)
	}
	if err := r.ensureProxyProviderConfigColumn("access_token_hash", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return fmt.Errorf("ensure proxy provider access token hash: %w", err)
	}
	if err := r.ensureProxyProviderConfigColumn("access_token_ciphertext", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return fmt.Errorf("ensure proxy provider access token ciphertext: %w", err)
	}
	if _, err := r.db.Exec(`CREATE UNIQUE INDEX IF NOT EXISTS idx_proxy_provider_configs_access_token_hash ON proxy_provider_configs(access_token_hash) WHERE access_token_hash != ''`); err != nil {
		return fmt.Errorf("create proxy provider access token index: %w", err)
	}
	// Legacy databases can contain duplicate owner/name pairs that prevent a
	// unique index from being installed. Keep those rows available for manual
	// repair, while triggers prevent every new insert or rename from extending
	// the inconsistency. The error text intentionally contains "unique" so the
	// storage API maps trigger aborts to ErrProxyProviderConfigExists.
	const proxyProviderOwnerNameTriggers = `
CREATE TRIGGER IF NOT EXISTS trg_proxy_provider_configs_owner_name_insert
BEFORE INSERT ON proxy_provider_configs
WHEN NEW.name != '' AND EXISTS (
    SELECT 1 FROM proxy_provider_configs
    WHERE username = NEW.username AND name = NEW.name
)
BEGIN
    SELECT RAISE(ABORT, 'proxy provider owner-name unique conflict');
END;
CREATE TRIGGER IF NOT EXISTS trg_proxy_provider_configs_owner_name_update
BEFORE UPDATE OF username, name ON proxy_provider_configs
WHEN NEW.name != '' AND EXISTS (
    SELECT 1 FROM proxy_provider_configs
    WHERE username = NEW.username AND name = NEW.name AND id != OLD.id
)
BEGIN
    SELECT RAISE(ABORT, 'proxy provider owner-name unique conflict');
END;
`
	if _, err := r.db.Exec(proxyProviderOwnerNameTriggers); err != nil {
		return fmt.Errorf("create proxy provider owner-name triggers: %w", err)
	}
	var duplicateProviderNames int
	if err := r.db.QueryRow(`
		SELECT COUNT(*) FROM (
			SELECT username, name FROM proxy_provider_configs
			WHERE name != '' GROUP BY username, name HAVING COUNT(*) > 1
		)`).Scan(&duplicateProviderNames); err != nil {
		return fmt.Errorf("check duplicate proxy provider names: %w", err)
	}
	if duplicateProviderNames == 0 {
		if _, err := r.db.Exec(`CREATE UNIQUE INDEX IF NOT EXISTS idx_proxy_provider_configs_owner_name ON proxy_provider_configs(username, name) WHERE name != ''`); err != nil {
			return fmt.Errorf("create proxy provider owner-name index: %w", err)
		}
	} else {
		// Preserve legacy rows instead of making the service unbootable. The
		// triggers reject additional duplicates and the renderer fails closed
		// until an owner resolves the existing conflict.
		log.Printf("[Migrate] skipped proxy provider owner-name index: %d duplicate name group(s) require manual resolution", duplicateProviderNames)
	}

	// 证书表 - 存储由 ACME 管理的 SSL/TLS 证书
	const certificatesSchema = `
CREATE TABLE IF NOT EXISTS certificates (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL DEFAULT '',
    domain TEXT NOT NULL,
    email TEXT NOT NULL,
    provider TEXT NOT NULL DEFAULT 'letsencrypt',
    cert_path TEXT,
    key_path TEXT,
    cert_pem TEXT,
    key_pem TEXT,
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'valid', 'expired', 'failed')),
    expiry_date TIMESTAMP,
    issue_date TIMESTAMP,
    auto_renew INTEGER NOT NULL DEFAULT 1,
    challenge_mode TEXT NOT NULL DEFAULT 'dns' CHECK (challenge_mode IN ('standalone', 'webroot', 'dns', 'manual')),
    webroot_path TEXT,
    remote_server_id INTEGER NOT NULL DEFAULT 0,
    message TEXT,
    dns_provider_id INTEGER NOT NULL DEFAULT 0,
    deploy_target TEXT NOT NULL DEFAULT 'none',
    deploy_cert_path TEXT,
    deploy_key_path TEXT,
    auto_deploy INTEGER NOT NULL DEFAULT 0,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(username, domain, remote_server_id)
);
CREATE INDEX IF NOT EXISTS idx_certificates_domain ON certificates(domain);
CREATE INDEX IF NOT EXISTS idx_certificates_status ON certificates(status);
CREATE INDEX IF NOT EXISTS idx_certificates_remote_server_id ON certificates(remote_server_id);
CREATE INDEX IF NOT EXISTS idx_certificates_expiry_date ON certificates(expiry_date);
`
	if _, err := r.db.Exec(certificatesSchema); err != nil {
		return fmt.Errorf("migrate certificates: %w", err)
	}

	// 迁移：为现有数据库添加新列
	for _, col := range []struct{ name, def string }{
		{"dns_provider_id", "INTEGER NOT NULL DEFAULT 0"},
		{"deploy_target", "TEXT NOT NULL DEFAULT 'none'"},
		{"deploy_cert_path", "TEXT"},
		{"deploy_key_path", "TEXT"},
		{"auto_deploy", "INTEGER NOT NULL DEFAULT 0"},
		{"username", "TEXT NOT NULL DEFAULT ''"},
	} {
		r.db.Exec(fmt.Sprintf("ALTER TABLE certificates ADD COLUMN %s %s", col.name, col.def))
	}

	// 迁移：如果 CHECK 约束或 UNIQUE 约束已过时，则重建表
	var checkSQL string
	row := r.db.QueryRow(`SELECT sql FROM sqlite_master WHERE type='table' AND name='certificates'`)
	if row.Scan(&checkSQL) == nil && (!strings.Contains(checkSQL, "'dns'") || !strings.Contains(checkSQL, "'manual'") || !strings.Contains(checkSQL, "username") || strings.Contains(checkSQL, "UNIQUE(domain, remote_server_id)")) {
		r.db.Exec(`ALTER TABLE certificates RENAME TO _certificates_old`)
		r.db.Exec(certificatesSchema)
		r.db.Exec(`INSERT INTO certificates (id, username, domain, email, provider, cert_path, key_path, cert_pem, key_pem,
			status, expiry_date, issue_date, auto_renew, challenge_mode, webroot_path, remote_server_id,
			message, dns_provider_id, deploy_target, deploy_cert_path, deploy_key_path, auto_deploy, created_at, updated_at)
			SELECT id, COALESCE(username, ''), domain, email, provider, cert_path, key_path, cert_pem, key_pem,
			status, expiry_date, issue_date, auto_renew, challenge_mode, webroot_path, remote_server_id,
			message, dns_provider_id, deploy_target, deploy_cert_path, deploy_key_path, auto_deploy, created_at, updated_at
			FROM _certificates_old`)
		r.db.Exec(`DROP TABLE _certificates_old`)
	}
	r.db.Exec(`CREATE INDEX IF NOT EXISTS idx_certificates_username ON certificates(username)`)

	// DNS 提供商表 - 存储可重复使用的 DNS API 凭据
	const dnsProvidersSchema = `
CREATE TABLE IF NOT EXISTS dns_providers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL DEFAULT '',
    name TEXT NOT NULL,
    provider_type TEXT NOT NULL,
    credentials TEXT NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(username, name)
);
`
	if _, err := r.db.Exec(dnsProvidersSchema); err != nil {
		return fmt.Errorf("migrate dns_providers: %w", err)
	}
	r.db.Exec("ALTER TABLE dns_providers ADD COLUMN username TEXT NOT NULL DEFAULT ''")
	var checkDNSProviderSQL string
	row = r.db.QueryRow(`SELECT sql FROM sqlite_master WHERE type='table' AND name='dns_providers'`)
	if row.Scan(&checkDNSProviderSQL) == nil && (strings.Contains(checkDNSProviderSQL, "name TEXT NOT NULL UNIQUE") || !strings.Contains(checkDNSProviderSQL, "username")) {
		r.db.Exec(`ALTER TABLE dns_providers RENAME TO _dns_providers_old`)
		r.db.Exec(dnsProvidersSchema)
		r.db.Exec(`INSERT INTO dns_providers (id, username, name, provider_type, credentials, created_at, updated_at)
			SELECT id, COALESCE(username, ''), name, provider_type, credentials, created_at, updated_at FROM _dns_providers_old`)
		r.db.Exec(`DROP TABLE _dns_providers_old`)
	}
	r.db.Exec(`CREATE INDEX IF NOT EXISTS idx_dns_providers_username ON dns_providers(username)`)

	const userInboundConfigsSchema = `
CREATE TABLE IF NOT EXISTS user_inbound_configs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL,
    server_id INTEGER NOT NULL,
    inbound_tag TEXT NOT NULL,
    protocol TEXT NOT NULL,
    credential_json TEXT NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
`
	if _, err := r.db.Exec(userInboundConfigsSchema); err != nil {
		return fmt.Errorf("migrate user_inbound_configs: %w", err)
	}
	// 历史去重(同 username+server_id+inbound_tag 保留最早一条)+ 唯一索引:根治并发绑套餐写入的
	// 「同用户同入站多条凭据」。加了唯一索引后 SaveUserInboundConfig 的 ON CONFLICT DO NOTHING 才生效,
	// DB 层兜底不再产生重复。DELETE 去重 + CREATE UNIQUE INDEX IF NOT EXISTS 均幂等,可每次启动跑。
	if _, err := r.db.Exec(`DELETE FROM user_inbound_configs WHERE id NOT IN (
		SELECT MIN(id) FROM user_inbound_configs GROUP BY username, server_id, inbound_tag)`); err != nil {
		return fmt.Errorf("dedup user_inbound_configs: %w", err)
	}
	if _, err := r.db.Exec(`CREATE UNIQUE INDEX IF NOT EXISTS idx_user_inbound_configs_uniq
		ON user_inbound_configs(username, server_id, inbound_tag)`); err != nil {
		return fmt.Errorf("index user_inbound_configs: %w", err)
	}

	const userOutboundsSchema = `
CREATE TABLE IF NOT EXISTS user_outbounds (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL,
    server_id INTEGER NOT NULL,
    inbound_tag TEXT NOT NULL,
    outbound_tag TEXT NOT NULL,
    outbound_json TEXT NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(username) REFERENCES users(username) ON DELETE CASCADE
);
`
	if _, err := r.db.Exec(userOutboundsSchema); err != nil {
		return fmt.Errorf("migrate user_outbounds: %w", err)
	}
	return nil
}

func (r *TrafficRepository) migrateSubaccountsAndSnapshots() error {
	// 用户子账号:一个 RelayDock 用户在某 routed 节点上的 Xray client 凭据。
	// is_active=0 表示已下线(从 inbound clients + routing rule.user 移除),但凭据保留供续费恢复用。
	const userSubaccountsSchema = `
CREATE TABLE IF NOT EXISTS user_subaccounts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL,
    routed_node_id INTEGER NOT NULL,
    email TEXT NOT NULL,
    credential_json TEXT NOT NULL,
    is_active INTEGER NOT NULL DEFAULT 1,
    revoke_pending INTEGER NOT NULL DEFAULT 0,
    activation_pending INTEGER NOT NULL DEFAULT 0,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(routed_node_id, username),
    UNIQUE(routed_node_id, email),
    FOREIGN KEY(username) REFERENCES users(username) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_subacc_user ON user_subaccounts(username);
CREATE INDEX IF NOT EXISTS idx_subacc_email ON user_subaccounts(email);
CREATE INDEX IF NOT EXISTS idx_subacc_routed ON user_subaccounts(routed_node_id);
`
	if _, err := r.db.Exec(userSubaccountsSchema); err != nil {
		return fmt.Errorf("migrate user_subaccounts: %w", err)
	}
	if err := r.ensureTableColumn("user_subaccounts", "revoke_pending", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return fmt.Errorf("migrate user_subaccounts.revoke_pending: %w", err)
	}
	if err := r.ensureTableColumn("user_subaccounts", "activation_pending", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return fmt.Errorf("migrate user_subaccounts.activation_pending: %w", err)
	}

	// xray 配置快照:主控维护的 agent xray 完整 config.json 版本链,用于
	//   (1) 跑路兜底 — agent 端 VPS 跑路换机后,从主控下发 current 一键恢复
	//   (2) 反向兜底 — 主控端跑路新部署后,从 agent 自动拉回 current 反向恢复
	//   (3) 历史回滚 — 用户配置改错可挑历史 snapshot 下发回滚
	//   (4) inbound list cache 的 source — 套餐绑/解绑批量算 cred 时,从 current snapshot 派生 inbound protocol/settings
	// status 状态机:
	//   - 'current': 每 server 至多 1 行,代表"主控所知 agent 当前实际配置"
	//   - 'old':     被替换的历史版本,可用于回滚展示
	//   - 'pending_recovery': agent 之前 status=offline 后重连且 hash 漂移,master 不自动接管,
	//                        把上报内容写到这个状态等用户在 UI 决策(恢复 current / 接受为新 current)
	// source 标识:
	//   - 'agent_report':        首连 / 重连同步时由 agent 上报创建
	//   - 'master_write':        master 主动写 agent 配置后 refresh 创建
	//   - 'manual_accept':       用户在 UI 上接受 pending_recovery 升级为 current
	const xrayConfigSnapshotsSchema = `
CREATE TABLE IF NOT EXISTS server_xray_config_snapshots (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    server_id   INTEGER NOT NULL,
    config_json TEXT    NOT NULL,
    config_hash TEXT    NOT NULL,
    source      TEXT    NOT NULL,
    status      TEXT    NOT NULL,
    created_at  TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (server_id) REFERENCES remote_servers(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_xray_snap_server_status ON server_xray_config_snapshots(server_id, status);
CREATE INDEX IF NOT EXISTS idx_xray_snap_server_created ON server_xray_config_snapshots(server_id, created_at DESC);
`
	if _, err := r.db.Exec(xrayConfigSnapshotsSchema); err != nil {
		return fmt.Errorf("migrate server_xray_config_snapshots: %w", err)
	}
	// Repair any historical split-brain rows before enforcing the invariant.
	// The newest current snapshot wins; pending recovery also keeps only the
	// newest candidate. Old snapshots remain available for manual rollback.
	if _, err := r.db.Exec(`UPDATE server_xray_config_snapshots
		SET status = 'old'
		WHERE status = 'current'
		  AND id NOT IN (
			SELECT MAX(id) FROM server_xray_config_snapshots
			WHERE status = 'current' GROUP BY server_id
		  )`); err != nil {
		return fmt.Errorf("repair duplicate current xray snapshots: %w", err)
	}
	if _, err := r.db.Exec(`DELETE FROM server_xray_config_snapshots
		WHERE status = 'pending_recovery'
		  AND id NOT IN (
			SELECT MAX(id) FROM server_xray_config_snapshots
			WHERE status = 'pending_recovery' GROUP BY server_id
		  )`); err != nil {
		return fmt.Errorf("repair duplicate pending xray snapshots: %w", err)
	}
	if _, err := r.db.Exec(`CREATE UNIQUE INDEX IF NOT EXISTS idx_xray_snap_one_current
		ON server_xray_config_snapshots(server_id) WHERE status = 'current'`); err != nil {
		return fmt.Errorf("enforce one current xray snapshot: %w", err)
	}
	if _, err := r.db.Exec(`CREATE UNIQUE INDEX IF NOT EXISTS idx_xray_snap_one_pending
		ON server_xray_config_snapshots(server_id) WHERE status = 'pending_recovery'`); err != nil {
		return fmt.Errorf("enforce one pending xray snapshot: %w", err)
	}

	// 用户路由出站操作日志:记录每条创建/删除,用于每日次数限制。
	// 单条 routing 变更都会触发 agent 重启 xray,所以必须按"操作次数"限速而不仅按"当前持有数量"。
	const userRoutedOutboundActionsSchema = `
CREATE TABLE IF NOT EXISTS user_routed_outbound_actions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL,
    action TEXT NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_uroa_user_time ON user_routed_outbound_actions(username, created_at);
`
	if _, err := r.db.Exec(userRoutedOutboundActionsSchema); err != nil {
		return fmt.Errorf("migrate user_routed_outbound_actions: %w", err)
	}

	const trafficThresholdNotifiedSchema = `
CREATE TABLE IF NOT EXISTS traffic_threshold_notified (
    server_id INTEGER PRIMARY KEY,
    notified_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
`
	if _, err := r.db.Exec(trafficThresholdNotifiedSchema); err != nil {
		return fmt.Errorf("migrate traffic_threshold_notified: %w", err)
	}

	const userTrafficThresholdNotifiedSchema = `
CREATE TABLE IF NOT EXISTS user_traffic_threshold_notified (
    username TEXT PRIMARY KEY,
    limit_bytes INTEGER NOT NULL,
    notified_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (username) REFERENCES users(username) ON DELETE CASCADE
);
`
	if _, err := r.db.Exec(userTrafficThresholdNotifiedSchema); err != nil {
		return fmt.Errorf("migrate user_traffic_threshold_notified: %w", err)
	}

	const announcementSchema = `
CREATE TABLE IF NOT EXISTS announcements (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    type TEXT NOT NULL DEFAULT 'general',
    title TEXT NOT NULL DEFAULT '',
    body TEXT NOT NULL DEFAULT '',
    node_id INTEGER NOT NULL DEFAULT 0,
    via_bot INTEGER NOT NULL DEFAULT 1,
    via_miniapp INTEGER NOT NULL DEFAULT 1,
    via_web INTEGER NOT NULL DEFAULT 0,
    web_withdrawn_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at TIMESTAMP,
    bot_delivered_at TIMESTAMP
);
`
	if _, err := r.db.Exec(announcementSchema); err != nil {
		return fmt.Errorf("migrate announcements: %w", err)
	}
	// Older announcement tables predate node targeting and bot delivery state.
	// CREATE TABLE IF NOT EXISTS does not add columns to those installations, so
	// repair them before creating an index or issuing the new SELECT statements.
	if err := r.ensureTableColumn("announcements", "node_id", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return fmt.Errorf("migrate announcements node_id: %w", err)
	}
	if err := r.ensureTableColumn("announcements", "bot_delivered_at", "TIMESTAMP"); err != nil {
		return fmt.Errorf("migrate announcements bot_delivered_at: %w", err)
	}
	if err := r.ensureTableColumn("announcements", "via_web", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return fmt.Errorf("migrate announcements via_web: %w", err)
	}
	if err := r.ensureTableColumn("announcements", "web_withdrawn_at", "TIMESTAMP"); err != nil {
		return fmt.Errorf("migrate announcements web_withdrawn_at: %w", err)
	}
	if _, err := r.db.Exec(announcementWebSchema); err != nil {
		return fmt.Errorf("migrate web announcement reads: %w", err)
	}
	const announcementBotDeliverySchema = `
CREATE TABLE IF NOT EXISTS announcement_bot_deliveries (
    announcement_id INTEGER NOT NULL,
    telegram_id INTEGER NOT NULL,
    delivered_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (announcement_id, telegram_id),
    FOREIGN KEY (announcement_id) REFERENCES announcements(id) ON DELETE CASCADE
);
`
	if _, err := r.db.Exec(announcementBotDeliverySchema + announcementTargetsSchema + announcementRecallSchema); err != nil {
		return fmt.Errorf("migrate announcement_bot_deliveries: %w", err)
	}
	if _, err := r.db.Exec(`CREATE INDEX IF NOT EXISTS idx_announcements_active
		ON announcements(via_bot, via_miniapp, bot_delivered_at, expires_at, created_at)`); err != nil {
		return fmt.Errorf("migrate announcements index: %w", err)
	}

	// 服务器分享(联邦)相关表:必须在迁移阶段建好,因为 ListRemoteServers 会 EXISTS 查询 federated_servers。
	if err := r.ensureSharedServersTable(context.Background()); err != nil {
		return fmt.Errorf("migrate shared_servers: %w", err)
	}
	if err := r.ensureFederatedServersTable(context.Background()); err != nil {
		return fmt.Errorf("migrate federated_servers: %w", err)
	}
	if err := r.migrateManagedNodes(); err != nil {
		return err
	}
	if err := r.migrateDirectNodeGrants(); err != nil {
		return err
	}
	if err := r.migrateUserManagedNodeCreations(); err != nil {
		return err
	}
	if err := r.migrateManagedInboundResources(); err != nil {
		return err
	}
	if err := r.migrateWireGuardProbePeers(); err != nil {
		return err
	}
	if err := r.migrateRemoteInboundOwnership(); err != nil {
		return err
	}
	if err := r.migrateRemoteInboundDesired(); err != nil {
		return err
	}
	if err := r.migrateForwarding(); err != nil {
		return err
	}
	if err := r.migrateUserAuthorizationModes(); err != nil {
		return err
	}
	if err := r.migrateRemoteServerDeletionTasks(); err != nil {
		return err
	}

	// 一次性数据修复:旧 ResolveUsernameByEmail 不识别 users.email 作为主账号 inbound 的 client.email,
	// 把流量记到 username=email 的孤行(如 user_traffic.username='share@2ha.me' 而不是 'share')。
	// 修复后需把孤行 merge 回 username 行 — last_uplink/downlink 必须相加(下一轮 collector 会按合并后
	// 的 cumulative 算 delta,基线必须包含两个旧客户端的累计)。
	if err := r.mergeOrphanEmailTrafficRows(context.Background()); err != nil {
		return fmt.Errorf("migrate user_traffic email merge: %w", err)
	}
	if err := r.initializeLegacyBillableTraffic(context.Background()); err != nil {
		return fmt.Errorf("migrate collection-time billable traffic: %w", err)
	}

	// 一次性清理:扫 xray snapshot 表把已废弃 marktag(如 fix_openai)的 routing.rules 移除 + 重算 hash,
	// 跟 agent 端 removeDeprecatedRoutingRules 双端对齐,避免 agent 升级重启上报新 config 时
	// hash 不一致触发"配置漂移待恢复"提示。函数本身幂等,失败不阻塞启动。
	if err := r.MigrateRemoveDeprecatedRulesFromSnapshots(context.Background()); err != nil {
		log.Printf("[Migrate] remove deprecated routing rules from snapshots: %v", err)
	}

	// 针对历史缺少 traffic_records 快照的环境进行补偿回填(从已有的按日系统流量快照表 server_system_traffic_snapshots 聚合)
	var recordsCount int
	if err := r.db.QueryRowContext(context.Background(), "SELECT COUNT(*) FROM traffic_records").Scan(&recordsCount); err == nil && recordsCount == 0 {
		_, _ = r.db.ExecContext(context.Background(), `
			INSERT OR IGNORE INTO traffic_records (date, total_limit, total_used, total_remaining)
			SELECT date, 0, SUM(rx_cycle + tx_cycle), 0
			FROM server_system_traffic_snapshots
			GROUP BY date
		`)
	}

	// 确保所有物理节点的 username 为 admin（若为空），避免默认客户端无法归因到管理员
	_, _ = r.db.ExecContext(context.Background(), `UPDATE nodes SET username = 'admin' WHERE (username IS NULL OR username = '')`)

	// 修复历史未归因的物理客户端为 admin
	_, _ = r.db.ExecContext(context.Background(), `UPDATE user_email_traffic SET billable_username = 'admin' WHERE (billable_username IS NULL OR billable_username = '')`)

	// 针对 user_traffic 中周期流量为 0 但 user_email_traffic 已有累计的 admin 记录，补偿同步当前周期流量
	_, _ = r.db.ExecContext(context.Background(), `
		UPDATE user_traffic
		SET uplink = (SELECT COALESCE(SUM(uet.uplink), 0) FROM user_email_traffic uet WHERE uet.server_id = user_traffic.server_id AND uet.billable_username = user_traffic.username),
		    downlink = (SELECT COALESCE(SUM(uet.downlink), 0) FROM user_email_traffic uet WHERE uet.server_id = user_traffic.server_id AND uet.billable_username = user_traffic.username),
		    updated_at = CURRENT_TIMESTAMP
		WHERE uplink = 0 AND downlink = 0
		  AND EXISTS (SELECT 1 FROM user_email_traffic uet WHERE uet.server_id = user_traffic.server_id AND uet.billable_username = user_traffic.username AND (uet.uplink > 0 OR uet.downlink > 0))
	`)
	return nil
}


// mergeOrphanEmailTrafficRows 一次性数据修复(幂等):
//
// 把 user_traffic 中 username 等于某个 users.email 的"孤行"合并到对应 username 行,
// last_*/total_* 相加(基线累计),然后删除孤行。同样处理 user_email_traffic.email 的展示一致性
// 不需要 — user_email_traffic 本就 by email,无需迁移。
//
// 幂等标记写入 system_settings,key='_migrate_merge_email_traffic_done'。下次启动检测到就跳过。
func (r *TrafficRepository) mergeOrphanEmailTrafficRows(ctx context.Context) error {
	const doneKey = "_migrate_merge_email_traffic_done"
	var done string
	_ = r.db.QueryRowContext(ctx, `SELECT value FROM system_settings WHERE key = ?`, doneKey).Scan(&done)
	if done == "1" {
		return nil
	}

	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	// 合并 — ON CONFLICT 时 total_*/last_* 相加,保留下一轮 delta 计算的基线正确。
	if _, err := tx.ExecContext(ctx, `
INSERT INTO user_traffic (server_id, username, uplink, downlink, total_uplink, total_downlink, last_uplink, last_downlink, cycle_start, updated_at)
SELECT src.server_id, u.username,
       src.uplink, src.downlink,
       src.total_uplink, src.total_downlink,
       src.last_uplink, src.last_downlink,
       src.cycle_start, src.updated_at
FROM user_traffic src
JOIN users u ON u.email = src.username
WHERE u.email IS NOT NULL AND u.email != '' AND u.username != u.email
ON CONFLICT(server_id, username) DO UPDATE SET
    total_uplink   = user_traffic.total_uplink   + excluded.total_uplink,
    total_downlink = user_traffic.total_downlink + excluded.total_downlink,
    last_uplink    = user_traffic.last_uplink    + excluded.last_uplink,
    last_downlink  = user_traffic.last_downlink  + excluded.last_downlink,
    updated_at     = CURRENT_TIMESTAMP
`); err != nil {
		return fmt.Errorf("merge orphan rows: %w", err)
	}

	// 删除已合并的孤行。
	if _, err := tx.ExecContext(ctx, `
DELETE FROM user_traffic
WHERE username IN (
    SELECT email FROM users WHERE email IS NOT NULL AND email != '' AND username != email
)
`); err != nil {
		return fmt.Errorf("delete merged rows: %w", err)
	}

	if _, err := tx.ExecContext(ctx, `
INSERT INTO system_settings (key, value) VALUES (?, '1')
ON CONFLICT(key) DO UPDATE SET value = '1'
`, doneKey); err != nil {
		return fmt.Errorf("mark migration done: %w", err)
	}

	return tx.Commit()
}
