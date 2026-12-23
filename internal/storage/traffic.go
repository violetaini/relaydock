package storage

import (
	"database/sql"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/violetaini/relaydock/internal/secretbox"

	_ "modernc.org/sqlite"
)

// parseNullTimeString 将 sql.NullString 解析为 *time.Time。
// Modernc.org/sqlite 将 time.Time 存储为 RFC3339 字符串，sql.NullTime 无法直接扫描。
func parseNullTimeString(ns sql.NullString) *time.Time {
	if !ns.Valid || ns.String == "" {
		return nil
	}
	for _, layout := range []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02 15:04:05.999999999 -0700 MST",
		"2006-01-02 15:04:05 -0700 MST",
		"2006-01-02 15:04:05.999999999-07:00",
		"2006-01-02 15:04:05.999999999",
		"2006-01-02 15:04:05",
		"2006-01-02T15:04:05Z",
	} {
		if t, err := time.Parse(layout, ns.String); err == nil {
			return &t
		}
	}
	return nil
}

const (
	pragmaJournalMode = "PRAGMA journal_mode=WAL;"

	// DSN 中嵌入的 per-connection pragma — modernc.org/sqlite 在 sql.Open 解析 file: URI 时
	// 把每条 _pragma 装进新连接的 init 钩子,新 conn 拿来时自动跑。原来 SetMaxOpenConns(1) +
	// 单次 db.Exec(pragmaJournalMode) 够用,改成多连接(L3:防 token 复用引爆的 DB 写脉冲
	// 饿死无关 server)后必须每 conn 都设 busy_timeout,否则锁竞争立刻报 SQLITE_BUSY。
	//   - busy_timeout=10000 写锁忙时自动等 10s,避免大操作(建转发/方向切换/删模板)
	//     与后台采集写脉冲撞锁时立刻失败。
	//   - _txlock=immediate  所有事务 BEGIN IMMEDIATE 先占写锁再读。默认 deferred
	//     事务先读后写时,若期间别的连接已提交,升级写锁会直接报
	//     SQLITE_BUSY_SNAPSHOT(517)且 busy_timeout 不生效——线上间歇
	//     "database is locked (517)" 即此因。immediate 让争用走 busy_timeout 排队。
	//   - journal_mode=WAL   多 reader 并发 + 1 writer,跟现有 pragmaJournalMode 一致
	//   - synchronous=NORMAL WAL 推荐组合(FULL 仅在断电时多一层保护,代价是显著变慢)
	//   - journal_size_limit=64MB  checkpoint 后把 -wal 文件截回 ≤64MB(默认 -1=无限,-wal 只涨不缩)。
	//     配合 main.go 里周期性 wal_checkpoint(TRUNCATE),避免长跑容器里 arcway.db-wal 无界膨胀。
	sqliteDSNPragma = "_txlock=immediate&_pragma=busy_timeout(10000)&_pragma=journal_mode(WAL)&_pragma=synchronous(normal)&_pragma=journal_size_limit(67108864)&_pragma=secure_delete(ON)"

	// 多连接数:实测 1 个 SQLite 数据库文件并发写仍串行(文件锁),但多 conn 让"读 / 短写"
	// 不会被"长写 / 等锁"完全堵死。8 ≈ 典型 server 数 + 后台采集/订阅生成的并发,留充裕度。
	sqliteMaxOpenConns = 8
	sqliteMaxIdleConns = 4
)

const (
	RoleAdmin = "admin"
	RoleUser  = "user"
)

const (
	SubscriptionButtonQR     = "qr"
	SubscriptionButtonCopy   = "copy"
	SubscriptionButtonImport = "import"
)

// TrafficRecord 表示特定日期的聚合流量快照。
type TrafficRecord struct {
	Date           time.Time
	TotalLimit     int64
	TotalUsed      int64
	TotalRemaining int64
}

// TrafficRepository 管理流量使用快照的持久性。
type TrafficRepository struct {
	db                         *sql.DB
	authMutationMu             sync.RWMutex
	userAuthorizationLeases    sync.Map // username -> *sync.Mutex
	packageAuthorizationLeases sync.Map // package ID -> *sync.Mutex
	sessionRevokerMu           sync.RWMutex
	sessionRevoker             func(string)
	managedNodeMu              sync.Mutex
	remoteInstallationLeases   sync.Map // serverID (int64) -> *sync.RWMutex
	nodeSecretMu               sync.RWMutex
	nodeSecretBox              *secretbox.Box
	billingCacheMu             sync.Mutex
	billingCache               map[int64]trafficBillingCacheEntry
}

// AuthMutationMutex is shared with auth.Manager so account lifecycle changes
// cannot race the final session-issuance callback after authentication.
func (r *TrafficRepository) AuthMutationMutex() *sync.RWMutex {
	if r == nil {
		return nil
	}
	return &r.authMutationMu
}

// SetSessionRevoker connects persistent account lifecycle changes to the
// process-local token store without making storage depend on auth.
func (r *TrafficRepository) SetSessionRevoker(revoke func(string)) {
	if r == nil {
		return
	}
	r.sessionRevokerMu.Lock()
	r.sessionRevoker = revoke
	r.sessionRevokerMu.Unlock()
}

func (r *TrafficRepository) revokeMemorySessions(username string) {
	r.sessionRevokerMu.RLock()
	revoke := r.sessionRevoker
	r.sessionRevokerMu.RUnlock()
	if revoke != nil {
		revoke(username)
	}
}


// 初始化存储在给定路径或 DSN 中的新的 SQLite 支持的存储库。
func NewTrafficRepository(path string) (*TrafficRepository, error) {
	if path == "" {
		return nil, errors.New("traffic repository path is empty")
	}

	if path != ":memory:" && !strings.HasPrefix(path, "file:") {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return nil, fmt.Errorf("create traffic data directory: %w", err)
		}
	}

	// 把裸路径转成 file: URI 并挂载 per-connection pragma(busy_timeout / WAL / synchronous)。
	// :memory: 与已是 file: URI 的 DSN 保持原样;后者由调用方负责挂载需要的 pragma。
	dsn := path
	if path != ":memory:" && !strings.HasPrefix(path, "file:") {
		dsn = "file:" + path + "?" + sqliteDSNPragma
	}

	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite db: %w", err)
	}

	db.SetMaxOpenConns(sqliteMaxOpenConns)
	db.SetMaxIdleConns(sqliteMaxIdleConns)
	// 空闲连接最多留 5 分钟就回收 — 释放其持有的 WAL 读快照,让 checkpoint 能抽干旧帧。
	// (不设时 idle conn 永不回收,长跑容器里旧读标记会一直钉住 WAL。)
	db.SetConnMaxIdleTime(5 * time.Minute)

	// 兜底再 Exec 一次 — DSN _pragma 在某些 modernc.org/sqlite 版本路径异常时可能不生效,
	// 这里在第一个 conn 上强制设一次 journal_mode 让整库进入 WAL(db-level、persistent),
	// 并设 journal_size_limit 让 checkpoint 后 -wal 文件缩回。
	if _, err := db.Exec(pragmaJournalMode); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("enable wal: %w", err)
	}
	if _, err := db.Exec("PRAGMA journal_size_limit=67108864"); err != nil {
		log.Printf("[storage] set journal_size_limit failed (non-fatal): %v", err)
	}
	if _, err := db.Exec("PRAGMA secure_delete=ON"); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("enable secure delete: %w", err)
	}

	repo := &TrafficRepository{db: db}
	if err := repo.migrate(); err != nil {
		_ = db.Close()
		return nil, err
	}

	return repo, nil
}

// 关闭会释放底层数据库资源。
func (r *TrafficRepository) Close() error {
	if r == nil || r.db == nil {
		return nil
	}
	return r.db.Close()
}

// Checkpoint 强制 WAL 检查点以确保所有数据都写入主数据库文件。
// 这在创建备份之前很有用。
func (r *TrafficRepository) Checkpoint() error {
	if r == nil || r.db == nil {
		return nil
	}
	_, err := r.db.Exec("PRAGMA wal_checkpoint(TRUNCATE)")
	return err
}

