package storage

import (
	"context"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// 写争用必须排队等待而不是报 SQLITE_BUSY / SQLITE_BUSY_SNAPSHOT(517):
// DSN 带 busy_timeout(10000) + _txlock=immediate,每条连接都生效。
func TestSQLiteLockingPragmasAndConcurrentWriteTransactions(t *testing.T) {
	if !strings.Contains(sqliteDSNPragma, "_txlock=immediate") ||
		!strings.Contains(sqliteDSNPragma, "busy_timeout(10000)") ||
		!strings.Contains(sqliteDSNPragma, "journal_mode(WAL)") {
		t.Fatalf("sqliteDSNPragma missing locking settings: %s", sqliteDSNPragma)
	}
	repo, err := NewTrafficRepository(filepath.Join(t.TempDir(), "locking.db"))
	if err != nil {
		t.Fatalf("open repository: %v", err)
	}
	defer func() { _ = repo.Close() }()
	ctx := context.Background()

	// 多条连接逐一核对 pragma 生效(per-connection)。
	for i := 0; i < 3; i++ {
		conn, err := repo.db.Conn(ctx)
		if err != nil {
			t.Fatalf("conn %d: %v", i, err)
		}
		var busy int
		if err := conn.QueryRowContext(ctx, `PRAGMA busy_timeout`).Scan(&busy); err != nil {
			t.Fatalf("busy_timeout conn %d: %v", i, err)
		}
		if busy != 10000 {
			t.Fatalf("busy_timeout conn %d = %d, want 10000", i, busy)
		}
		var journal string
		if err := conn.QueryRowContext(ctx, `PRAGMA journal_mode`).Scan(&journal); err != nil {
			t.Fatalf("journal_mode conn %d: %v", i, err)
		}
		if !strings.EqualFold(journal, "wal") {
			t.Fatalf("journal_mode conn %d = %q, want wal", i, journal)
		}
		_ = conn.Close()
	}

	if _, err := repo.db.ExecContext(ctx, `CREATE TABLE lock_probe (id INTEGER PRIMARY KEY, value INTEGER NOT NULL)`); err != nil {
		t.Fatalf("create probe table: %v", err)
	}
	if _, err := repo.db.ExecContext(ctx, `INSERT INTO lock_probe (id, value) VALUES (1, 0)`); err != nil {
		t.Fatalf("seed probe: %v", err)
	}

	// 两个"先读后写"事务并发:deferred 时后者升级写锁报 517;
	// immediate + busy_timeout 时后者在 BEGIN 排队,两者都成功。
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for worker := 0; worker < 2; worker++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tx, err := repo.db.BeginTx(ctx, nil)
			if err != nil {
				errs <- err
				return
			}
			defer func() { _ = tx.Rollback() }()
			var value int
			if err := tx.QueryRowContext(ctx, `SELECT value FROM lock_probe WHERE id = 1`).Scan(&value); err != nil {
				errs <- err
				return
			}
			time.Sleep(200 * time.Millisecond)
			if _, err := tx.ExecContext(ctx, `UPDATE lock_probe SET value = value + 1 WHERE id = 1`); err != nil {
				errs <- err
				return
			}
			errs <- tx.Commit()
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent write transaction failed: %v", err)
		}
	}
	var value int
	if err := repo.db.QueryRowContext(ctx, `SELECT value FROM lock_probe WHERE id = 1`).Scan(&value); err != nil {
		t.Fatalf("read probe: %v", err)
	}
	if value != 2 {
		t.Fatalf("probe value = %d, want 2", value)
	}
}
