package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// 证书状态常量
const (
	CertStatusPending = "pending"
	CertStatusValid   = "valid"
	CertStatusExpired = "expired"
	CertStatusFailed  = "failed"
)

// 证书质询模式常量
const (
	CertChallengeStandalone = "standalone"
	CertChallengeWebroot    = "webroot"
	CertChallengeDNS        = "dns"
)

// 证书表示由 ACME 管理的 SSL/TLS 证书
type Certificate struct {
	ID             int64
	Username       string
	Domain         string
	Email          string
	Provider       string
	CertPath       string
	KeyPath        string
	CertPEM        string
	KeyPEM         string
	Status         string
	ExpiryDate     *time.Time
	IssueDate      *time.Time
	AutoRenew      bool
	ChallengeMode  string
	WebrootPath    string
	RemoteServerID int64
	Message        string
	DNSProviderID  int64
	DeployTarget   string
	DeployCertPath string
	DeployKeyPath  string
	AutoDeploy     bool
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

// DNSProvider 代表可重用的 DNS API 凭证集
type DNSProvider struct {
	ID           int64
	Username     string
	Name         string
	ProviderType string
	Credentials  string // 详见上下文
	CreatedAt    time.Time
	UpdatedAt    time.Time
}

const certificateSelectColumns = `id, username, domain, email, provider, cert_path, key_path, cert_pem, key_pem,
	status, expiry_date, issue_date, auto_renew, challenge_mode, webroot_path,
	remote_server_id, message, dns_provider_id, deploy_target, deploy_cert_path, deploy_key_path, auto_deploy,
	created_at, updated_at`

func scanCertificate(scanner rowScanner) (Certificate, error) {
	var cert Certificate
	var username, certPath, keyPath, certPEM, keyPEM, webrootPath, message sql.NullString
	var deployTarget, deployCertPath, deployKeyPath sql.NullString
	var expiryDate, issueDate sql.NullTime
	var autoRenew int
	var autoDeploy int

	if err := scanner.Scan(
		&cert.ID,
		&username,
		&cert.Domain,
		&cert.Email,
		&cert.Provider,
		&certPath,
		&keyPath,
		&certPEM,
		&keyPEM,
		&cert.Status,
		&expiryDate,
		&issueDate,
		&autoRenew,
		&cert.ChallengeMode,
		&webrootPath,
		&cert.RemoteServerID,
		&message,
		&cert.DNSProviderID,
		&deployTarget,
		&deployCertPath,
		&deployKeyPath,
		&autoDeploy,
		&cert.CreatedAt,
		&cert.UpdatedAt,
	); err != nil {
		return Certificate{}, err
	}
	cert.Username = username.String

	cert.CertPath = certPath.String
	cert.KeyPath = keyPath.String
	cert.CertPEM = certPEM.String
	cert.KeyPEM = keyPEM.String
	cert.WebrootPath = webrootPath.String
	cert.Message = message.String
	cert.DeployTarget = deployTarget.String
	cert.DeployCertPath = deployCertPath.String
	cert.DeployKeyPath = deployKeyPath.String
	cert.AutoRenew = autoRenew == 1
	cert.AutoDeploy = autoDeploy == 1
	if expiryDate.Valid {
		cert.ExpiryDate = &expiryDate.Time
	}
	if issueDate.Valid {
		cert.IssueDate = &issueDate.Time
	}

	return cert, nil
}

// 返回按创建时间排序的所有证书。可选传入用户名进行隔离过滤；缺省或为 admin 时返回管理员/系统证书。
func (r *TrafficRepository) ListCertificates(ctx context.Context, username ...string) ([]Certificate, error) {
	if r == nil || r.db == nil {
		return nil, errors.New("traffic repository not initialized")
	}

	user := ""
	if len(username) > 0 {
		user = strings.TrimSpace(username[0])
	}
	var query string
	var args []interface{}
	if user == "" || user == "admin" {
		query = fmt.Sprintf("SELECT %s FROM certificates WHERE username = '' OR username = 'admin' ORDER BY id DESC", certificateSelectColumns)
	} else {
		query = fmt.Sprintf("SELECT %s FROM certificates WHERE username = ? ORDER BY id DESC", certificateSelectColumns)
		args = append(args, user)
	}
	rows, err := r.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list certificates: %w", err)
	}
	defer rows.Close()

	var certs []Certificate
	for rows.Next() {
		cert, err := scanCertificate(rows)
		if err != nil {
			return nil, fmt.Errorf("scan certificate: %w", err)
		}
		certs = append(certs, cert)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate certificates: %w", err)
	}

	return certs, nil
}

// 返回特定服务器的证书。可选传入用户名进行隔离过滤。
func (r *TrafficRepository) ListCertificatesByServer(ctx context.Context, serverID int64, username ...string) ([]Certificate, error) {
	if r == nil || r.db == nil {
		return nil, errors.New("traffic repository not initialized")
	}

	user := ""
	if len(username) > 0 {
		user = strings.TrimSpace(username[0])
	}
	var query string
	var args []interface{}
	if user == "" || user == "admin" {
		query = fmt.Sprintf("SELECT %s FROM certificates WHERE remote_server_id = ? AND (username = '' OR username = 'admin') ORDER BY id DESC", certificateSelectColumns)
		args = append(args, serverID)
	} else {
		query = fmt.Sprintf("SELECT %s FROM certificates WHERE remote_server_id = ? AND username = ? ORDER BY id DESC", certificateSelectColumns)
		args = append(args, serverID, user)
	}
	rows, err := r.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list certificates by server: %w", err)
	}
	defer rows.Close()

	var certs []Certificate
	for rows.Next() {
		cert, err := scanCertificate(rows)
		if err != nil {
			return nil, fmt.Errorf("scan certificate: %w", err)
		}
		certs = append(certs, cert)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate certificates: %w", err)
	}

	return certs, nil
}

// 按 ID 返回证书。
func (r *TrafficRepository) GetCertificate(ctx context.Context, id int64) (*Certificate, error) {
	if r == nil || r.db == nil {
		return nil, errors.New("traffic repository not initialized")
	}

	query := fmt.Sprintf("SELECT %s FROM certificates WHERE id = ?", certificateSelectColumns)
	row := r.db.QueryRowContext(ctx, query, id)

	cert, err := scanCertificate(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrCertificateNotFound
		}
		return nil, fmt.Errorf("get certificate: %w", err)
	}

	return &cert, nil
}

// 按域和服务器 ID 返回证书。可选传入用户名进行隔离过滤。
func (r *TrafficRepository) GetCertificateByDomain(ctx context.Context, domain string, serverID int64, username ...string) (*Certificate, error) {
	if r == nil || r.db == nil {
		return nil, errors.New("traffic repository not initialized")
	}

	user := ""
	if len(username) > 0 {
		user = strings.TrimSpace(username[0])
	}
	var query string
	var args []interface{}
	if user == "" || user == "admin" {
		query = fmt.Sprintf("SELECT %s FROM certificates WHERE domain = ? AND remote_server_id = ? AND (username = '' OR username = 'admin')", certificateSelectColumns)
		args = append(args, domain, serverID)
	} else {
		query = fmt.Sprintf("SELECT %s FROM certificates WHERE domain = ? AND remote_server_id = ? AND username = ?", certificateSelectColumns)
		args = append(args, domain, serverID, user)
	}
	row := r.db.QueryRowContext(ctx, query, args...)

	cert, err := scanCertificate(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrCertificateNotFound
		}
		return nil, fmt.Errorf("get certificate by domain: %w", err)
	}

	return &cert, nil
}

// FindCertificateForDomain 找一张能覆盖该 FQDN 的 valid 证书,用于 DDNS 推断 DNS provider:
//   - 精确匹配 domain == fqdn
//   - 通配符匹配 *.parent,其中 parent 是 fqdn 去掉最左 label 的部分(host.example.com → example.com)
//
// 返回找到的第一张(优先精确,其次通配符),没有则 ErrCertificateNotFound。
// 证书签发时已经选好 dns_provider_id,这里只需把它读出来给 DDNS 用。
func (r *TrafficRepository) FindCertificateForDomain(ctx context.Context, fqdn string, username ...string) (*Certificate, error) {
	if r == nil || r.db == nil {
		return nil, errors.New("traffic repository not initialized")
	}
	fqdn = strings.TrimSpace(strings.ToLower(fqdn))
	if fqdn == "" {
		return nil, ErrCertificateNotFound
	}
	user := ""
	if len(username) > 0 {
		user = strings.TrimSpace(username[0])
	}

	// 候选 domain:精确 + 各层级通配符(host.a.b.com → *.a.b.com / *.b.com)
	parts := strings.Split(fqdn, ".")
	candidates := []string{fqdn}
	for i := 1; i < len(parts)-1; i++ {
		candidates = append(candidates, "*."+strings.Join(parts[i:], "."))
	}

	placeholders := strings.Repeat("?,", len(candidates))
	placeholders = placeholders[:len(placeholders)-1]
	args := make([]interface{}, len(candidates))
	for i, c := range candidates {
		args[i] = c
	}

	userClause := "AND (username = '' OR username = 'admin')"
	if user != "" && user != "admin" {
		userClause = "AND username = ?"
		args = append(args, user)
	}
	query := fmt.Sprintf(`SELECT %s
		FROM certificates
		WHERE status = 'valid' AND domain IN (`+placeholders+`) `+userClause+`
		ORDER BY CASE WHEN domain = ? THEN 0 ELSE 1 END, id DESC
		LIMIT 1`, certificateSelectColumns)
	args = append(args, fqdn) // 第一个 ORDER BY 的精确匹配参数

	row := r.db.QueryRowContext(ctx, query, args...)
	cert, err := scanCertificate(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrCertificateNotFound
		}
		return nil, fmt.Errorf("find certificate for domain: %w", err)
	}
	return &cert, nil
}

// MarkDDNSPending 在 DDNS goroutine 启动时标记,UI 可显示"正在同步"
func (r *TrafficRepository) MarkDDNSPending(ctx context.Context, serverID int64) error {
	if r == nil || r.db == nil {
		return errors.New("traffic repository not initialized")
	}
	_, err := r.db.ExecContext(ctx, `UPDATE remote_servers SET ddns_pending = 1, updated_at = CURRENT_TIMESTAMP WHERE id = ? AND deleted_at IS NULL`, serverID)
	return err
}

// UpdateRemoteServerDDNSStatus 记录 DDNS 同步结果:
// 成功(errMsg=""):清 pending,更新 last_synced_at,清 last_error
// 失败(errMsg 非空):清 pending,写 last_error,last_synced_at 不动(保留上次成功时间)
func (r *TrafficRepository) UpdateRemoteServerDDNSStatus(ctx context.Context, serverID int64, errMsg string) error {
	if r == nil || r.db == nil {
		return errors.New("traffic repository not initialized")
	}
	if errMsg == "" {
		_, err := r.db.ExecContext(ctx, `UPDATE remote_servers SET ddns_pending = 0, ddns_last_synced_at = CURRENT_TIMESTAMP, ddns_last_error = '', updated_at = CURRENT_TIMESTAMP WHERE id = ? AND deleted_at IS NULL`, serverID)
		return err
	}
	_, err := r.db.ExecContext(ctx, `UPDATE remote_servers SET ddns_pending = 0, ddns_last_error = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ? AND deleted_at IS NULL`, errMsg, serverID)
	return err
}

// UpdateRemoteServerDDNSConfig 更新 DDNS 配置(enabled + provider_id),由 server 创建/编辑路径调用。
// 关闭(enabled=false)时同时清掉 last_error,避免下次开启时仍带旧错误。
// UpdateRemoteServerAutoUpdateAgent 更新服务器的自动更新 Agent 开关
func (r *TrafficRepository) UpdateRemoteServerAutoUpdateAgent(ctx context.Context, id int64, enabled bool) error {
	if r == nil || r.db == nil {
		return errors.New("traffic repository not initialized")
	}
	if id <= 0 {
		return errors.New("remote server id is required")
	}
	val := 0
	if enabled {
		val = 1
	}
	_, err := r.db.ExecContext(ctx, `UPDATE remote_servers SET auto_update_agent = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ? AND deleted_at IS NULL`, val, id)
	return err
}

func (r *TrafficRepository) UpdateRemoteServerDDNSConfig(ctx context.Context, serverID int64, enabled bool, providerID int64) error {
	if r == nil || r.db == nil {
		return errors.New("traffic repository not initialized")
	}
	enabledInt := 0
	if enabled {
		enabledInt = 1
	}
	if !enabled {
		_, err := r.db.ExecContext(ctx, `UPDATE remote_servers SET ddns_enabled = ?, ddns_provider_id = ?, ddns_last_error = '', updated_at = CURRENT_TIMESTAMP WHERE id = ? AND deleted_at IS NULL`, enabledInt, providerID, serverID)
		return err
	}
	_, err := r.db.ExecContext(ctx, `UPDATE remote_servers SET ddns_enabled = ?, ddns_provider_id = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ? AND deleted_at IS NULL`, enabledInt, providerID, serverID)
	return err
}

// ListDDNSRetryCandidates reconciler 用:扫所有 enabled + 上次失败 + 在线 的 server。
// 离线 server 没新 IP 上来,重试也没意义。
func (r *TrafficRepository) ListDDNSRetryCandidates(ctx context.Context) ([]RemoteServer, error) {
	if r == nil || r.db == nil {
		return nil, errors.New("traffic repository not initialized")
	}
	rows, err := r.db.QueryContext(ctx, `SELECT id FROM remote_servers WHERE ddns_enabled = 1 AND ddns_last_error <> '' AND status = 'connected' AND deleted_at IS NULL`)
	if err != nil {
		return nil, fmt.Errorf("list ddns retry candidates: %w", err)
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	servers := make([]RemoteServer, 0, len(ids))
	for _, id := range ids {
		s, err := r.GetRemoteServer(ctx, id)
		if err != nil {
			continue
		}
		servers = append(servers, *s)
	}
	return servers, nil
}

// 创建新的证书记录。
func (r *TrafficRepository) CreateCertificate(ctx context.Context, cert *Certificate) error {
	if r == nil || r.db == nil {
		return errors.New("traffic repository not initialized")
	}

	cert.Domain = strings.TrimSpace(cert.Domain)
	if cert.Domain == "" {
		return errors.New("domain is required")
	}
	cert.Email = strings.TrimSpace(cert.Email)
	if cert.Email == "" {
		return errors.New("email is required")
	}
	if cert.Provider == "" {
		cert.Provider = "letsencrypt"
	}
	if cert.Status == "" {
		cert.Status = CertStatusPending
	}
	if cert.ChallengeMode == "" {
		cert.ChallengeMode = CertChallengeDNS
	}

	autoRenew := 0
	if cert.AutoRenew {
		autoRenew = 1
	}

	if cert.DeployTarget == "" {
		cert.DeployTarget = "none"
	}

	autoDeploy := 0
	if cert.AutoDeploy {
		autoDeploy = 1
	}

	result, err := r.db.ExecContext(ctx, `
		INSERT INTO certificates (username, domain, email, provider, cert_path, key_path, cert_pem, key_pem,
		                          status, expiry_date, issue_date, auto_renew, challenge_mode, webroot_path,
		                          remote_server_id, message, dns_provider_id, deploy_target, deploy_cert_path, deploy_key_path, auto_deploy)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`,
		cert.Username,
		cert.Domain,
		cert.Email,
		cert.Provider,
		sql.NullString{String: cert.CertPath, Valid: cert.CertPath != ""},
		sql.NullString{String: cert.KeyPath, Valid: cert.KeyPath != ""},
		sql.NullString{String: cert.CertPEM, Valid: cert.CertPEM != ""},
		sql.NullString{String: cert.KeyPEM, Valid: cert.KeyPEM != ""},
		cert.Status,
		cert.ExpiryDate,
		cert.IssueDate,
		autoRenew,
		cert.ChallengeMode,
		sql.NullString{String: cert.WebrootPath, Valid: cert.WebrootPath != ""},
		cert.RemoteServerID,
		sql.NullString{String: cert.Message, Valid: cert.Message != ""},
		cert.DNSProviderID,
		cert.DeployTarget,
		sql.NullString{String: cert.DeployCertPath, Valid: cert.DeployCertPath != ""},
		sql.NullString{String: cert.DeployKeyPath, Valid: cert.DeployKeyPath != ""},
		autoDeploy,
	)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE constraint") {
			return ErrCertificateExists
		}
		return fmt.Errorf("create certificate: %w", err)
	}

	id, err := result.LastInsertId()
	if err != nil {
		return fmt.Errorf("get last insert id: %w", err)
	}
	cert.ID = id

	return nil
}

// 更新现有证书记录。
func (r *TrafficRepository) UpdateCertificate(ctx context.Context, cert *Certificate) error {
	if r == nil || r.db == nil {
		return errors.New("traffic repository not initialized")
	}

	if cert.ID <= 0 {
		return errors.New("certificate id is required")
	}

	autoRenew := 0
	if cert.AutoRenew {
		autoRenew = 1
	}
	autoDeploy := 0
	if cert.AutoDeploy {
		autoDeploy = 1
	}

	result, err := r.db.ExecContext(ctx, `
		UPDATE certificates SET
		    username = ?,
		    domain = ?,
		    email = ?,
		    provider = ?,
		    cert_path = ?,
		    key_path = ?,
		    cert_pem = ?,
		    key_pem = ?,
		    status = ?,
		    expiry_date = ?,
		    issue_date = ?,
		    auto_renew = ?,
		    challenge_mode = ?,
		    webroot_path = ?,
		    remote_server_id = ?,
		    message = ?,
		    dns_provider_id = ?,
		    deploy_target = ?,
		    deploy_cert_path = ?,
		    deploy_key_path = ?,
		    auto_deploy = ?,
		    updated_at = CURRENT_TIMESTAMP
		WHERE id = ?
	`,
		cert.Username,
		cert.Domain,
		cert.Email,
		cert.Provider,
		sql.NullString{String: cert.CertPath, Valid: cert.CertPath != ""},
		sql.NullString{String: cert.KeyPath, Valid: cert.KeyPath != ""},
		sql.NullString{String: cert.CertPEM, Valid: cert.CertPEM != ""},
		sql.NullString{String: cert.KeyPEM, Valid: cert.KeyPEM != ""},
		cert.Status,
		cert.ExpiryDate,
		cert.IssueDate,
		autoRenew,
		cert.ChallengeMode,
		sql.NullString{String: cert.WebrootPath, Valid: cert.WebrootPath != ""},
		cert.RemoteServerID,
		sql.NullString{String: cert.Message, Valid: cert.Message != ""},
		cert.DNSProviderID,
		cert.DeployTarget,
		sql.NullString{String: cert.DeployCertPath, Valid: cert.DeployCertPath != ""},
		sql.NullString{String: cert.DeployKeyPath, Valid: cert.DeployKeyPath != ""},
		autoDeploy,
		cert.ID,
	)
	if err != nil {
		return fmt.Errorf("update certificate: %w", err)
	}

	rows, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("get rows affected: %w", err)
	}
	if rows == 0 {
		return ErrCertificateNotFound
	}

	return nil
}

// UpdateCertificateSettings updates administrator/user-controlled certificate
// metadata without writing issued material, status, dates, or messages.
func (r *TrafficRepository) UpdateCertificateSettings(ctx context.Context, cert *Certificate) error {
	if r == nil || r.db == nil {
		return errors.New("traffic repository not initialized")
	}
	if cert == nil || cert.ID <= 0 {
		return errors.New("certificate id is required")
	}
	autoRenew := 0
	if cert.AutoRenew {
		autoRenew = 1
	}
	autoDeploy := 0
	if cert.AutoDeploy {
		autoDeploy = 1
	}
	result, err := r.db.ExecContext(ctx, `
		UPDATE certificates SET
		    domain = ?, email = ?, provider = ?, auto_renew = ?,
		    challenge_mode = ?, webroot_path = ?, dns_provider_id = ?,
		    deploy_target = ?, deploy_cert_path = ?, deploy_key_path = ?,
		    auto_deploy = ?, updated_at = CURRENT_TIMESTAMP
		WHERE id = ?
	`,
		cert.Domain, cert.Email, cert.Provider, autoRenew, cert.ChallengeMode,
		sql.NullString{String: cert.WebrootPath, Valid: cert.WebrootPath != ""}, cert.DNSProviderID,
		cert.DeployTarget,
		sql.NullString{String: cert.DeployCertPath, Valid: cert.DeployCertPath != ""},
		sql.NullString{String: cert.DeployKeyPath, Valid: cert.DeployKeyPath != ""},
		autoDeploy, cert.ID,
	)
	if err != nil {
		return fmt.Errorf("update certificate settings: %w", err)
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("get rows affected: %w", err)
	}
	if rows == 0 {
		return ErrCertificateNotFound
	}
	return nil
}

// UpdateCertificateDeploymentSettings persists a successful manual deployment
func (r *TrafficRepository) UpdateCertificateDeploymentSettings(ctx context.Context, id int64, target, certPath, keyPath string) error {
	if r == nil || r.db == nil {
		return errors.New("traffic repository not initialized")
	}
	if id <= 0 {
		return errors.New("certificate id is required")
	}
	result, err := r.db.ExecContext(ctx, `
		UPDATE certificates SET deploy_target = ?, deploy_cert_path = ?, deploy_key_path = ?, updated_at = CURRENT_TIMESTAMP
		WHERE id = ?
	`, target, sql.NullString{String: certPath, Valid: certPath != ""}, sql.NullString{String: keyPath, Valid: keyPath != ""}, id)
	if err != nil {
		return fmt.Errorf("update certificate deployment settings: %w", err)
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("get rows affected: %w", err)
	}
	if rows == 0 {
		return ErrCertificateNotFound
	}
	return nil
}

// 仅更新证书的状态和消息。
func (r *TrafficRepository) UpdateCertificateStatus(ctx context.Context, id int64, status, message string) error {
	if r == nil || r.db == nil {
		return errors.New("traffic repository not initialized")
	}

	result, err := r.db.ExecContext(ctx, `
		UPDATE certificates SET status = ?, message = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?
	`, status, sql.NullString{String: message, Valid: message != ""}, id)
	if err != nil {
		return fmt.Errorf("update certificate status: %w", err)
	}

	rows, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("get rows affected: %w", err)
	}
	if rows == 0 {
		return ErrCertificateNotFound
	}

	return nil
}

func (r *TrafficRepository) AppendCertificateLog(ctx context.Context, id int64, line string) error {
	if r == nil || r.db == nil {
		return errors.New("traffic repository not initialized")
	}
	ts := time.Now().Format("15:04:05")
	entry := "[" + ts + "] " + line + "\n"
	_, err := r.db.ExecContext(ctx, `
		UPDATE certificates SET message = COALESCE(message, '') || ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?
	`, entry, id)
	return err
}

// 成功颁发后更新证书。
func (r *TrafficRepository) UpdateCertificateIssued(ctx context.Context, id int64, certPath, keyPath, certPEM, keyPEM string, issueDate, expiryDate time.Time) error {
	if r == nil || r.db == nil {
		return errors.New("traffic repository not initialized")
	}

	result, err := r.db.ExecContext(ctx, `
		UPDATE certificates SET
		    cert_path = ?,
		    key_path = ?,
		    cert_pem = ?,
		    key_pem = ?,
		    status = ?,
		    issue_date = ?,
		    expiry_date = ?,
		    message = NULL,
		    updated_at = CURRENT_TIMESTAMP
		WHERE id = ?
	`, certPath, keyPath, certPEM, keyPEM, CertStatusValid, issueDate, expiryDate, id)
	if err != nil {
		return fmt.Errorf("update certificate issued: %w", err)
	}

	rows, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("get rows affected: %w", err)
	}
	if rows == 0 {
		return ErrCertificateNotFound
	}

	return nil
}

// UpdateCertificateIssuedWithDefaultDeployPaths is used by manual uploads of an existing certificate.
func (r *TrafficRepository) UpdateCertificateIssuedWithDefaultDeployPaths(ctx context.Context, id int64, certPath, keyPath, certPEM, keyPEM string, issueDate, expiryDate time.Time, deployCertPath, deployKeyPath string) error {
	if r == nil || r.db == nil {
		return errors.New("traffic repository not initialized")
	}
	result, err := r.db.ExecContext(ctx, `
		UPDATE certificates SET
		    cert_path = ?,
		    key_path = ?,
		    cert_pem = ?,
		    key_pem = ?,
		    status = ?,
		    issue_date = ?,
		    expiry_date = ?,
		    message = NULL,
		    deploy_cert_path = CASE WHEN deploy_cert_path IS NULL OR deploy_cert_path = '' THEN ? ELSE deploy_cert_path END,
		    deploy_key_path = CASE WHEN deploy_key_path IS NULL OR deploy_key_path = '' THEN ? ELSE deploy_key_path END,
		    updated_at = CURRENT_TIMESTAMP
		WHERE id = ?
	`, certPath, keyPath, certPEM, keyPEM, CertStatusValid, issueDate, expiryDate,
		sql.NullString{String: deployCertPath, Valid: deployCertPath != ""},
		sql.NullString{String: deployKeyPath, Valid: deployKeyPath != ""},
		id)
	if err != nil {
		return fmt.Errorf("update certificate issued with default deploy paths: %w", err)
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("get rows affected: %w", err)
	}
	if rows == 0 {
		return ErrCertificateNotFound
	}
	return nil
}

// UpdateCertificateProvider updates the CA/provider name for a certificate record.
func (r *TrafficRepository) UpdateCertificateProvider(ctx context.Context, id int64, provider string) error {
	if r == nil || r.db == nil {
		return errors.New("traffic repository not initialized")
	}
	_, err := r.db.ExecContext(ctx, `UPDATE certificates SET provider = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?`, provider, id)
	return err
}

// 更新证书的 auto_renew 标志。
func (r *TrafficRepository) SetCertificateAutoRenew(ctx context.Context, id int64, autoRenew bool) error {
	if r == nil || r.db == nil {
		return errors.New("traffic repository not initialized")
	}

	val := 0
	if autoRenew {
		val = 1
	}

	result, err := r.db.ExecContext(ctx, `
		UPDATE certificates SET auto_renew = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?
	`, val, id)
	if err != nil {
		return fmt.Errorf("set certificate auto_renew: %w", err)
	}

	rows, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("get rows affected: %w", err)
	}
	if rows == 0 {
		return ErrCertificateNotFound
	}

	return nil
}

// 更新证书的 auto_deploy 标志。
func (r *TrafficRepository) SetCertificateAutoDeploy(ctx context.Context, id int64, autoDeploy bool) error {
	if r == nil || r.db == nil {
		return errors.New("traffic repository not initialized")
	}

	val := 0
	if autoDeploy {
		val = 1
	}

	result, err := r.db.ExecContext(ctx, `
		UPDATE certificates SET auto_deploy = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?
	`, val, id)
	if err != nil {
		return fmt.Errorf("set certificate auto_deploy: %w", err)
	}

	rows, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("get rows affected: %w", err)
	}
	if rows == 0 {
		return ErrCertificateNotFound
	}

	return nil
}

// 返回启用了 auto_deploy 的所有有效证书。
func (r *TrafficRepository) ListAutoDeployCertificates(ctx context.Context) ([]Certificate, error) {
	if r == nil || r.db == nil {
		return nil, errors.New("traffic repository not initialized")
	}

	query := fmt.Sprintf(`SELECT %s
		FROM certificates
		WHERE auto_deploy = 1 AND status = 'valid' AND cert_pem != '' AND key_pem != ''
		      AND deploy_cert_path != '' AND deploy_key_path != ''
		ORDER BY id`, certificateSelectColumns)
	rows, err := r.db.QueryContext(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("list auto_deploy certificates: %w", err)
	}
	defer rows.Close()

	var certs []Certificate
	for rows.Next() {
		cert, err := scanCertificate(rows)
		if err != nil {
			return nil, fmt.Errorf("scan certificate: %w", err)
		}
		certs = append(certs, cert)
	}
	return certs, rows.Err()
}

// 按 ID 删除证书。
func (r *TrafficRepository) DeleteCertificate(ctx context.Context, id int64) error {
	if r == nil || r.db == nil {
		return errors.New("traffic repository not initialized")
	}

	result, err := r.db.ExecContext(ctx, `DELETE FROM certificates WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("delete certificate: %w", err)
	}

	rows, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("get rows affected: %w", err)
	}
	if rows == 0 {
		return ErrCertificateNotFound
	}

	return nil
}

// 返回在指定天内过期并启用 auto_renew 的证书。
func (r *TrafficRepository) ListExpiringCertificates(ctx context.Context, days int) ([]Certificate, error) {
	if r == nil || r.db == nil {
		return nil, errors.New("traffic repository not initialized")
	}

	if days <= 0 {
		days = 30
	}

	query := fmt.Sprintf(`SELECT %s
		FROM certificates
		WHERE auto_renew = 1
		  AND status = 'valid'
		  AND expiry_date IS NOT NULL
		  AND expiry_date <= datetime('now', '+' || ? || ' days')
		ORDER BY expiry_date ASC`, certificateSelectColumns)
	rows, err := r.db.QueryContext(ctx, query, days)
	if err != nil {
		return nil, fmt.Errorf("list expiring certificates: %w", err)
	}
	defer rows.Close()

	var certs []Certificate
	for rows.Next() {
		cert, err := scanCertificate(rows)
		if err != nil {
			return nil, fmt.Errorf("scan certificate: %w", err)
		}
		certs = append(certs, cert)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate certificates: %w", err)
	}

	return certs, nil
}

// 返回所有有效证书（用于入站向导选择）。可选传入用户名进行隔离过滤。
func (r *TrafficRepository) ListValidCertificates(ctx context.Context, username ...string) ([]Certificate, error) {
	if r == nil || r.db == nil {
		return nil, errors.New("traffic repository not initialized")
	}

	user := ""
	if len(username) > 0 {
		user = strings.TrimSpace(username[0])
	}
	var query string
	var args []interface{}
	if user == "" || user == "admin" {
		query = fmt.Sprintf("SELECT %s FROM certificates WHERE status = 'valid' AND (username = '' OR username = 'admin') ORDER BY domain ASC", certificateSelectColumns)
	} else {
		query = fmt.Sprintf("SELECT %s FROM certificates WHERE status = 'valid' AND username = ? ORDER BY domain ASC", certificateSelectColumns)
		args = append(args, user)
	}
	rows, err := r.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list valid certificates: %w", err)
	}
	defer rows.Close()

	var certs []Certificate
	for rows.Next() {
		cert, err := scanCertificate(rows)
		if err != nil {
			return nil, fmt.Errorf("scan certificate: %w", err)
		}
		certs = append(certs, cert)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate certificates: %w", err)
	}

	return certs, nil
}

// --- DNS 提供商 CRUD ---

// 返回 DNS 提供商列表。可选传入用户名进行隔离过滤；缺省或为 admin 时返回管理员/系统凭据。
func (r *TrafficRepository) ListDNSProviders(ctx context.Context, username ...string) ([]DNSProvider, error) {
	if r == nil || r.db == nil {
		return nil, errors.New("traffic repository not initialized")
	}
	user := ""
	if len(username) > 0 {
		user = strings.TrimSpace(username[0])
	}
	var query string
	var args []interface{}
	if user == "" || user == "admin" {
		query = "SELECT id, username, name, provider_type, credentials, created_at, updated_at FROM dns_providers WHERE username = '' OR username = 'admin' ORDER BY id ASC"
	} else {
		query = "SELECT id, username, name, provider_type, credentials, created_at, updated_at FROM dns_providers WHERE username = ? ORDER BY id ASC"
		args = append(args, user)
	}
	rows, err := r.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list dns_providers: %w", err)
	}
	defer rows.Close()

	var providers []DNSProvider
	for rows.Next() {
		var p DNSProvider
		if err := rows.Scan(&p.ID, &p.Username, &p.Name, &p.ProviderType, &p.Credentials, &p.CreatedAt, &p.UpdatedAt); err != nil {
			return nil, fmt.Errorf("scan dns_provider: %w", err)
		}
		providers = append(providers, p)
	}
	return providers, rows.Err()
}

// 按 ID 返回 DNS 提供商。
func (r *TrafficRepository) GetDNSProvider(ctx context.Context, id int64) (*DNSProvider, error) {
	if r == nil || r.db == nil {
		return nil, errors.New("traffic repository not initialized")
	}
	var p DNSProvider
	err := r.db.QueryRowContext(ctx, `SELECT id, username, name, provider_type, credentials, created_at, updated_at FROM dns_providers WHERE id = ?`, id).
		Scan(&p.ID, &p.Username, &p.Name, &p.ProviderType, &p.Credentials, &p.CreatedAt, &p.UpdatedAt)
	if err != nil {
		return nil, fmt.Errorf("get dns_provider: %w", err)
	}
	return &p, nil
}

// 创建一个新的 DNS 提供商。
func (r *TrafficRepository) CreateDNSProvider(ctx context.Context, p *DNSProvider) error {
	if r == nil || r.db == nil {
		return errors.New("traffic repository not initialized")
	}
	result, err := r.db.ExecContext(ctx, `INSERT INTO dns_providers (username, name, provider_type, credentials) VALUES (?, ?, ?, ?)`,
		p.Username, p.Name, p.ProviderType, p.Credentials)
	if err != nil {
		return fmt.Errorf("create dns_provider: %w", err)
	}
	id, _ := result.LastInsertId()
	p.ID = id
	return nil
}

// 更新 DNS 提供商。
func (r *TrafficRepository) UpdateDNSProvider(ctx context.Context, p *DNSProvider) error {
	if r == nil || r.db == nil {
		return errors.New("traffic repository not initialized")
	}
	result, err := r.db.ExecContext(ctx, `UPDATE dns_providers SET username = ?, name = ?, provider_type = ?, credentials = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?`,
		p.Username, p.Name, p.ProviderType, p.Credentials, p.ID)
	if err != nil {
		return fmt.Errorf("update dns_provider: %w", err)
	}
	n, _ := result.RowsAffected()
	if n == 0 {
		return errors.New("dns provider not found")
	}
	return nil
}

// 按 ID 删除 DNS 提供商。
func (r *TrafficRepository) DeleteDNSProvider(ctx context.Context, id int64) error {
	if r == nil || r.db == nil {
		return errors.New("traffic repository not initialized")
	}
	result, err := r.db.ExecContext(ctx, `DELETE FROM dns_providers WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("delete dns_provider: %w", err)
	}
	n, _ := result.RowsAffected()
	if n == 0 {
		return errors.New("dns provider not found")
	}
	return nil
}
