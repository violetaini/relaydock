package acme

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/violetaini/relaydock/internal/dnscredentials"

	"github.com/go-acme/lego/v4/certcrypto"
	"github.com/go-acme/lego/v4/certificate"
	"github.com/go-acme/lego/v4/challenge/dns01"
	"github.com/go-acme/lego/v4/lego"
	"github.com/go-acme/lego/v4/registration"
)

// CertResult表示证书颁发的结果。
type CertResult struct {
	Domain     string
	CertPath   string
	KeyPath    string
	CertPEM    string
	KeyPEM     string
	IssueDate  time.Time
	ExpiryDate time.Time
	Issuer     string
}

// CertRequest 包含证书请求的所有参数。
type CertRequest struct {
	Email          string
	Domain         string
	Provider       string // CA 提供商名称（letsencrypt、zerossl、buypass）
	ChallengeMode  string // 独立、webroot、dns
	WebrootPath    string
	DNSProvider    string            // DNS-01 的 DNS 提供商类型（cloudflare、alidns 等）
	DNSCredentials map[string]string // DNS API 凭据
	EABKid         string            // 外部帐户绑定密钥 ID（用于 ZeroSSL 等）
	EABHmacKey     string            // 外部账户绑定HMAC密钥
}

// User 实现了乐高的 acme.User 接口。
type User struct {
	Email        string
	Registration *registration.Resource
	key          *rsa.PrivateKey
}

func (u *User) GetEmail() string                        { return u.Email }
func (u *User) GetRegistration() *registration.Resource { return u.Registration }
func (u *User) GetPrivateKey() crypto.PrivateKey        { return u.key }

// 客户端包装了乐高 ACME 客户端。
type Client struct {
	certDir    string
	staging    bool
	httpPort   string
	webrootDir string
}

// ClientOption 配置客户端。
type ClientOption func(*Client)

// 设置证书存储目录。
func WithCertDir(dir string) ClientOption {
	return func(c *Client) { c.certDir = dir }
}

// 启用暂存环境。
func WithStaging(staging bool) ClientOption {
	return func(c *Client) { c.staging = staging }
}

// 设置 HTTP-01 质询的端口（默认值：“:80”）。
func WithHTTPPort(port string) ClientOption {
	return func(c *Client) { c.httpPort = port }
}

// 设置 webroot 挑战模式的 webroot 目录。
func WithWebrootDir(dir string) ClientOption {
	return func(c *Client) { c.webrootDir = dir }
}

// 创建一个新的 ACME 客户端。
func NewClient(opts ...ClientOption) *Client {
	c := &Client{
		certDir:  "data/certs",
		staging:  false,
		httpPort: ":80",
	}
	for _, opt := range opts {
		opt(c)
	}
	return c
}

// acquireCertificate 请求新证书（仅向后兼容 HTTP-01）。
func (c *Client) ObtainCertificate(ctx context.Context, email, domain string, useWebroot bool) (*CertResult, error) {
	mode := "standalone"
	if useWebroot {
		mode = "webroot"
	}
	return c.ObtainCertificateV2(ctx, CertRequest{
		Email:         email,
		Domain:        domain,
		Provider:      CALetsEncrypt,
		ChallengeMode: mode,
		WebrootPath:   c.webrootDir,
	})
}

// GetCertificateV2 请求具有完整选项支持的新证书。
func (c *Client) ObtainCertificateV2(ctx context.Context, req CertRequest) (*CertResult, error) {
	if req.Email == "" {
		return nil, errors.New("email is required")
	}
	if req.Domain == "" {
		return nil, errors.New("domain is required")
	}

	client, err := c.buildLegoClient(req)
	if err != nil {
		return nil, err
	}

	// 索取证书
	obtainReq := certificate.ObtainRequest{
		Domains: []string{req.Domain},
		Bundle:  true,
	}

	certificates, err := client.Certificate.Obtain(obtainReq)
	if err != nil {
		if req.DNSProvider == "cloudflare" {
			err = dnscredentials.FriendlyCloudflareError(err)
		} else if req.DNSProvider == "huaweicloud" || req.DNSProvider == "huawei" {
			err = dnscredentials.FriendlyHuaweiCloudError(err)
		}
		return nil, fmt.Errorf("obtain certificate: %w", err)
	}

	return c.ProcessCertResult(req.Domain, certificates.Certificate, certificates.PrivateKey)
}

// 续订现有证书（向后兼容）。
func (c *Client) RenewCertificate(ctx context.Context, email, domain, certPEM, keyPEM string, useWebroot bool) (*CertResult, error) {
	mode := "standalone"
	if useWebroot {
		mode = "webroot"
	}
	return c.RenewCertificateV2(ctx, CertRequest{
		Email:         email,
		Domain:        domain,
		Provider:      CALetsEncrypt,
		ChallengeMode: mode,
		WebrootPath:   c.webrootDir,
	}, certPEM, keyPEM)
}

// 使用完整选项更新现有证书。
func (c *Client) RenewCertificateV2(ctx context.Context, req CertRequest, certPEM, keyPEM string) (*CertResult, error) {
	if certPEM == "" || keyPEM == "" {
		return c.ObtainCertificateV2(ctx, req)
	}

	client, err := c.buildLegoClient(req)
	if err != nil {
		return nil, err
	}

	certRes := &certificate.Resource{
		Domain:      req.Domain,
		Certificate: []byte(certPEM),
		PrivateKey:  []byte(keyPEM),
	}

	newCert, err := client.Certificate.Renew(*certRes, true, false, "")
	if err != nil {
		if req.DNSProvider == "cloudflare" {
			err = dnscredentials.FriendlyCloudflareError(err)
		} else if req.DNSProvider == "huaweicloud" || req.DNSProvider == "huawei" {
			err = dnscredentials.FriendlyHuaweiCloudError(err)
		}
		return nil, fmt.Errorf("renew certificate: %w", err)
	}

	return c.ProcessCertResult(req.Domain, newCert.Certificate, newCert.PrivateKey)
}

// 根据请求创建并配置乐高客户端。
func (c *Client) buildLegoClient(req CertRequest) (*lego.Client, error) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, fmt.Errorf("generate private key: %w", err)
	}

	user := &User{Email: req.Email, key: privateKey}

	config := lego.NewConfig(user)
	provider := req.Provider
	if provider == "" {
		provider = CALetsEncrypt
	}
	config.CADirURL = ResolveCADirectoryURL(provider, c.staging)
	config.Certificate.KeyType = certcrypto.RSA2048

	client, err := lego.NewClient(config)
	if err != nil {
		return nil, fmt.Errorf("create lego client: %w", err)
	}

	// 设置挑战提供者 (仅支持 DNS-01 / DNS TXT 验证)
	switch req.ChallengeMode {
	case "dns":
		if err := c.setupDNSChallenge(client, req); err != nil {
			return nil, err
		}
	case "webroot", "standalone", "http":
		return nil, errors.New("仅支持 DNS-01 (DNS TXT) 验证方式，系统已禁用 HTTP 验证和网站根目录验证")
	default:
		return nil, fmt.Errorf("不支持的验证方式: %s，系统仅支持 DNS-01 (DNS TXT) 验证", req.ChallengeMode)
	}

	// 注册用户（如果需要，使用 EAB）
	if req.EABKid != "" && req.EABHmacKey != "" {
		reg, err := client.Registration.RegisterWithExternalAccountBinding(registration.RegisterEABOptions{
			TermsOfServiceAgreed: true,
			Kid:                  req.EABKid,
			HmacEncoded:          req.EABHmacKey,
		})
		if err != nil {
			return nil, fmt.Errorf("register with EAB: %w", err)
		}
		user.Registration = reg
	} else {
		reg, err := client.Registration.Register(registration.RegisterOptions{TermsOfServiceAgreed: true})
		if err != nil {
			return nil, fmt.Errorf("register with ACME: %w", err)
		}
		user.Registration = reg
	}

	return client, nil
}

func (c *Client) setupDNSChallenge(client *lego.Client, req CertRequest) error {
	if req.DNSProvider == "" {
		return errors.New("dns_provider is required for DNS-01 challenge")
	}

	// 为乐高 DNS 提供商设置环境变量
	if len(req.DNSCredentials) > 0 {
		cleanup, err := SetDNSCredentialEnv(req.DNSProvider, req.DNSCredentials)
		if err != nil {
			return fmt.Errorf("set DNS credentials: %w", err)
		}
		// 注意：清理延迟 - 环境变量在请求期间持续存在。
		// 这是可以接受的，因为证书操作是按域序列化的。
		defer cleanup()
	}

	provider, err := NewDNSProviderByName(req.DNSProvider)
	if err != nil {
		return fmt.Errorf("create DNS provider %s: %w", req.DNSProvider, err)
	}

	if err := client.Challenge.SetDNS01Provider(provider,
		dns01.PropagationWait(20*time.Second, true),
	); err != nil {
		return fmt.Errorf("set DNS-01 provider: %w", err)
	}
	return nil
}

func (c *Client) setupWebrootChallenge(client *lego.Client, req CertRequest) error {
	webrootDir := req.WebrootPath
	if webrootDir == "" {
		webrootDir = c.webrootDir
	}
	if webrootDir == "" {
		return errors.New("webroot_path is required for webroot challenge")
	}
	provider, err := NewWebrootProvider(webrootDir)
	if err != nil {
		return fmt.Errorf("create webroot provider: %w", err)
	}
	if err := client.Challenge.SetHTTP01Provider(provider); err != nil {
		return fmt.Errorf("set webroot provider: %w", err)
	}
	return nil
}

func (c *Client) ProcessCertResult(domain string, certPEMBytes, keyPEMBytes []byte) (*CertResult, error) {
	return c.ProcessCertResultScoped("", domain, certPEMBytes, keyPEMBytes)
}

// ProcessCertResultScoped validates a certificate/key pair and stores it under
// certDir/<domain> (when ownerScope is empty) or certDir/users/<ownerScope>/<domain>
// so non-admin user uploads can never collide with or overwrite admin certificates on disk.
func (c *Client) ProcessCertResultScoped(ownerScope, domain string, certPEMBytes, keyPEMBytes []byte) (*CertResult, error) {
	if _, err := tls.X509KeyPair(certPEMBytes, keyPEMBytes); err != nil {
		return nil, fmt.Errorf("validate certificate and private key: %w", err)
	}
	expiryDate, issueDate, issuer, err := parseCertificateMeta(certPEMBytes)
	if err != nil {
		return nil, fmt.Errorf("parse certificate: %w", err)
	}

	certPath, keyPath, err := c.saveCertificateScoped(ownerScope, domain, certPEMBytes, keyPEMBytes)
	if err != nil {
		return nil, fmt.Errorf("save certificate: %w", err)
	}

	return &CertResult{
		Domain:     domain,
		CertPath:   certPath,
		KeyPath:    keyPath,
		CertPEM:    string(certPEMBytes),
		KeyPEM:     string(keyPEMBytes),
		IssueDate:  issueDate,
		ExpiryDate: expiryDate,
		Issuer:     issuer,
	}, nil
}

func (c *Client) saveCertificate(domain string, certPEM, keyPEM []byte) (string, string, error) {
	return c.saveCertificateScoped("", domain, certPEM, keyPEM)
}

func (c *Client) saveCertificateScoped(ownerScope, domain string, certPEM, keyPEM []byte) (string, string, error) {
	domain = strings.TrimSpace(domain)
	if domain == "" || strings.ContainsAny(domain, `/\\`) {
		return "", "", fmt.Errorf("invalid certificate domain")
	}
	baseDir := c.certDir
	ownerScope = strings.TrimSpace(ownerScope)
	if ownerScope != "" {
		if strings.Contains(ownerScope, "..") || strings.ContainsAny(ownerScope, `/\\`) {
			return "", "", fmt.Errorf("invalid certificate owner scope")
		}
		baseDir = filepath.Join(c.certDir, "users", ownerScope)
	}
	domainDir := filepath.Join(baseDir, domain)
	rel, err := filepath.Rel(c.certDir, domainDir)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", "", fmt.Errorf("certificate domain escapes storage directory")
	}
	if err := os.MkdirAll(domainDir, 0700); err != nil {
		return "", "", fmt.Errorf("create cert directory: %w", err)
	}

	certPath := filepath.Join(domainDir, "fullchain.pem")
	keyPath := filepath.Join(domainDir, "privkey.pem")

	if _, err := writeCertKeyFilesAtomic(certPEM, keyPEM, certPath, keyPath); err != nil {
		return "", "", err
	}

	return certPath, keyPath, nil
}

func parseCertificateDates(certPEM []byte) (expiryDate, issueDate time.Time, err error) {
	expiryDate, issueDate, _, err = parseCertificateMeta(certPEM)
	return expiryDate, issueDate, err
}

func parseCertificateMeta(certPEM []byte) (expiryDate, issueDate time.Time, issuer string, err error) {
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return time.Time{}, time.Time{}, "", errors.New("failed to decode PEM block")
	}

	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return time.Time{}, time.Time{}, "", fmt.Errorf("parse certificate: %w", err)
	}

	return cert.NotAfter, cert.NotBefore, ExtractCertificateCA(cert), nil
}

// ExtractCertificateCA parses an x509.Certificate to determine the human-readable issuing CA.
func ExtractCertificateCA(cert *x509.Certificate) string {
	if cert == nil {
		return ""
	}
	org := ""
	if len(cert.Issuer.Organization) > 0 {
		org = strings.TrimSpace(cert.Issuer.Organization[0])
	}
	cn := strings.TrimSpace(cert.Issuer.CommonName)
	full := org + " " + cn

	switch {
	case strings.Contains(full, "Let's Encrypt"):
		return "Let's Encrypt"
	case strings.Contains(full, "Google Trust Services") || strings.Contains(cn, "GTS "):
		return "Google Trust Services"
	case strings.Contains(full, "ZeroSSL"):
		return "ZeroSSL"
	case strings.Contains(full, "DigiCert"):
		return "DigiCert"
	case strings.Contains(full, "Cloudflare"):
		return "Cloudflare"
	case strings.Contains(full, "Sectigo"):
		return "Sectigo"
	case strings.Contains(full, "TrustAsia"):
		return "TrustAsia"
	case strings.Contains(full, "Buypass"):
		return "Buypass"
	case org != "":
		return org
	case cn != "":
		return cn
	default:
		return ""
	}
}

// ExtractCertificateIssuerFromPEM decodes the first PEM certificate and extracts the issuing CA name.
func ExtractCertificateIssuerFromPEM(certPEM []byte) string {
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return ""
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return ""
	}
	return ExtractCertificateCA(cert)
}

// 返回证书存储目录。
func (c *Client) GetCertDir() string {
	return c.certDir
}
