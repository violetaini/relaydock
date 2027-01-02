package handler

import (
	"testing"
	"time"

	"github.com/violetaini/relaydock/internal/storage"
)

func TestCertificateToResponseMarksExpiredStatus(t *testing.T) {
	past := time.Now().Add(-24 * time.Hour)
	future := time.Now().Add(30 * 24 * time.Hour)

	cases := []struct {
		name   string
		cert   storage.Certificate
		expect string
	}{
		{
			name:   "valid status with past expiry reports expired",
			cert:   storage.Certificate{ID: 1, Domain: "*.chitanda.org", Status: storage.CertStatusValid, ExpiryDate: &past},
			expect: storage.CertStatusExpired,
		},
		{
			name:   "valid status with future expiry stays valid",
			cert:   storage.Certificate{ID: 2, Domain: "*.example.com", Status: storage.CertStatusValid, ExpiryDate: &future},
			expect: storage.CertStatusValid,
		},
		{
			name:   "pending status with past expiry stays pending",
			cert:   storage.Certificate{ID: 3, Domain: "pending.example.com", Status: storage.CertStatusPending, ExpiryDate: &past},
			expect: storage.CertStatusPending,
		},
		{
			name:   "failed status stays failed",
			cert:   storage.Certificate{ID: 4, Domain: "failed.example.com", Status: storage.CertStatusFailed, ExpiryDate: &past},
			expect: storage.CertStatusFailed,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp := certificateToResponse(&tc.cert)
			if resp.Status != tc.expect {
				t.Fatalf("got status %q, want %q", resp.Status, tc.expect)
			}
		})
	}
}
