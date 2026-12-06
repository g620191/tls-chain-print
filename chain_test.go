package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"strings"
	"testing"
	"time"
)

func testCert(t *testing.T, name string, notBefore, notAfter time.Time) *x509.Certificate {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: name},
		Issuer:       pkix.Name{CommonName: name},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	return cert
}

func TestNormalizeTarget(t *testing.T) {
	tests := []struct {
		in      string
		want    string
		wantErr bool
	}{
		{"example.org", "example.org:443", false},
		{"example.org:8443", "example.org:8443", false},
		{"[::1]", "[::1]:443", false},
		{"  ", "", true},
	}
	for _, tc := range tests {
		got, err := normalizeTarget(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Fatalf("normalizeTarget(%q) expected error", tc.in)
			}
			continue
		}
		if err != nil {
			t.Fatalf("normalizeTarget(%q): %v", tc.in, err)
		}
		if got != tc.want {
			t.Fatalf("normalizeTarget(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestSummarize(t *testing.T) {
	now := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	certs := []*x509.Certificate{
		testCert(t, "leaf", now.Add(-time.Hour), now.Add(48*time.Hour)),
		testCert(t, "root", now.Add(-time.Hour), now.Add(-time.Minute)),
	}
	links := Summarize(certs, now)
	if len(links) != 2 {
		t.Fatalf("got %d links, want 2", len(links))
	}
	if links[0].Index != 1 || links[0].Subject != "leaf" {
		t.Fatalf("unexpected first link: %+v", links[0])
	}
	if links[0].Expired {
		t.Fatal("leaf should not be expired")
	}
	if !links[1].Expired {
		t.Fatal("root should be expired")
	}
}

func TestFormatText(t *testing.T) {
	now := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	certs := []*x509.Certificate{
		testCert(t, "leaf", now.Add(-time.Hour), now.Add(48*time.Hour)),
		testCert(t, "root", now.Add(-time.Hour), now.Add(-time.Minute)),
	}
	out := FormatText(Summarize(certs, now), now)
	for _, want := range []string{"SUBJECT", "leaf", "2d", "expired"} {
		if !strings.Contains(out, want) {
			t.Fatalf("output missing %q:\n%s", want, out)
		}
	}
}

func TestClip(t *testing.T) {
	if got := clip("short", 10); got != "short" {
		t.Fatalf("clip short = %q", got)
	}
	if got := clip("abcdefghij", 7); got != "abcd..." {
		t.Fatalf("clip long = %q", got)
	}
}
