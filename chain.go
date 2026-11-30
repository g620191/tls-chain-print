package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"strings"
	"time"
)

type ChainLink struct {
	Index     int       `json:"index"`
	Subject   string    `json:"subject"`
	Issuer    string    `json:"issuer"`
	NotBefore time.Time `json:"not_before"`
	NotAfter  time.Time `json:"not_after"`
	Expired   bool      `json:"expired"`
}

func normalizeTarget(raw string) (string, error) {
	target := strings.TrimSpace(raw)
	if target == "" {
		return "", fmt.Errorf("target is empty")
	}
	if _, _, err := net.SplitHostPort(target); err == nil {
		return target, nil
	}
	if strings.HasPrefix(target, "[") && strings.HasSuffix(target, "]") {
		return net.JoinHostPort(strings.Trim(target, "[]"), "443"), nil
	}
	return net.JoinHostPort(target, "443"), nil
}

func FetchChain(ctx context.Context, target string, timeout time.Duration) ([]*x509.Certificate, error) {
	addr, err := normalizeTarget(target)
	if err != nil {
		return nil, err
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("split address: %w", err)
	}
	dialer := &net.Dialer{Timeout: timeout}
	rawConn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("dial %s: %w", addr, err)
	}
	defer rawConn.Close()
	conn := tls.Client(rawConn, &tls.Config{
		ServerName:         host,
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true,
	})
	handshakeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if err := conn.HandshakeContext(handshakeCtx); err != nil {
		return nil, fmt.Errorf("handshake %s: %w", addr, err)
	}
	state := conn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return nil, fmt.Errorf("no peer certificates from %s", addr)
	}
	return state.PeerCertificates, nil
}

func Summarize(certs []*x509.Certificate, now time.Time) []ChainLink {
	links := make([]ChainLink, 0, len(certs))
	for _, cert := range certs {
		if cert == nil {
			continue
		}
		links = append(links, ChainLink{
			Index:     len(links) + 1,
			Subject:   commonName(cert.Subject.CommonName, cert.Subject.String()),
			Issuer:    commonName(cert.Issuer.CommonName, cert.Issuer.String()),
			NotBefore: cert.NotBefore,
			NotAfter:  cert.NotAfter,
			Expired:   now.After(cert.NotAfter),
		})
	}
	return links
}

func FormatText(links []ChainLink, now time.Time) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%-3s %-32s %-32s %s\n", "#", "SUBJECT", "ISSUER", "EXPIRES")
	for _, link := range links {
		fmt.Fprintf(&b, "%-3d %-32s %-32s %s\n", link.Index, clip(link.Subject, 32), clip(link.Issuer, 32), expiryLabel(link.NotAfter, now))
	}
	return b.String()
}

func expiryLabel(t, now time.Time) string {
	date := t.UTC().Format("2006-01-02")
	if !t.After(now) {
		return date + " (expired)"
	}
	days := int(t.Sub(now).Hours() / 24)
	if days == 0 {
		return date + " (<1d)"
	}
	return fmt.Sprintf("%s (%dd)", date, days)
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	if n <= 3 {
		return s[:n]
	}
	return s[:n-3] + "..."
}

func commonName(primary, fallback string) string {
	if strings.TrimSpace(primary) != "" {
		return primary
	}
	if strings.TrimSpace(fallback) != "" {
		return fallback
	}
	return "(unnamed)"
}
