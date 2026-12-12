package website

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"math/big"
	"net"
	"sync"
	"time"
)

func noticeResponse(html string) string {
	if html == "" {
		html = `<h1>访问受限</h1><p>此网站已被网络管理员屏蔽。</p>`
	}
	body := `<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>访问受限</title><body>` + html + "</body></html>"
	return fmt.Sprintf("HTTP/1.1 403 Forbidden\r\nContent-Type: text/html; charset=utf-8\r\nContent-Security-Policy: sandbox; default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'\r\nReferrer-Policy: no-referrer\r\nX-Content-Type-Options: nosniff\r\nCache-Control: no-store\r\nConnection: close\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
}

func PageProtocol(protocol string, port uint16) string {
	if protocol == "http1" {
		return "http"
	}
	if protocol != "" {
		return protocol
	}
	switch port {
	case 80:
		return "http"
	case 443:
		return "tls"
	default:
		return ""
	}
}

// The notice uses a single self-signed leaf for blocked.invalid. It never has
// the requested domain on its certificate and is never used to relay traffic.
var noticeCertificate = sync.OnceValues(func() (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	now := time.Now()
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "blocked.invalid"},
		DNSNames: []string{"blocked.invalid"}, NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(1, 0, 0),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, err
})

// WritePage sends the same local notice on HTTP and on a completed TLS
// handshake. No request body or upstream response is read.
func WritePage(ctx context.Context, conn net.Conn, protocol, html string) error {
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if protocol == "tls" {
		cert, err := noticeCertificate()
		if err != nil {
			return err
		}
		secure := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}})
		if err := secure.HandshakeContext(ctx); err != nil {
			return err
		}
		conn = secure
	}
	_, err := io.WriteString(conn, noticeResponse(html))
	return err
}
