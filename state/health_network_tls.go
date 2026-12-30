package state

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"os"
	"time"
)

type healthCredentials struct {
	files  [3]os.FileInfo
	config *tls.Config
}

func (c *healthCredentials) refresh(settings *HealthTLS) (bool, error) {
	var files [3]os.FileInfo
	changed := c.config == nil
	for i, path := range [...]string{settings.CAFile, settings.CertFile, settings.KeyFile} {
		if path == "" {
			continue
		}
		// Stat follows projected volume symlinks. Identity detects replacement
		// even when size and modification time are preserved.
		current, err := os.Stat(path)
		if err != nil {
			return false, err
		}
		if !current.Mode().IsRegular() {
			return false, errors.New("not a TLS credential file")
		}
		files[i] = current
		old := c.files[i]
		if old == nil || !os.SameFile(old, current) || old.Size() != current.Size() || old.Mode() != current.Mode() || !old.ModTime().Equal(current.ModTime()) {
			changed = true
		}
	}
	if changed {
		// Never retain a fallback to a previous identity after a bad rotation.
		c.config = nil
		config := &tls.Config{ServerName: settings.ServerName}
		if settings.CAFile != "" {
			bundle, err := os.ReadFile(settings.CAFile)
			if err != nil {
				return false, err
			}
			config.RootCAs = x509.NewCertPool()
			if !config.RootCAs.AppendCertsFromPEM(bundle) {
				return false, errors.New("invalid health CA bundle")
			}
		}
		if settings.CertFile != "" {
			cert, err := tls.LoadX509KeyPair(settings.CertFile, settings.KeyFile)
			if err != nil {
				return false, err
			}
			if cert.Leaf == nil {
				cert.Leaf, err = x509.ParseCertificate(cert.Certificate[0])
				if err != nil {
					return false, err
				}
			}
			config.Certificates = []tls.Certificate{cert}
		}
		c.files, c.config = files, config
	}
	if len(c.config.Certificates) != 0 {
		leaf := c.config.Certificates[0].Leaf
		now := time.Now()
		if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
			return false, errors.New("health client certificate outside validity period")
		}
	}
	return changed, nil
}
