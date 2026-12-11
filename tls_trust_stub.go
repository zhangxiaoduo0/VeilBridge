//go:build !windows

package main

// installCertificateToRootStore 在非 Windows 平台上是空操作
func installCertificateToRootStore(certPEM []byte) error {
	return nil
}
