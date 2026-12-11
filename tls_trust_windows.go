//go:build windows

package main

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"log"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	crypt32                              = windows.NewLazySystemDLL("crypt32.dll")
	procCertOpenSystemStoreW             = crypt32.NewProc("CertOpenSystemStoreW")
	procCertCloseStore                   = crypt32.NewProc("CertCloseStore")
	procCertAddEncodedCertificateToStore = crypt32.NewProc("CertAddEncodedCertificateToStore")
	procCertEnumCertificatesInStore      = crypt32.NewProc("CertEnumCertificatesInStore")
)

// installCertificateToRootStore 将 PEM 编码的证书添加到 Windows 当前用户的 ROOT 信任存储
func installCertificateToRootStore(certPEM []byte) error {
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return fmt.Errorf("无法解码 PEM 证书")
	}

	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return fmt.Errorf("无法解析证书：%w", err)
	}

	// 打开当前用户的 ROOT 存储（不需要提权）
	storeName, err := windows.UTF16PtrFromString("ROOT")
	if err != nil {
		return fmt.Errorf("无法转换存储名称：%w", err)
	}

	storeHandle, _, err := procCertOpenSystemStoreW.Call(
		0,
		uintptr(unsafe.Pointer(storeName)),
	)
	if storeHandle == 0 {
		return fmt.Errorf("无法打开 ROOT 证书存储：%w", err)
	}
	defer procCertCloseStore.Call(storeHandle, 0)

	// 检查证书是否已存在（通过序列号）
	var prevContext uintptr
	for {
		contextPtr, _, _ := procCertEnumCertificatesInStore.Call(
			storeHandle,
			prevContext,
		)
		if contextPtr == 0 {
			break
		}
		prevContext = contextPtr

		// 读取证书上下文结构
		type certContext struct {
			dwCertEncodingType uint32
			pbCertEncoded      uintptr
			cbCertEncoded      uint32
			pCertInfo          uintptr
			hCertStore         uintptr
		}
		ctx := (*certContext)(unsafe.Pointer(contextPtr))
		existingCert := unsafe.Slice((*byte)(unsafe.Pointer(ctx.pbCertEncoded)), ctx.cbCertEncoded)

		existing, err := x509.ParseCertificate(existingCert)
		if err == nil && existing.SerialNumber.Cmp(cert.SerialNumber) == 0 {
			log.Printf("VeilBridge 证书已在 Windows ROOT 存储中，跳过安装")
			return nil
		}
	}

	// 添加证书到存储（使用 DER 编码）
	ret, _, err := procCertAddEncodedCertificateToStore.Call(
		storeHandle,
		uintptr(windows.X509_ASN_ENCODING|windows.PKCS_7_ASN_ENCODING),
		uintptr(unsafe.Pointer(&block.Bytes[0])),
		uintptr(len(block.Bytes)),
		3, // CERT_STORE_ADD_REPLACE_EXISTING
		0,
	)
	if ret == 0 {
		return fmt.Errorf("无法添加证书到 ROOT 存储：%w", err)
	}

	log.Printf("VeilBridge 证书已成功安装到 Windows ROOT 信任存储")
	return nil
}
