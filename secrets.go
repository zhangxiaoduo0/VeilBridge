package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"

	"github.com/zalando/go-keyring"
)

const (
	sealedConfigVersion = 2
	dataKeyLength       = 32
	keyringService      = "VeilBridge"
	keyringAccount      = "config-data-key"
)

var errKeyringUnavailable = errors.New("无法访问系统凭据库，无法加密保存本地配置")

var dataKeyLoader = newSealer

type configSealer interface {
	Seal(plaintext []byte) (nonce, ciphertext []byte, err error)
	Open(nonce, ciphertext []byte) ([]byte, error)
}

type gcmSealer struct{ aead cipher.AEAD }

func (sealer gcmSealer) Seal(plaintext []byte) ([]byte, []byte, error) {
	nonce := make([]byte, sealer.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, nil, err
	}
	return nonce, sealer.aead.Seal(nil, nonce, plaintext, nil), nil
}

func (sealer gcmSealer) Open(nonce, ciphertext []byte) ([]byte, error) {
	if len(nonce) != sealer.aead.NonceSize() {
		return nil, errors.New("配置密文的随机数长度无效")
	}
	return sealer.aead.Open(nil, nonce, ciphertext, nil)
}

func newKeySealer(key []byte) (configSealer, error) {
	if len(key) != dataKeyLength {
		return nil, errors.New("数据密钥必须为 32 字节")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return gcmSealer{aead: aead}, nil
}

func newSealer() (configSealer, error) {
	encoded, err := keyring.Get(keyringService, keyringAccount)
	if err == nil {
		key, decodeErr := base64.StdEncoding.Strict().DecodeString(encoded)
		if decodeErr != nil || len(key) != dataKeyLength {
			return nil, errors.New("系统凭据库中的数据密钥无效")
		}
		return newKeySealer(key)
	}
	if !errors.Is(err, keyring.ErrNotFound) {
		return nil, errKeyringUnavailable
	}
	key := make([]byte, dataKeyLength)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	if err := keyring.Set(keyringService, keyringAccount, base64.StdEncoding.EncodeToString(key)); err != nil {
		return nil, errKeyringUnavailable
	}
	return newKeySealer(key)
}

type sealedConfig struct {
	Version int    `json:"version"`
	Nonce   string `json:"nonce"`
	Payload string `json:"payload"`
}

type storedCredential struct {
	Password   string `json:"password,omitempty"`
	PrivateKey string `json:"private_key,omitempty"`
	Passphrase string `json:"passphrase,omitempty"`
}

func (secret storedCredential) empty() bool {
	return secret.Password == "" && secret.PrivateKey == "" && secret.Passphrase == ""
}

func (secret storedCredential) credential(method string) (sshCredential, error) {
	return sshLoginInput{Password: secret.Password, PrivateKey: secret.PrivateKey, Passphrase: secret.Passphrase}.credential(method)
}

func (file sealedConfig) decrypt(sealer configSealer) ([]byte, error) {
	if file.Version != sealedConfigVersion {
		return nil, errors.New("不支持的本地配置版本")
	}
	nonce, err := base64.StdEncoding.Strict().DecodeString(file.Nonce)
	if err != nil {
		return nil, errors.New("本地配置的随机数无效")
	}
	ciphertext, err := base64.StdEncoding.Strict().DecodeString(file.Payload)
	if err != nil {
		return nil, errors.New("本地配置密文无效")
	}
	return sealer.Open(nonce, ciphertext)
}

func sealConfig(sealer configSealer, plaintext []byte) (sealedConfig, error) {
	nonce, ciphertext, err := sealer.Seal(plaintext)
	if err != nil {
		return sealedConfig{}, err
	}
	return sealedConfig{
		Version: sealedConfigVersion,
		Nonce:   base64.StdEncoding.EncodeToString(nonce),
		Payload: base64.StdEncoding.EncodeToString(ciphertext),
	}, nil
}
