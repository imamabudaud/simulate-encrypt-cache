package main

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"fmt"
	"os"

	"github.com/hashicorp/vault/api"
)

type Encryptor struct {
	key []byte
}

func NewEncryptor(key string) *Encryptor {
	keyBytes := make([]byte, 32)
	copy(keyBytes, []byte(key))
	return &Encryptor{key: keyBytes}
}

func (e *Encryptor) Decrypt(ciphertext string) (string, error) {
	data, err := base64.StdEncoding.DecodeString(ciphertext)
	if err != nil {
		return "", err
	}

	block, err := aes.NewCipher(e.key)
	if err != nil {
		return "", err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}

	nonceSize := gcm.NonceSize()
	if len(data) < nonceSize {
		return "", err
	}

	nonce, ciphertextBytes := data[:nonceSize], data[nonceSize:]
	plaintext, err := gcm.Open(nil, nonce, ciphertextBytes, nil)
	if err != nil {
		return "", err
	}

	return string(plaintext), nil
}

type VaultDecryptor struct {
	client *api.Client
}

func NewVaultDecryptor() (*VaultDecryptor, error) {
	config := api.DefaultConfig()
	config.Address = os.Getenv("VAULT_ADDR")

	client, err := api.NewClient(config)
	if err != nil {
		return nil, err
	}

	client.SetToken("myroot")

	return &VaultDecryptor{client: client}, nil
}

func (v *VaultDecryptor) Decrypt(ciphertext string) (string, error) {
	secret, err := v.client.Logical().Write("transit/decrypt/cache-key", map[string]interface{}{
		"ciphertext": ciphertext,
	})
	if err != nil {
		return "", err
	}

	encodedPlaintext, ok := secret.Data["plaintext"].(string)
	if !ok {
		return "", fmt.Errorf("invalid response from vault")
	}

	// Decode the base64 encoded plaintext
	plaintext, err := base64.StdEncoding.DecodeString(encodedPlaintext)
	if err != nil {
		return "", fmt.Errorf("failed to decode plaintext: %v", err)
	}

	return string(plaintext), nil
}
