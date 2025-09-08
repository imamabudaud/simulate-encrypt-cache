package main

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"fmt"
	"os"

	"github.com/hashicorp/vault/api"
)

type VaultDataKeyDecryptor struct {
	client *api.Client
}

func NewVaultDataKeyDecryptor() (*VaultDataKeyDecryptor, error) {
	config := api.DefaultConfig()
	config.Address = os.Getenv("VAULT_ADDR")

	client, err := api.NewClient(config)
	if err != nil {
		return nil, err
	}

	client.SetToken("myroot")

	return &VaultDataKeyDecryptor{client: client}, nil
}

func (v *VaultDataKeyDecryptor) Decrypt(envelopeData *struct {
	Ciphertext   string `json:"ciphertext"`
	EncryptedKey string `json:"encrypted_key"`
	KeyVersion   int    `json:"key_version"`
}) (string, error) {
	// Step 1: Decrypt the data key using Vault
	secret, err := v.client.Logical().Write("transit/decrypt/cache-key", map[string]interface{}{
		"ciphertext": envelopeData.EncryptedKey,
	})
	if err != nil {
		return "", fmt.Errorf("failed to decrypt data key: %v", err)
	}

	plaintextKey, ok := secret.Data["plaintext"].(string)
	if !ok {
		return "", fmt.Errorf("invalid plaintext key response from vault")
	}

	// Step 2: Decode the base64 encoded plaintext key
	keyBytes, err := base64.StdEncoding.DecodeString(plaintextKey)
	if err != nil {
		return "", fmt.Errorf("failed to decode plaintext key: %v", err)
	}

	// Step 3: Decrypt data locally using AES-GCM
	plaintext, err := v.decryptWithAES(envelopeData.Ciphertext, keyBytes)
	if err != nil {
		return "", fmt.Errorf("failed to decrypt data locally: %v", err)
	}

	return plaintext, nil
}

// decryptWithAES decrypts data using AES-GCM
func (v *VaultDataKeyDecryptor) decryptWithAES(ciphertext string, key []byte) (string, error) {
	data, err := base64.StdEncoding.DecodeString(ciphertext)
	if err != nil {
		return "", err
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}

	nonceSize := gcm.NonceSize()
	if len(data) < nonceSize {
		return "", fmt.Errorf("ciphertext too short")
	}

	nonce, ciphertextBytes := data[:nonceSize], data[nonceSize:]
	plaintext, err := gcm.Open(nil, nonce, ciphertextBytes, nil)
	if err != nil {
		return "", err
	}

	return string(plaintext), nil
}
