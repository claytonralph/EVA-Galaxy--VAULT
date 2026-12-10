// Package aegis contains experimental authenticated record primitives and synthetic tests.
package aegis

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/hex"
	"errors"
)

// SelfTest uses public fixed test values only. Never reuse these values for real encryption.
func SelfTest() error {
	block, err := aes.NewCipher(make([]byte, 32))
	if err != nil {
		return err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	nonce := make([]byte, gcm.NonceSize())
	// AES-256-GCM known-answer: all-zero key/IV, empty plaintext and AAD.
	expected, err := hex.DecodeString("530f8afbc74536b9a963b4f1c4cb738b")
	if err != nil {
		return err
	}
	sealed := gcm.Seal(nil, nonce, nil, nil)
	if !bytes.Equal(sealed, expected) {
		return errors.New("known-answer mismatch")
	}
	opened, err := gcm.Open(nil, nonce, sealed, nil)
	if err != nil || len(opened) != 0 {
		return errors.New("known-answer open failed")
	}
	sealed[0] ^= 1
	if _, err := gcm.Open(nil, nonce, sealed, nil); err == nil {
		return errors.New("modified tag accepted")
	}
	return nil
}
