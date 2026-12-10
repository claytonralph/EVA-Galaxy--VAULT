package aegis

import (
	"crypto/aes"
	"crypto/cipher"
	"errors"
)

// Internal, bounded, in-memory primitive. Not a wire format or file API.
// A future archive layer must own key lifetimes and enforce its usage budget.
const (
	maxRecordBytes  = 1 << 20
	maxContextBytes = 4096
	recordOverhead  = 28 // standard random-nonce GCM: 12-byte nonce + 16-byte tag
)

var errRecord = errors.New("AEGIS record rejected")

func recordAEAD(key []byte) (cipher.AEAD, error) {
	if len(key) != 32 {
		return nil, errRecord
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, errRecord
	}
	return cipher.NewGCMWithRandomNonce(block)
}

// sealRecord does not accept paths, streams, directories or caller-supplied nonces.
// Context must be supplied by a reviewed framing layer before production use.
func sealRecord(key, plaintext, context []byte) ([]byte, error) {
	if len(plaintext) > maxRecordBytes || len(context) > maxContextBytes {
		return nil, errRecord
	}
	aead, err := recordAEAD(key)
	if err != nil {
		return nil, errRecord
	}
	return aead.Seal(nil, nil, plaintext, context), nil
}

// openRecord returns no plaintext on rejection and does not modify input buffers.
func openRecord(key, record, context []byte) ([]byte, error) {
	if len(record) < recordOverhead || len(record) > maxRecordBytes+recordOverhead || len(context) > maxContextBytes {
		return nil, errRecord
	}
	aead, err := recordAEAD(key)
	if err != nil {
		return nil, errRecord
	}
	plain, err := aead.Open(nil, nil, record, context)
	if err != nil {
		return nil, errRecord
	}
	return plain, nil
}
