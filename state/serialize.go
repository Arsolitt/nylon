package state

import (
	"encoding/base64"
	"fmt"
)

func (k NyPrivateKey) MarshalText() ([]byte, error) {
	return []byte(base64.StdEncoding.EncodeToString(k[:])), nil
}
func (k NyPublicKey) MarshalText() ([]byte, error) {
	return []byte(base64.StdEncoding.EncodeToString(k[:])), nil
}
func (k *NyPrivateKey) UnmarshalText(text []byte) error {
	data, err := base64.StdEncoding.DecodeString(string(text))
	if err != nil {
		return fmt.Errorf("failed to decode private key: %w", err)
	}
	if len(data) != len(k[:]) {
		return fmt.Errorf("invalid key length: got %d bytes, want %d", len(data), len(k[:]))
	}
	copy(k[:], data)
	return nil
}
func (k *NyPublicKey) UnmarshalText(text []byte) error {
	data, err := base64.StdEncoding.DecodeString(string(text))
	if err != nil {
		return fmt.Errorf("failed to decode public key (%s): %w", text, err)
	}
	if len(data) != len(k[:]) {
		return fmt.Errorf("invalid key length: got %d bytes, want %d", len(data), len(k[:]))
	}
	copy(k[:], data)
	return nil
}
