package crypto

import (
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// PublicKeyEntry represents a published Ed25519 verification key (active or retired-overlapping).
type PublicKeyEntry struct {
	KeyID        string `json:"key_id"`
	Algorithm    string `json:"algorithm"`
	PublicKeyPEM string `json:"public_key_pem"`
	Status       string `json:"status"` // "active" | "retired_verifying"
	CreatedAt    string `json:"created_at"`
	RetiredAt    string `json:"retired_at,omitempty"`
}

// KeyRing manages the active Ed25519 signing key plus overlapping retired public keys
// so in-flight grants and historical WORM evidence log segments continue to verify
// across rotations until they age out.
type KeyRing struct {
	mu       sync.RWMutex
	active   *KeyPair
	keyPath  string
	ringPath string
	pubKeys  map[string]ed25519.PublicKey
	entries  map[string]PublicKeyEntry
}

// NewKeyRing wraps an initial active KeyPair in a KeyRing.
func NewKeyRing(active *KeyPair, keyPath string) (*KeyRing, error) {
	kr := &KeyRing{
		active:  active,
		keyPath: keyPath,
		pubKeys: make(map[string]ed25519.PublicKey),
		entries: make(map[string]PublicKeyEntry),
	}
	if keyPath != "" {
		kr.ringPath = filepath.Join(filepath.Dir(keyPath), "keyring-pub.json")
		_ = kr.loadRetiredLocked()
	}
	if err := kr.registerActiveLocked(active); err != nil {
		return nil, err
	}
	_ = kr.persistPublicRingLocked()
	return kr, nil
}

// Active returns the current Ed25519 signing KeyPair.
func (kr *KeyRing) Active() *KeyPair {
	kr.mu.RLock()
	defer kr.mu.RUnlock()
	return kr.active
}

// PublicKeyByID looks up any active or retired-overlapping public key by KeyID.
func (kr *KeyRing) PublicKeyByID(keyID string) (ed25519.PublicKey, bool) {
	kr.mu.RLock()
	defer kr.mu.RUnlock()
	if keyID == "" {
		return kr.active.PublicKey, true
	}
	pub, ok := kr.pubKeys[keyID]
	return pub, ok
}

// PublishedKeys returns all active and retired-overlapping public keys for verifier discovery.
func (kr *KeyRing) PublishedKeys() []PublicKeyEntry {
	kr.mu.RLock()
	defer kr.mu.RUnlock()
	out := make([]PublicKeyEntry, 0, len(kr.entries))
	for _, e := range kr.entries {
		out = append(out, e)
	}
	return out
}

// Rotate generates a fresh Ed25519 active signing key, marks the previous active key
// as "retired_verifying" (overlapping publication), and persists the updated key files.
func (kr *KeyRing) Rotate() (oldKeyID, newKeyID string, err error) {
	kr.mu.Lock()
	defer kr.mu.Unlock()

	oldKeyID = kr.active.KeyID
	next, err := GenerateKeyPair()
	if err != nil {
		return "", "", err
	}
	if kr.keyPath != "" {
		pemBytes, err := next.PrivateKeyPEM()
		if err != nil {
			return "", "", err
		}
		tmp := kr.keyPath + ".tmp"
		if err := os.WriteFile(tmp, pemBytes, 0o600); err != nil {
			return "", "", fmt.Errorf("write rotated signing key: %w", err)
		}
		if err := os.Rename(tmp, kr.keyPath); err != nil {
			return "", "", fmt.Errorf("replace signing key: %w", err)
		}
	}

	if prev, ok := kr.entries[oldKeyID]; ok {
		prev.Status = "retired_verifying"
		prev.RetiredAt = time.Now().UTC().Format(time.RFC3339)
		kr.entries[oldKeyID] = prev
	}
	kr.active = next
	if err := kr.registerActiveLocked(next); err != nil {
		return "", "", err
	}
	_ = kr.persistPublicRingLocked()
	return oldKeyID, next.KeyID, nil
}

func (kr *KeyRing) registerActiveLocked(kp *KeyPair) error {
	pubPEM, err := kp.PublicKeyPEM()
	if err != nil {
		return err
	}
	kr.pubKeys[kp.KeyID] = kp.PublicKey
	kr.entries[kp.KeyID] = PublicKeyEntry{
		KeyID:        kp.KeyID,
		Algorithm:    "Ed25519",
		PublicKeyPEM: string(pubPEM),
		Status:       "active",
		CreatedAt:    time.Now().UTC().Format(time.RFC3339),
	}
	return nil
}

func (kr *KeyRing) loadRetiredLocked() error {
	if kr.ringPath == "" {
		return nil
	}
	data, err := os.ReadFile(kr.ringPath)
	if err != nil {
		return err
	}
	var list []PublicKeyEntry
	if err := json.Unmarshal(data, &list); err != nil {
		return err
	}
	for _, e := range list {
		pub, err := ParsePublicKeyPEM([]byte(e.PublicKeyPEM))
		if err != nil {
			continue
		}
		kr.pubKeys[e.KeyID] = pub
		kr.entries[e.KeyID] = e
	}
	return nil
}

func (kr *KeyRing) persistPublicRingLocked() error {
	if kr.ringPath == "" {
		return nil
	}
	list := make([]PublicKeyEntry, 0, len(kr.entries))
	for _, e := range kr.entries {
		list = append(list, e)
	}
	data, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	tmp := kr.ringPath + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, kr.ringPath)
}
