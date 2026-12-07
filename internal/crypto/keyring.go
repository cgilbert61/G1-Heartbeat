package crypto

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

// PublicKeyEntry represents a published verification key (Ed25519 + paired ML-DSA-65, active or retired-overlapping).
type PublicKeyEntry struct {
	KeyID             string `json:"key_id"`
	Algorithm         string `json:"algorithm"`
	PublicKeyPEM      string `json:"public_key_pem,omitempty"`
	MLDSAKeyID        string `json:"mldsa_key_id,omitempty"`
	MLDSAAlgorithm    string `json:"mldsa_algorithm,omitempty"`
	MLDSAPublicKeyB64 string `json:"mldsa_public_key_b64,omitempty"` // raw base64 1952-byte ML-DSA-65 public key
	Status            string `json:"status"`                         // "active" | "retired_verifying"
	CreatedAt         string `json:"created_at"`
	RetiredAt         string `json:"retired_at,omitempty"`
}

// KeyRing manages the active Ed25519 + ML-DSA-65 signing keys plus overlapping retired public keys
// so in-flight grants, durable records, and historical WORM evidence log segments continue to verify
// across rotations until they age out.
type KeyRing struct {
	mu           sync.RWMutex
	active       *KeyPair
	activeMLDSA  *MLDSAKeyPair
	keyPath      string
	mldsaKeyPath string
	ringPath     string
	pubKeys      map[string]ed25519.PublicKey
	mldsaPubKeys map[string]*mldsa65.PublicKey
	entries      map[string]PublicKeyEntry
}

// NewKeyRing wraps an initial active KeyPair in a dual-capable KeyRing (Ed25519 + ML-DSA-65).
func NewKeyRing(active *KeyPair, keyPath string) (*KeyRing, error) {
	kr := &KeyRing{
		active:       active,
		keyPath:      keyPath,
		pubKeys:      make(map[string]ed25519.PublicKey),
		mldsaPubKeys: make(map[string]*mldsa65.PublicKey),
		entries:      make(map[string]PublicKeyEntry),
	}
	if keyPath != "" {
		kr.ringPath = filepath.Join(filepath.Dir(keyPath), "keyring-pub.json")
		kr.mldsaKeyPath = keyPath + ".mldsa65"
		_ = kr.loadRetiredLocked()
	}
	mldsaKP, err := LoadOrCreateMLDSAKeyPair(kr.mldsaKeyPath)
	if err != nil {
		return nil, err
	}
	kr.activeMLDSA = mldsaKP
	if err := kr.registerActiveLocked(active, mldsaKP); err != nil {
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

// ActiveMLDSA returns the current ML-DSA-65 signing KeyPair.
func (kr *KeyRing) ActiveMLDSA() *MLDSAKeyPair {
	kr.mu.RLock()
	defer kr.mu.RUnlock()
	return kr.activeMLDSA
}

// PublicKeyByID looks up any active or retired-overlapping Ed25519 public key by KeyID.
func (kr *KeyRing) PublicKeyByID(keyID string) (ed25519.PublicKey, bool) {
	kr.mu.RLock()
	defer kr.mu.RUnlock()
	if keyID == "" {
		return kr.active.PublicKey, true
	}
	pub, ok := kr.pubKeys[keyID]
	return pub, ok
}

// MLDSAPublicKeyByID looks up any active or retired-overlapping ML-DSA-65 public key by KeyID.
func (kr *KeyRing) MLDSAPublicKeyByID(keyID string) (*mldsa65.PublicKey, bool) {
	kr.mu.RLock()
	defer kr.mu.RUnlock()
	if keyID == "" && kr.activeMLDSA != nil {
		return kr.activeMLDSA.PublicKey, true
	}
	pub, ok := kr.mldsaPubKeys[keyID]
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

// Rotate generates fresh Ed25519 and ML-DSA-65 active signing keys, marks the previous active keys
// as "retired_verifying" (overlapping publication), and persists the updated key files.
func (kr *KeyRing) Rotate() (oldKeyID, newKeyID string, err error) {
	kr.mu.Lock()
	defer kr.mu.Unlock()

	oldKeyID = kr.active.KeyID
	next, err := GenerateKeyPair()
	if err != nil {
		return "", "", err
	}
	nextMLDSA, err := GenerateMLDSAKeyPair()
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
	if kr.mldsaKeyPath != "" {
		if err := nextMLDSA.SavePrivateKey(kr.mldsaKeyPath); err != nil {
			return "", "", fmt.Errorf("write rotated ml-dsa-65 signing key: %w", err)
		}
	}

	nowStr := time.Now().UTC().Format(time.RFC3339)
	if prev, ok := kr.entries[oldKeyID]; ok {
		prev.Status = "retired_verifying"
		prev.RetiredAt = nowStr
		kr.entries[oldKeyID] = prev
	}
	kr.active = next
	kr.activeMLDSA = nextMLDSA
	if err := kr.registerActiveLocked(next, nextMLDSA); err != nil {
		return "", "", err
	}
	_ = kr.persistPublicRingLocked()
	return oldKeyID, next.KeyID, nil
}

func (kr *KeyRing) registerActiveLocked(kp *KeyPair, pq *MLDSAKeyPair) error {
	pubPEM, err := kp.PublicKeyPEM()
	if err != nil {
		return err
	}
	kr.pubKeys[kp.KeyID] = kp.PublicKey
	entry := PublicKeyEntry{
		KeyID:        kp.KeyID,
		Algorithm:    AlgEd25519,
		PublicKeyPEM: string(pubPEM),
		Status:       "active",
		CreatedAt:    time.Now().UTC().Format(time.RFC3339),
	}
	if pq != nil {
		kr.mldsaPubKeys[pq.KeyID] = pq.PublicKey
		entry.MLDSAKeyID = pq.KeyID
		entry.MLDSAAlgorithm = AlgMLDSA65
		entry.MLDSAPublicKeyB64 = base64.StdEncoding.EncodeToString(pq.PublicRaw)
	}
	kr.entries[kp.KeyID] = entry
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
		if e.MLDSAKeyID != "" && e.MLDSAPublicKeyB64 != "" {
			if raw, err := base64.StdEncoding.DecodeString(e.MLDSAPublicKeyB64); err == nil {
				var pk mldsa65.PublicKey
				if err := pk.UnmarshalBinary(raw); err == nil {
					kr.mldsaPubKeys[e.MLDSAKeyID] = &pk
				}
			}
		}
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
