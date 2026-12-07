package crypto

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

const (
	AlgEd25519 = "Ed25519"
	AlgMLDSA65 = "ML-DSA-65"

	SigningProfileDual = "dual:ed25519+ml-dsa-65"

	SignatureBasisDualVerified       = "dual-verified"
	SignatureBasisSingleVerified     = "single-verified"
	SignatureBasisDualRequired       = "dual-required"
	SignatureBasisDualMissingMLDSA   = "dual-missing-mldsa"
	SignatureBasisDualMissingEd25519 = "dual-missing-ed25519"
	SignatureBasisDualInvalidMLDSA   = "dual-invalid-mldsa"
	SignatureBasisDualInvalidEd25519 = "dual-invalid-ed25519"
	SignatureBasisSingleInvalid      = "single-invalid"
	SignatureBasisUnsupportedProfile = "unsupported-signing-profile"

	PayloadTypeDelegationV1    = "application/vnd.g1.heartbeat.delegation.v1+json"
	PayloadTypeRegistryEntryV1 = "application/vnd.g1.heartbeat.registry-entry.v1+json"
	PayloadTypeStandingClassV1 = "application/vnd.g1.heartbeat.standing-class.v1+json"
)

// MLDSAKeyPair holds a final FIPS 204 ML-DSA-65 signing keypair.
type MLDSAKeyPair struct {
	KeyID      string
	PrivateKey *mldsa65.PrivateKey
	PublicKey  *mldsa65.PublicKey
	PublicRaw  []byte
}

// MLDSAKeyThumbprint returns a deterministic SHA-256 thumbprint for an ML-DSA-65 public key.
func MLDSAKeyThumbprint(pubRaw []byte) string {
	sum := sha256.Sum256(pubRaw)
	return "mldsa65:" + hex.EncodeToString(sum[:8])
}

// GenerateMLDSAKeyPair creates a fresh FIPS 204 ML-DSA-65 keypair.
func GenerateMLDSAKeyPair() (*MLDSAKeyPair, error) {
	pub, priv, err := mldsa65.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ml-dsa-65 keypair: %w", err)
	}
	pubRaw, err := pub.MarshalBinary()
	if err != nil {
		return nil, fmt.Errorf("marshal ml-dsa-65 pubkey: %w", err)
	}
	return &MLDSAKeyPair{
		KeyID:      MLDSAKeyThumbprint(pubRaw),
		PrivateKey: priv,
		PublicKey:  pub,
		PublicRaw:  pubRaw,
	}, nil
}

// LoadOrCreateMLDSAKeyPair loads raw 4032-byte ML-DSA-65 private key bytes from path or creates one.
func LoadOrCreateMLDSAKeyPair(path string) (*MLDSAKeyPair, error) {
	if path == "" {
		return GenerateMLDSAKeyPair()
	}
	data, err := os.ReadFile(path)
	if err == nil {
		raw, decErr := base64.StdEncoding.DecodeString(string(data))
		if decErr != nil {
			raw = data
		}
		var sk mldsa65.PrivateKey
		if uErr := sk.UnmarshalBinary(raw); uErr != nil {
			return nil, fmt.Errorf("parse ml-dsa-65 private key %s: %w", path, uErr)
		}
		pk := sk.Public().(*mldsa65.PublicKey)
		pubRaw, mErr := pk.MarshalBinary()
		if mErr != nil {
			return nil, mErr
		}
		return &MLDSAKeyPair{
			KeyID:      MLDSAKeyThumbprint(pubRaw),
			PrivateKey: &sk,
			PublicKey:  pk,
			PublicRaw:  pubRaw,
		}, nil
	}
	if !os.IsNotExist(err) {
		return nil, fmt.Errorf("read ml-dsa-65 signing key %s: %w", path, err)
	}
	kp, err := GenerateMLDSAKeyPair()
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("mkdir for ml-dsa-65 signing key: %w", err)
	}
	if err := kp.SavePrivateKey(path); err != nil {
		return nil, err
	}
	return kp, nil
}

// SavePrivateKey writes the base64-encoded 4032-byte ML-DSA-65 private key atomically with 0600 perms.
func (kp *MLDSAKeyPair) SavePrivateKey(path string) error {
	raw, err := kp.PrivateKey.MarshalBinary()
	if err != nil {
		return err
	}
	encoded := []byte(base64.StdEncoding.EncodeToString(raw))
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, encoded, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// SignBytes signs raw bytes with final FIPS 204 ML-DSA-65 (ctx = "") and returns standard base64.
func (kp *MLDSAKeyPair) SignBytes(msg []byte) (string, error) {
	sig := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(kp.PrivateKey, msg, nil, true, sig); err != nil {
		return "", fmt.Errorf("ml-dsa-65 sign: %w", err)
	}
	return base64.StdEncoding.EncodeToString(sig), nil
}

// VerifyBytesMLDSA verifies a standard base64 (or rawurl) FIPS 204 ML-DSA-65 signature (ctx = "").
func VerifyBytesMLDSA(pub *mldsa65.PublicKey, msg []byte, sigB64 string) bool {
	if pub == nil {
		return false
	}
	sig, err := base64.StdEncoding.DecodeString(sigB64)
	if err != nil {
		sig, err = base64.RawURLEncoding.DecodeString(sigB64)
		if err != nil {
			return false
		}
	}
	if len(sig) != mldsa65.SignatureSize {
		return false
	}
	return mldsa65.Verify(pub, msg, nil, sig)
}

// DSSESignature is one signature entry in a DSSE v1.0 envelope.
type DSSESignature struct {
	KeyID string `json:"keyid"`
	Alg   string `json:"alg,omitempty"` // "Ed25519" or "ML-DSA-65"
	Sig   string `json:"sig"`           // standard base64
}

// DSSEEnvelope is a DSSE v1.0 envelope for Heartbeat durable records.
type DSSEEnvelope struct {
	PayloadType string          `json:"payloadType"`
	Payload     string          `json:"payload"` // standard base64
	Signatures  []DSSESignature `json:"signatures"`
}

// VerifyResult captures verified key IDs and the explicit signature_basis.
type VerifyResult struct {
	KeyID          string `json:"key_id,omitempty"`
	MLDSAKeyID     string `json:"mldsa_key_id,omitempty"`
	SigningProfile string `json:"signing_profile,omitempty"`
	SignatureBasis string `json:"signature_basis"`
}

// DSSEPAE computes DSSE v1.0 Pre-Authentication Encoding bytes.
func DSSEPAE(payloadType string, payload []byte) []byte {
	prefix := fmt.Sprintf("DSSEv1 %d %s %d ", len(payloadType), payloadType, len(payload))
	out := make([]byte, 0, len(prefix)+len(payload))
	out = append(out, []byte(prefix)...)
	out = append(out, payload...)
	return out
}

// SignDSSELegacy signs payloadBytes with Ed25519 only (for legacy verification tests).
func (kr *KeyRing) SignDSSELegacy(payloadType string, payloadBytes []byte) DSSEEnvelope {
	ed := kr.Active()
	pae := DSSEPAE(payloadType, payloadBytes)
	sig := ed25519.Sign(ed.PrivateKey, pae)
	return DSSEEnvelope{
		PayloadType: payloadType,
		Payload:     base64.StdEncoding.EncodeToString(payloadBytes),
		Signatures: []DSSESignature{
			{
				KeyID: ed.KeyID,
				Alg:   AlgEd25519,
				Sig:   base64.StdEncoding.EncodeToString(sig),
			},
		},
	}
}

// SignDSSEDual signs payloadBytes with both active Ed25519 and ML-DSA-65 keys.
func (kr *KeyRing) SignDSSEDual(payloadType string, payloadBytes []byte) (DSSEEnvelope, error) {
	ed := kr.Active()
	pq := kr.ActiveMLDSA()
	if ed == nil || pq == nil {
		return DSSEEnvelope{}, errors.New("dual signing requires active Ed25519 and ML-DSA-65 keypairs")
	}
	pae := DSSEPAE(payloadType, payloadBytes)
	edSig := ed25519.Sign(ed.PrivateKey, pae)
	pqSigB64, err := pq.SignBytes(pae)
	if err != nil {
		return DSSEEnvelope{}, err
	}
	return DSSEEnvelope{
		PayloadType: payloadType,
		Payload:     base64.StdEncoding.EncodeToString(payloadBytes),
		Signatures: []DSSESignature{
			{
				KeyID: ed.KeyID,
				Alg:   AlgEd25519,
				Sig:   base64.StdEncoding.EncodeToString(edSig),
			},
			{
				KeyID: pq.KeyID,
				Alg:   AlgMLDSA65,
				Sig:   pqSigB64,
			},
		},
	}, nil
}

func extractSigningProfile(payloadBytes []byte) string {
	var m map[string]any
	if err := json.Unmarshal(payloadBytes, &m); err != nil {
		return ""
	}
	if p, ok := m["signing_profile"].(string); ok {
		return p
	}
	return ""
}

func verifyEd25519AnyBase64(pub ed25519.PublicKey, msg []byte, sigB64 string) bool {
	sig, err := base64.StdEncoding.DecodeString(sigB64)
	if err != nil {
		sig, err = base64.RawURLEncoding.DecodeString(sigB64)
		if err != nil {
			return false
		}
	}
	if len(sig) != ed25519.SignatureSize {
		return false
	}
	return ed25519.Verify(pub, msg, sig)
}

// VerifyDSSEWithPolicy verifies a durable record DSSE envelope according to signing_profile and requireDual.
func (kr *KeyRing) VerifyDSSEWithPolicy(env DSSEEnvelope, requireDual bool) (VerifyResult, error) {
	if len(env.Signatures) == 0 {
		return VerifyResult{SignatureBasis: SignatureBasisSingleInvalid}, errors.New("DSSE envelope has no signatures")
	}
	payloadBytes, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		return VerifyResult{SignatureBasis: SignatureBasisSingleInvalid}, fmt.Errorf("invalid base64 payload: %w", err)
	}
	profile := extractSigningProfile(payloadBytes)
	pae := DSSEPAE(env.PayloadType, payloadBytes)

	resolveAlg := func(s DSSESignature) string {
		if s.Alg != "" {
			return s.Alg
		}
		if _, ok := kr.MLDSAPublicKeyByID(s.KeyID); ok {
			return AlgMLDSA65
		}
		return AlgEd25519
	}

	switch profile {
	case "":
		for _, s := range env.Signatures {
			if resolveAlg(s) != AlgEd25519 {
				continue
			}
			pub, ok := kr.PublicKeyByID(s.KeyID)
			if ok && verifyEd25519AnyBase64(pub, pae, s.Sig) {
				if requireDual {
					return VerifyResult{
						KeyID:          s.KeyID,
						SignatureBasis: SignatureBasisDualRequired,
					}, errors.New("require_dual policy enabled: legacy single-signed record rejected")
				}
				return VerifyResult{
					KeyID:          s.KeyID,
					SignatureBasis: SignatureBasisSingleVerified,
				}, nil
			}
		}
		return VerifyResult{SignatureBasis: SignatureBasisSingleInvalid}, errors.New("no valid Ed25519 signature found")

	case SigningProfileDual:
		var edSigs, pqSigs []DSSESignature
		for _, s := range env.Signatures {
			switch resolveAlg(s) {
			case AlgEd25519:
				edSigs = append(edSigs, s)
			case AlgMLDSA65:
				pqSigs = append(pqSigs, s)
			}
		}
		if len(edSigs) == 0 {
			return VerifyResult{SigningProfile: profile, SignatureBasis: SignatureBasisDualMissingEd25519}, errors.New("missing Ed25519 signature for dual profile")
		}
		if len(pqSigs) == 0 {
			return VerifyResult{SigningProfile: profile, SignatureBasis: SignatureBasisDualMissingMLDSA}, errors.New("missing ML-DSA-65 signature for dual profile")
		}
		var edKID string
		for _, s := range edSigs {
			if pub, ok := kr.PublicKeyByID(s.KeyID); ok && verifyEd25519AnyBase64(pub, pae, s.Sig) {
				edKID = s.KeyID
				break
			}
		}
		if edKID == "" {
			return VerifyResult{SigningProfile: profile, SignatureBasis: SignatureBasisDualInvalidEd25519}, errors.New("Ed25519 signature verification failed")
		}
		var pqKID string
		for _, s := range pqSigs {
			if pub, ok := kr.MLDSAPublicKeyByID(s.KeyID); ok && VerifyBytesMLDSA(pub, pae, s.Sig) {
				pqKID = s.KeyID
				break
			}
		}
		if pqKID == "" {
			return VerifyResult{KeyID: edKID, SigningProfile: profile, SignatureBasis: SignatureBasisDualInvalidMLDSA}, errors.New("ML-DSA-65 signature verification failed")
		}
		return VerifyResult{
			KeyID:          edKID,
			MLDSAKeyID:     pqKID,
			SigningProfile: profile,
			SignatureBasis: SignatureBasisDualVerified,
		}, nil

	default:
		return VerifyResult{SigningProfile: profile, SignatureBasis: SignatureBasisUnsupportedProfile}, fmt.Errorf("unsupported signing_profile %q", profile)
	}
}
