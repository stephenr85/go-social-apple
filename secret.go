package apple

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"sync"
	"time"
)

// MaxSecretLifetime is the longest Apple accepts a client secret for: six
// months, 15777000 seconds.
const MaxSecretLifetime = 15777000 * time.Second

// MinSecretLifetime is the shortest lifetime a client secret is signed for, so
// its expiry, in whole seconds, always follows its issue.
const MinSecretLifetime = time.Minute

// DefaultSecretLifetime is how long a client secret is signed for when
// [Config.SecretLifetime] is zero.
const DefaultSecretLifetime = 24 * time.Hour

// A ClientSecret signs the client secret Apple's token endpoint asks for: a JWT
// signed with ES256 by the app's key, naming the team as its issuer and the
// client as its subject. It keeps the last one it signed and signs a new one
// when the last tenth of its lifetime begins, so a secret it returns is never
// about to expire. It is safe for concurrent use.
type ClientSecret struct {
	teamID, keyID, clientID string
	key                     *ecdsa.PrivateKey
	lifetime                time.Duration

	mu      sync.Mutex
	signed  string
	renewAt time.Time
}

// NewClientSecret returns a ClientSecret for the team, the key's id, the
// client (the Services ID) and the key itself, the contents of the .p8 file
// Apple gives once (a PEM block holding a PKCS #8 P-256 key). A zero lifetime
// is [DefaultSecretLifetime]; a lifetime under [MinSecretLifetime], over
// [MaxSecretLifetime] or not whole seconds is refused.
func NewClientSecret(teamID, keyID, clientID string, p8 []byte, lifetime time.Duration) (*ClientSecret, error) {
	switch {
	case teamID == "":
		return nil, errors.New("apple: the team id is empty")
	case keyID == "":
		return nil, errors.New("apple: the key id is empty")
	case clientID == "":
		return nil, errors.New("apple: the client id is empty")
	case lifetime < 0 || lifetime > MaxSecretLifetime:
		return nil, fmt.Errorf("apple: a client secret lives at most %s, not %s", MaxSecretLifetime, lifetime)
	case lifetime != 0 && lifetime < MinSecretLifetime:
		return nil, fmt.Errorf("apple: a client secret lives at least %s, not %s", MinSecretLifetime, lifetime)
	case lifetime%time.Second != 0:
		return nil, fmt.Errorf("apple: a client secret's lifetime is whole seconds, not %s", lifetime)
	}
	if lifetime == 0 {
		lifetime = DefaultSecretLifetime
	}
	key, err := parseP8(p8)
	if err != nil {
		return nil, err
	}

	return &ClientSecret{teamID: teamID, keyID: keyID, clientID: clientID, key: key, lifetime: lifetime}, nil
}

func parseP8(p8 []byte) (*ecdsa.PrivateKey, error) {
	block, _ := pem.Decode(p8)
	if block == nil {
		return nil, errors.New("apple: the private key is not a PEM block")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("apple: the private key is not PKCS #8: %w", err)
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok || key.Curve != elliptic.P256() {
		return nil, errors.New("apple: the private key is not a P-256 key")
	}

	return key, nil
}

// Token returns a client secret valid at now, signing a new one when the one it
// keeps has entered the last tenth of its lifetime.
func (s *ClientSecret) Token(now time.Time) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.signed != "" && now.Before(s.renewAt) {
		return s.signed, nil
	}
	issued := now.Truncate(time.Second)
	expires := issued.Add(s.lifetime)
	signed, err := s.sign(issued, expires)
	if err != nil {
		return "", err
	}
	s.signed, s.renewAt = signed, expires.Add(-s.lifetime/10)

	return signed, nil
}

func (s *ClientSecret) sign(issued, expires time.Time) (string, error) {
	header, err := json.Marshal(map[string]string{"alg": "ES256", "kid": s.keyID, "typ": "JWT"})
	if err != nil {
		return "", err
	}
	claims, err := json.Marshal(map[string]any{
		"iss": s.teamID,
		"iat": issued.Unix(),
		"exp": expires.Unix(),
		"aud": Issuer,
		"sub": s.clientID,
	})
	if err != nil {
		return "", err
	}
	input := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(claims)
	digest := sha256.Sum256([]byte(input))
	r, sig, err := ecdsa.Sign(rand.Reader, s.key, digest[:])
	if err != nil {
		return "", fmt.Errorf("apple: signing the client secret: %w", err)
	}
	// A JWS ES256 signature is r and s, each 32 bytes, not ASN.1.
	raw := make([]byte, 64)
	r.FillBytes(raw[:32])
	sig.FillBytes(raw[32:])

	return input + "." + base64.RawURLEncoding.EncodeToString(raw), nil
}
