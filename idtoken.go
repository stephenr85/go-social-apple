package apple

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Issuer is the issuer of Apple's ID tokens and the audience of the client
// secret.
const Issuer = "https://appleid.apple.com"

// clockSkew is how far a token's times may be off from the server's clock.
const clockSkew = time.Minute

// DefaultKeysTTL is how long a [KeySet] keeps Apple's keys before it fetches
// them again.
const DefaultKeysTTL = 24 * time.Hour

// A KeySet holds Apple's public keys for ID tokens, fetched from its JWKS
// endpoint and kept for a time. A token signed with a key id it does not hold
// makes it fetch the keys once more before the token is refused, so a key
// Apple has just rotated in is found. It is safe for concurrent use.
type KeySet struct {
	url    string
	client *http.Client
	ttl    time.Duration

	mu      sync.Mutex
	keys    map[string]*rsa.PublicKey
	fetched time.Time
}

// NewKeySet returns a KeySet that fetches url with client (or
// http.DefaultClient) and keeps the keys for ttl (or [DefaultKeysTTL]).
func NewKeySet(url string, client *http.Client, ttl time.Duration) *KeySet {
	if client == nil {
		client = http.DefaultClient
	}
	if ttl <= 0 {
		ttl = DefaultKeysTTL
	}

	return &KeySet{url: url, client: client, ttl: ttl}
}

// key returns the key named kid, fetching the set when it is stale and once
// more when kid is not in it.
func (k *KeySet) key(ctx context.Context, kid string, now time.Time) (*rsa.PublicKey, error) {
	k.mu.Lock()
	defer k.mu.Unlock()

	fresh := false
	if k.keys == nil || now.Sub(k.fetched) >= k.ttl {
		if err := k.fetch(ctx, now); err != nil {
			return nil, err
		}
		fresh = true
	}
	if key, ok := k.keys[kid]; ok {
		return key, nil
	}
	if !fresh {
		if err := k.fetch(ctx, now); err != nil {
			return nil, err
		}
		if key, ok := k.keys[kid]; ok {
			return key, nil
		}
	}

	return nil, fmt.Errorf("the ID token's key %q is not one of Apple's keys", kid)
}

func (k *KeySet) fetch(ctx context.Context, now time.Time) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, k.url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	res, err := k.client.Do(req)
	if err != nil {
		return fmt.Errorf("fetching Apple's keys: %w", err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("reading Apple's keys: %w", err)
	}
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("Apple's keys answered HTTP %d", res.StatusCode)
	}
	var set struct {
		Keys []struct {
			Kty string `json:"kty"`
			Kid string `json:"kid"`
			N   string `json:"n"`
			E   string `json:"e"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(body, &set); err != nil {
		return fmt.Errorf("Apple's keys are not JSON: %w", err)
	}
	keys := map[string]*rsa.PublicKey{}
	for _, jwk := range set.Keys {
		if jwk.Kty != "RSA" || jwk.Kid == "" {
			continue
		}
		n, errN := base64.RawURLEncoding.DecodeString(jwk.N)
		e, errE := base64.RawURLEncoding.DecodeString(jwk.E)
		if errN != nil || errE != nil || len(e) == 0 || len(e) > 4 {
			continue
		}
		exponent := new(big.Int).SetBytes(e)
		keys[jwk.Kid] = &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(exponent.Int64())}
	}
	if len(keys) == 0 {
		return errors.New("Apple's keys hold no RSA key")
	}
	k.keys, k.fetched = keys, now

	return nil
}

// verifyIDToken checks token's signature against Apple's keys, its issuer,
// audience, times and nonce, and returns its claims. nonceHash is the
// SHA-256 of the nonce the login sent Apple. Any failed check is an error.
func verifyIDToken(ctx context.Context, keys *KeySet, token, clientID string, nonceHash []byte, now time.Time) (map[string]any, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errors.New("the ID token is not a JWT")
	}
	var header struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := decodeSegment(parts[0], &header); err != nil {
		return nil, fmt.Errorf("the ID token's header: %w", err)
	}
	if header.Alg != "RS256" {
		return nil, fmt.Errorf("the ID token is signed with %q, not RS256", header.Alg)
	}
	key, err := keys.key(ctx, header.Kid, now)
	if err != nil {
		return nil, err
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, errors.New("the ID token's signature is not base64url")
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], signature); err != nil {
		return nil, errors.New("the ID token's signature does not verify")
	}

	var claims map[string]any
	if err := decodeSegment(parts[1], &claims); err != nil {
		return nil, fmt.Errorf("the ID token's claims: %w", err)
	}
	if iss := text(claims, "iss"); iss != Issuer {
		return nil, fmt.Errorf("the ID token's issuer is %q", iss)
	}
	if !audienceHas(claims["aud"], clientID) {
		return nil, errors.New("the ID token is not for this client")
	}
	exp, ok := unix(claims["exp"])
	if !ok {
		return nil, errors.New("the ID token has no expiry")
	}
	if !now.Before(exp.Add(clockSkew)) {
		return nil, fmt.Errorf("the ID token expired at %s", exp.UTC().Format(time.RFC3339))
	}
	if iat, ok := unix(claims["iat"]); ok && iat.After(now.Add(clockSkew)) {
		return nil, errors.New("the ID token was issued in the future")
	}
	nonce := text(claims, "nonce")
	sum := sha256.Sum256([]byte(nonce))
	if nonce == "" || subtle.ConstantTimeCompare(sum[:], nonceHash) != 1 {
		return nil, errors.New("the ID token's nonce is not this login's")
	}
	if text(claims, "sub") == "" {
		return nil, errors.New("the ID token has no sub")
	}

	return claims, nil
}

func decodeSegment(segment string, dst any) error {
	raw, err := base64.RawURLEncoding.DecodeString(segment)
	if err != nil {
		return errors.New("not base64url")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()

	return decoder.Decode(dst)
}

func audienceHas(aud any, clientID string) bool {
	switch aud := aud.(type) {
	case string:
		return aud == clientID
	case []any:
		for _, one := range aud {
			if one == clientID {
				return true
			}
		}
	}

	return false
}

func unix(value any) (time.Time, bool) {
	number, ok := value.(json.Number)
	if !ok {
		return time.Time{}, false
	}
	seconds, err := number.Int64()
	if err != nil {
		return time.Time{}, false
	}

	return time.Unix(seconds, 0), true
}

func text(values map[string]any, name string) string {
	value, _ := values[name].(string)

	return value
}
