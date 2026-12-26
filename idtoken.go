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
// Apple has just rotated in is found. It is safe for concurrent use: one fetch
// runs at a time, and a lookup of a key it holds never waits for one.
type KeySet struct {
	url    string
	client *http.Client
	ttl    time.Duration

	// fetching is held for the whole of a fetch; mu only while the fields
	// below are read or written, never across a request.
	fetching sync.Mutex
	mu       sync.Mutex
	keys     map[string]*rsa.PublicKey
	fetched  time.Time
	fetches  uint64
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
	keys, seen := k.keys, k.fetches
	stale := keys == nil || now.Sub(k.fetched) >= k.ttl
	k.mu.Unlock()

	if key, ok := keys[kid]; ok && !stale {
		return key, nil
	}
	keys, err := k.refresh(ctx, seen, now)
	if err != nil {
		return nil, err
	}
	if key, ok := keys[kid]; ok {
		return key, nil
	}

	return nil, fmt.Errorf("the ID token's key %q is not one of Apple's keys", kid)
}

// refresh fetches the keys, unless another call fetched them after the caller
// read fetch number seen, and returns them.
func (k *KeySet) refresh(ctx context.Context, seen uint64, now time.Time) (map[string]*rsa.PublicKey, error) {
	k.fetching.Lock()
	defer k.fetching.Unlock()

	k.mu.Lock()
	if k.fetches != seen {
		keys := k.keys
		k.mu.Unlock()

		return keys, nil
	}
	k.mu.Unlock()

	keys, err := k.fetch(ctx)
	if err != nil {
		return nil, err
	}
	k.mu.Lock()
	k.keys, k.fetched = keys, now
	k.fetches++
	k.mu.Unlock()

	return keys, nil
}

func (k *KeySet) fetch(ctx context.Context) (map[string]*rsa.PublicKey, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, k.url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	res, err := k.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetching Apple's keys: %w", err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("reading Apple's keys: %w", err)
	}
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("Apple's keys answered HTTP %d", res.StatusCode)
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
		return nil, fmt.Errorf("Apple's keys are not JSON: %w", err)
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
		return nil, errors.New("Apple's keys hold no RSA key")
	}
	return keys, nil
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
	if !audienceIs(claims["aud"], clientID) {
		return nil, errors.New("the ID token's audience is not this client alone")
	}
	if azp, present := claims["azp"]; present && azp != clientID {
		return nil, errors.New("the ID token's authorized party is not this client")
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

// audienceIs reports whether aud names clientID and nothing else: the string
// itself, or an array of that one string. An array with any other entry is a
// token meant for others too, and is refused.
func audienceIs(aud any, clientID string) bool {
	switch aud := aud.(type) {
	case string:
		return aud == clientID
	case []any:
		return len(aud) == 1 && aud[0] == clientID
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
