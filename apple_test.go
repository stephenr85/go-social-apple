package apple

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/auth/social"
	"go.laravel.com/config"
	"go.laravel.com/laraveltest"
	"go.laravel.com/middleware"
	"go.laravel.com/routing"
	"go.laravel.com/web"
	"go.laravel.com/webtest"
)

// Every key here is made by the test; no key is kept in the repository.

func p8Key(t *testing.T) (*ecdsa.PrivateKey, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}

	return key, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

var (
	rsaOnce sync.Once
	rsaKeys []*rsa.PrivateKey
)

// rsaKey returns one of four RSA keys made once for the test binary.
func rsaKey(t *testing.T, i int) *rsa.PrivateKey {
	t.Helper()
	rsaOnce.Do(func() {
		for range 4 {
			key, err := rsa.GenerateKey(rand.Reader, 2048)
			if err != nil {
				panic(err)
			}
			rsaKeys = append(rsaKeys, key)
		}
	})

	return rsaKeys[i]
}

func segment(value any) string {
	raw, _ := json.Marshal(value)

	return base64.RawURLEncoding.EncodeToString(raw)
}

func signRS256(key *rsa.PrivateKey, header, claims map[string]any) string {
	input := segment(header) + "." + segment(claims)
	digest := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		panic(err)
	}

	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// fakeApple answers Apple's token and keys endpoints. It checks the exchange's
// client secret against the app's public key, and signs the ID token with the
// key named by signKid, with the claims its tweak changes.
type fakeApple struct {
	t        *testing.T
	server   *httptest.Server
	secretOf *ecdsa.PublicKey

	mu        sync.Mutex
	published map[string]*rsa.PrivateKey
	signKid   string
	signWith  *rsa.PrivateKey
	alg       string
	nonce     string
	tweak     func(claims map[string]any)
	exchanged url.Values
	secret    map[string]any
	keyFetch  atomic.Int32
}

func newFakeApple(t *testing.T, secretOf *ecdsa.PublicKey) *fakeApple {
	f := &fakeApple{t: t, secretOf: secretOf, published: map[string]*rsa.PrivateKey{"k1": rsaKey(t, 0)}, signKid: "k1", alg: "RS256"}
	f.server = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.server.Close)

	return f
}

func (f *fakeApple) serve(w http.ResponseWriter, req *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch req.URL.Path {
	case "/auth/keys":
		f.keyFetch.Add(1)
		var keys []map[string]string
		for kid, key := range f.published {
			keys = append(keys, map[string]string{
				"kty": "RSA", "kid": kid, "use": "sig", "alg": "RS256",
				"n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
				"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
			})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": keys})
	case "/auth/token":
		_ = req.ParseForm()
		f.exchanged = req.PostForm
		f.secret = f.checkSecret(req.PostForm.Get("client_secret"))
		if req.PostForm.Get("code") != "the-code" || req.PostForm.Get("grant_type") != "authorization_code" || f.secret == nil {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid_grant"})

			return
		}
		now := time.Now()
		claims := map[string]any{
			"iss": Issuer, "aud": "com.example.web", "sub": "001234.abcd",
			"iat": now.Unix(), "exp": now.Add(10 * time.Minute).Unix(),
			"nonce": f.nonce, "email": "ada@privaterelay.appleid.com", "email_verified": "true",
			"is_private_email": "true",
		}
		if f.tweak != nil {
			f.tweak(claims)
		}
		signer := f.signWith
		if signer == nil {
			signer = f.published[f.signKid]
			if signer == nil {
				signer = rsaKey(f.t, 3)
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "access-1", "refresh_token": "refresh-1", "expires_in": 3600, "token_type": "Bearer",
			"id_token": signRS256(signer, map[string]any{"alg": f.alg, "kid": f.signKid}, claims),
		})
	default:
		http.NotFound(w, req)
	}
}

// checkSecret verifies the client secret as Apple would and returns its
// claims, or nil.
func (f *fakeApple) checkSecret(secret string) map[string]any {
	parts := strings.Split(secret, ".")
	if len(parts) != 3 {
		return nil
	}
	var header map[string]any
	var claims map[string]any
	if decodeSegment(parts[0], &header) != nil || decodeSegment(parts[1], &claims) != nil || header["alg"] != "ES256" || header["kid"] != "KEY123" {
		return nil
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sig) != 64 {
		return nil
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if !ecdsa.Verify(f.secretOf, digest[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		return nil
	}

	return claims
}

func (f *fakeApple) set(change func(f *fakeApple)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	change(f)
}

type harness struct {
	t      *testing.T
	fake   *fakeApple
	client *laraveltest.Client
	// shift moves the package's clock, not Apple's.
	shift atomic.Int64
	// sessionCookie is the name of the app's session cookie.
	sessionCookie string
	// loginCookie is the login cookie as the browser holds it, encrypted,
	// followed across the redirect, Apple's POST and the continue route.
	loginCookie string
	// mutate, when set, changes each Login the continue route returns before
	// it answers, as an app might.
	mutate func(login *Login)
}

// continued is the continue route's answer in the tests: the login, and what
// the app's session held when the route ran.
type continued struct {
	Login *Login `json:"login"`
	Mark  any    `json:"mark"`
}

func newHarness(t *testing.T, change ...func(cfg *config.Config)) *harness {
	t.Helper()
	key, p8 := p8Key(t)
	fake := newFakeApple(t, &key.PublicKey)
	h := &harness{t: t, fake: fake}
	signIn, err := New(Config{
		Now:      func() time.Time { return time.Now().Add(time.Duration(h.shift.Load())) },
		ClientID: "com.example.web", TeamID: "TEAM123", KeyID: "KEY123", PrivateKey: p8,
		HTTPClient: fake.server.Client(),
		TokenURL:   fake.server.URL + "/auth/token",
		KeysURL:    fake.server.URL + "/auth/keys",
	})
	if err != nil {
		t.Fatal(err)
	}
	routes := func(route *routing.Router, cfg *config.Config) {
		h.sessionCookie = cfg.Session.Cookie
		route.Get("/mark", func(r *web.Request) *web.Response {
			r.Session().Put("mark", "kept")

			return web.NoContent()
		})
		route.Get("/auth/apple/redirect", func(r *web.Request) *web.Response {
			return signIn.Redirect(r, r.URL.Query().Get("return"))
		})
		route.Post("/auth/apple/callback", signIn.Callback).
			Without(middleware.StartSession{}, middleware.ValidateCSRFToken{})
		route.Post("/auth/apple/callback-with-session", signIn.Callback)
		route.Get("/auth/apple/continue", func(r *web.Request) *web.Response {
			login, err := signIn.User(r)
			if err != nil {
				return Clear(web.Fail(err))
			}
			if h.mutate != nil {
				h.mutate(login)
			}

			return Clear(web.JSON(continued{Login: login, Mark: r.Session().Get("mark")}))
		})
	}
	cfg := laraveltest.Config()
	for _, change := range change {
		change(cfg)
	}
	h.client = laraveltest.New(t, laravel.Options{
		Config: cfg,
		Routes: laravel.Routes{Web: routes},
		Middleware: func(m *laravel.Middleware, cfg *config.Config) {
			m.Replace(middleware.ValidateCSRFToken{Except: []string{"auth/apple/callback-with-session"}})
		},
	})

	return h
}

// setCookies returns the cookies res sets, as its Set-Cookie headers state
// them, by name.
func setCookies(t *testing.T, header http.Header) map[string]*http.Cookie {
	t.Helper()
	set := map[string]*http.Cookie{}
	for _, line := range header.Values("Set-Cookie") {
		c, err := http.ParseSetCookie(line)
		if err != nil {
			t.Fatalf("Set-Cookie %q: %v", line, err)
		}
		set[c.Name] = c
	}

	return set
}

// keep follows the login cookie as a browser does from a response's
// Set-Cookie headers.
func (h *harness) keep(header http.Header) {
	if c, ok := setCookies(h.t, header)[CookieName]; ok {
		if c.MaxAge < 0 {
			h.loginCookie = ""
		} else {
			h.loginCookie = c.Value
		}
	}
}

// start runs the redirect and returns Apple's authorize URL; the fake signs
// the next ID token with the login's nonce.
func (h *harness) start(t *testing.T, returnTo string) *url.URL {
	t.Helper()
	path := "/auth/apple/redirect"
	if returnTo != "" {
		path += "?return=" + url.QueryEscape(returnTo)
	}
	res := h.client.Get(path)
	location, err := url.Parse(res.Header.Get("Location"))
	if err != nil || location.Host != "appleid.apple.com" {
		t.Fatalf("the redirect went to %q (HTTP %d), not Apple", res.Header.Get("Location"), res.Status)
	}
	h.keep(res.Header)
	h.fake.set(func(f *fakeApple) { f.nonce = location.Query().Get("nonce") })

	return location
}

// post sends Apple's form POST as the browser does: cross-site, so with the
// SameSite=None login cookie and not the app's SameSite=Lax session. It
// checks the answer is 303 to the continue route and sets no session.
func (h *harness) post(path string, form url.Values) *webtest.Response {
	h.t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if h.loginCookie != "" {
		req.AddCookie(&http.Cookie{Name: CookieName, Value: h.loginCookie})
	}
	res := h.client.NewBrowser().WithoutRedirects().WithHeader("Sec-Fetch-Site", "cross-site").Do(req)
	if _, set := setCookies(h.t, res.Header)[h.sessionCookie]; set {
		h.t.Errorf("Apple's POST answered with a session cookie: %v", res.Header.Values("Set-Cookie"))
	}
	h.keep(res.Header)

	return res
}

// continueLogin follows the callback's 303 as the browser does: a top-level
// GET on the app's site, with the session and the login cookie.
func (h *harness) continueLogin() *webtest.Response {
	h.t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/auth/apple/continue", nil)
	if h.loginCookie != "" {
		req.AddCookie(&http.Cookie{Name: CookieName, Value: h.loginCookie})
	}
	res := h.client.WithHeader("Sec-Fetch-Site", "cross-site").Do(req)
	h.keep(res.Header)

	return res
}

// signIn posts Apple's form and follows the 303, returning the continue
// route's answer and status.
func (h *harness) signIn(form url.Values) (*continued, *webtest.Response) {
	h.t.Helper()
	posted := h.post("/auth/apple/callback", form)
	if posted.Status != http.StatusSeeOther || posted.Header.Get("Location") != "/auth/apple/continue" {
		h.t.Fatalf("Apple's POST answered HTTP %d to %q, want 303 to /auth/apple/continue", posted.Status, posted.Header.Get("Location"))
	}
	res := h.continueLogin()
	if res.Status != http.StatusOK {
		return nil, res
	}
	var answer continued
	if err := json.Unmarshal([]byte(res.Body), &answer); err != nil {
		h.t.Fatal(err)
	}

	return &answer, res
}

// callback is signIn's login and status.
func (h *harness) callback(form url.Values) (*Login, int) {
	h.t.Helper()
	answer, res := h.signIn(form)
	if answer == nil {
		return nil, res.Status
	}

	return answer.Login, res.Status
}

func TestSignIn(t *testing.T) {
	h := newHarness(t)
	authorize := h.start(t, "/dashboard?tab=1")

	query := authorize.Query()
	for name, want := range map[string]string{
		"client_id": "com.example.web", "response_type": "code", "response_mode": "form_post",
		"scope": "name email", "redirect_uri": "http://example.com/auth/apple/callback",
	} {
		if got := query.Get(name); got != want {
			t.Errorf("authorize %s = %q, want %q", name, got, want)
		}
	}
	if query.Get("state") == "" || query.Get("nonce") == "" {
		t.Fatal("the authorize URL has no state or nonce")
	}

	user := `{"name":{"firstName":"Ada","lastName":"Lovelace"},"email":"ada@privaterelay.appleid.com"}`
	login, status := h.callback(url.Values{"state": {query.Get("state")}, "code": {"the-code"}, "user": {user}})
	if login == nil {
		t.Fatalf("the callback answered HTTP %d", status)
	}
	p := login.Profile
	if p.Provider != Provider || p.ID != "001234.abcd" || p.Email != "ada@privaterelay.appleid.com" || !p.EmailVerified || p.Name != "Ada Lovelace" {
		t.Errorf("profile = %+v", p)
	}
	if p.Token.Access != "access-1" || p.Token.Refresh != "refresh-1" || p.Token.ExpiresAt.IsZero() {
		t.Errorf("token = %+v", p.Token)
	}
	if p.Raw["is_private_email"] != "true" {
		t.Errorf("raw claims = %v", p.Raw)
	}
	if login.ReturnTo != "/dashboard?tab=1" {
		t.Errorf("return to = %q", login.ReturnTo)
	}

	// The exchange: the code, the callback URL, and a client secret Apple
	// would accept.
	ex, secret := h.fake.exchanged, h.fake.secret
	if ex.Get("redirect_uri") != "http://example.com/auth/apple/callback" || ex.Get("client_id") != "com.example.web" {
		t.Errorf("exchange = %v", ex)
	}
	if secret == nil || secret["iss"] != "TEAM123" || secret["sub"] != "com.example.web" || secret["aud"] != Issuer {
		t.Errorf("client secret claims = %v", secret)
	}

	// The login is used up: posting it again finds no cookie.
	if _, status := h.callback(url.Values{"state": {query.Get("state")}, "code": {"the-code"}}); status != http.StatusForbidden {
		t.Errorf("a replayed callback answered HTTP %d, want 403", status)
	}
}

func TestTheLoginCookie(t *testing.T) {
	h := newHarness(t)
	res := h.client.Get("/auth/apple/redirect")
	kept := res.Cookie(CookieName)
	if kept == nil {
		t.Fatal("the redirect set no login cookie")
	}
	// As emitted: a __Host- cookie the browser keeps (Secure, Path /, no
	// Domain), sent on Apple's cross-site POST.
	sent := setCookies(t, res.Header)[CookieName]
	if sent == nil || !strings.HasPrefix(sent.Name, "__Host-") || !sent.Secure || sent.Path != "/" || sent.Domain != "" ||
		sent.SameSite != http.SameSiteNoneMode || !sent.HttpOnly || sent.MaxAge != 600 {
		t.Errorf("Set-Cookie = %+v, want __Host-, Secure, Path=/, no Domain, SameSite=None, HttpOnly, ten minutes", sent)
	}
	var login pending
	if err := json.Unmarshal([]byte(kept.Value), &login); err != nil {
		t.Fatal(err)
	}
	nonce := res.Header.Get("Location")
	location, _ := url.Parse(nonce)
	sum := sha256.Sum256([]byte(location.Query().Get("nonce")))
	if login.State != location.Query().Get("state") || login.NonceHash != base64.RawURLEncoding.EncodeToString(sum[:]) {
		t.Errorf("the cookie holds %+v, not the login's state and nonce hash", login)
	}
	if strings.Contains(kept.Value, location.Query().Get("nonce")) {
		t.Error("the cookie holds the nonce itself")
	}
}

func TestTheLoginCookieIsClearedAsItWasSet(t *testing.T) {
	h := newHarness(t)
	state := h.start(t, "").Query().Get("state")
	h.post("/auth/apple/callback", url.Values{"state": {state}, "code": {"the-code"}})
	res := h.continueLogin()
	gone := setCookies(t, res.Header)[CookieName]
	if gone == nil || gone.MaxAge >= 0 || !gone.Secure || gone.Path != "/" || gone.Domain != "" {
		t.Errorf("the clearing Set-Cookie = %+v, want __Host- attributes and MaxAge < 0", gone)
	}
}

// A sibling subdomain can set a cookie for the parent domain, but not a
// __Host- one. Only the __Host- cookie is read: the same login under any other
// name, such as one a sibling could plant, signs no one in.
func TestASubstitutedLoginCookieIsRefused(t *testing.T) {
	h := newHarness(t)
	res := h.client.Get("/auth/apple/redirect")
	var login pending
	if err := json.Unmarshal([]byte(res.Cookie(CookieName).Value), &login); err != nil {
		t.Fatal(err)
	}
	location, _ := url.Parse(res.Header.Get("Location"))
	h.fake.set(func(f *fakeApple) { f.nonce = location.Query().Get("nonce") })
	login.Answer = &answer{State: login.State, Code: "the-code"}
	value, _ := json.Marshal(login)

	for _, name := range []string{"apple_login", "__Secure-apple_login", "__host-apple_login"} {
		planted := h.client.NewBrowser().WithCookie(name, string(value)).Get("/auth/apple/continue")
		if planted.Status != http.StatusForbidden {
			t.Errorf("a login in the cookie %q answered HTTP %d, want 403", name, planted.Status)
		}
	}
	// The control: the same login under the package's name is taken.
	if taken := h.client.NewBrowser().WithCookie(CookieName, string(value)).Get("/auth/apple/continue"); taken.Status != http.StatusOK {
		t.Errorf("the login under %s answered HTTP %d, want 200", CookieName, taken.Status)
	}
}

func TestASessionDomainIsRefused(t *testing.T) {
	h := newHarness(t, func(cfg *config.Config) { cfg.Session.Domain = ".example.com" })
	res := h.client.Get("/auth/apple/redirect")
	if res.Status != http.StatusInternalServerError || !errors.Is(res.Cause, ErrSessionDomain) {
		t.Errorf("HTTP %d, cause %v; want 500 ErrSessionDomain", res.Status, res.Cause)
	}
	if _, set := setCookies(t, res.Header)[CookieName]; set {
		t.Error("the refused redirect set the login cookie")
	}
}

func TestNameOnlyOnTheFirstSignIn(t *testing.T) {
	h := newHarness(t)
	state := h.start(t, "").Query().Get("state")
	login, status := h.callback(url.Values{"state": {state}, "code": {"the-code"}})
	if login == nil {
		t.Fatalf("HTTP %d", status)
	}
	if login.Profile.Name != "" || login.Profile.ID != "001234.abcd" {
		t.Errorf("a later sign-in's profile = %+v, want the id and no name", login.Profile)
	}
}

func TestEachFailedCheckSignsNoOneIn(t *testing.T) {
	cases := map[string]func(f *fakeApple){
		"another key's signature": func(f *fakeApple) { f.signWith = rsaKey(f.t, 2) },
		"not RS256":               func(f *fakeApple) { f.alg = "HS256" },
		"no algorithm":            func(f *fakeApple) { f.alg = "none" },
		"an unknown key":          func(f *fakeApple) { f.signKid = "k9" },
		"another issuer":          func(f *fakeApple) { f.tweak = func(c map[string]any) { c["iss"] = "https://evil.example" } },
		"another audience":        func(f *fakeApple) { f.tweak = func(c map[string]any) { c["aud"] = "com.other.web" } },
		"this audience and another": func(f *fakeApple) {
			f.tweak = func(c map[string]any) { c["aud"] = []string{"com.example.web", "com.other.web"} }
		},
		"another audience and this": func(f *fakeApple) {
			f.tweak = func(c map[string]any) { c["aud"] = []string{"com.other.web", "com.example.web"} }
		},
		"this audience twice": func(f *fakeApple) {
			f.tweak = func(c map[string]any) { c["aud"] = []string{"com.example.web", "com.example.web"} }
		},
		"an empty audience array": func(f *fakeApple) { f.tweak = func(c map[string]any) { c["aud"] = []string{} } },
		"an audience nested":      func(f *fakeApple) { f.tweak = func(c map[string]any) { c["aud"] = [][]string{{"com.example.web"}} } },
		"an audience number":      func(f *fakeApple) { f.tweak = func(c map[string]any) { c["aud"] = 7 } },
		"no audience":             func(f *fakeApple) { f.tweak = func(c map[string]any) { delete(c, "aud") } },
		"another authorized party": func(f *fakeApple) {
			f.tweak = func(c map[string]any) { c["azp"] = "com.other.web" }
		},
		"expired": func(f *fakeApple) {
			f.tweak = func(c map[string]any) { c["exp"] = time.Now().Add(-5 * time.Minute).Unix() }
		},
		"no expiry":             func(f *fakeApple) { f.tweak = func(c map[string]any) { delete(c, "exp") } },
		"issued in the future":  func(f *fakeApple) { f.tweak = func(c map[string]any) { c["iat"] = time.Now().Add(time.Hour).Unix() } },
		"another login's nonce": func(f *fakeApple) { f.tweak = func(c map[string]any) { c["nonce"] = "someone-elses" } },
		"no nonce":              func(f *fakeApple) { f.tweak = func(c map[string]any) { delete(c, "nonce") } },
		"no sub":                func(f *fakeApple) { f.tweak = func(c map[string]any) { delete(c, "sub") } },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			state := h.start(t, "").Query().Get("state")
			h.fake.set(change)
			login, status := h.callback(url.Values{"state": {state}, "code": {"the-code"}})
			if login != nil || status != http.StatusBadGateway {
				t.Errorf("got %+v, HTTP %d; want no login, HTTP 502", login, status)
			}
		})
	}
}

func TestTheAudienceMayBeOneElementArray(t *testing.T) {
	h := newHarness(t)
	state := h.start(t, "").Query().Get("state")
	h.fake.set(func(f *fakeApple) {
		f.tweak = func(c map[string]any) { c["aud"] = []string{"com.example.web"}; c["azp"] = "com.example.web" }
	})
	if login, status := h.callback(url.Values{"state": {state}, "code": {"the-code"}}); login == nil {
		t.Errorf("aud [this client] with azp this client: HTTP %d, want a login", status)
	}
}

func TestATokenThatIsNotAJWTIsRefused(t *testing.T) {
	keys := NewKeySet("http://127.0.0.1:1/keys", nil, 0)
	for _, token := range []string{"", "a.b", "a.b.c.d", "!!.e30.sig"} {
		if _, err := verifyIDToken(context.Background(), keys, token, "c", nil, time.Now()); err == nil {
			t.Errorf("%q verified", token)
		}
	}
}

func TestTheCallbackRefuses(t *testing.T) {
	t.Run("a state that is not the login's", func(t *testing.T) {
		h := newHarness(t)
		h.start(t, "")
		if _, status := h.callback(url.Values{"state": {"forged"}, "code": {"the-code"}}); status != http.StatusForbidden {
			t.Errorf("HTTP %d, want 403", status)
		}
	})
	t.Run("a POST with no login started", func(t *testing.T) {
		h := newHarness(t)
		if _, status := h.callback(url.Values{"state": {"any"}, "code": {"the-code"}}); status != http.StatusForbidden {
			t.Errorf("HTTP %d, want 403", status)
		}
	})
	t.Run("the user cancelled at Apple", func(t *testing.T) {
		h := newHarness(t)
		state := h.start(t, "").Query().Get("state")
		h.post("/auth/apple/callback", url.Values{"state": {state}, "error": {"user_cancelled_authorize"}})
		res := h.continueLogin()
		if res.Status != http.StatusForbidden || res.Cause != social.ErrDenied {
			t.Errorf("HTTP %d, cause %v; want 403 ErrDenied", res.Status, res.Cause)
		}
		if gone := res.Cookie(CookieName); gone == nil || gone.MaxAge >= 0 {
			t.Errorf("the login cookie was not cleared: %+v", gone)
		}
	})
	t.Run("a code Apple refuses", func(t *testing.T) {
		h := newHarness(t)
		state := h.start(t, "").Query().Get("state")
		if _, status := h.callback(url.Values{"state": {state}, "code": {"stale"}}); status != http.StatusBadGateway {
			t.Errorf("HTTP %d, want 502", status)
		}
	})
	t.Run("a continue with no POST from Apple", func(t *testing.T) {
		h := newHarness(t)
		h.start(t, "")
		if res := h.continueLogin(); res.Status != http.StatusForbidden {
			t.Errorf("HTTP %d, want 403", res.Status)
		}
	})
	t.Run("a second POST does not replace Apple's answer", func(t *testing.T) {
		h := newHarness(t)
		state := h.start(t, "").Query().Get("state")
		h.post("/auth/apple/callback", url.Values{"state": {state}, "error": {"user_cancelled_authorize"}})
		h.post("/auth/apple/callback", url.Values{"state": {state}, "code": {"the-code"}})
		if res := h.continueLogin(); res.Cause != social.ErrDenied {
			t.Errorf("HTTP %d, cause %v; want the first answer, ErrDenied", res.Status, res.Cause)
		}
	})
	t.Run("a field too long to keep", func(t *testing.T) {
		h := newHarness(t)
		state := h.start(t, "").Query().Get("state")
		if _, status := h.callback(url.Values{"state": {state}, "code": {strings.Repeat("c", 600)}}); status != http.StatusForbidden {
			t.Errorf("HTTP %d, want 403", status)
		}
	})
	t.Run("a login past its ten minutes", func(t *testing.T) {
		h := newHarness(t)
		state := h.start(t, "").Query().Get("state")
		h.shift.Store(int64(11 * time.Minute))
		if _, status := h.callback(url.Values{"state": {state}, "code": {"the-code"}}); status != http.StatusForbidden {
			t.Errorf("HTTP %d, want 403", status)
		}
	})
}

// Apple's POST runs without the session, so it neither signs a signed-in
// user out nor starts a session; the continue route runs in the app's own
// session, on success and on failure. post fails the test on any session
// cookie in the POST's answer.
func TestApplesPostLeavesTheSessionAlone(t *testing.T) {
	t.Run("a sign-in", func(t *testing.T) {
		h := newHarness(t)
		h.client.Get("/mark")
		state := h.start(t, "").Query().Get("state")
		answer, res := h.signIn(url.Values{"state": {state}, "code": {"the-code"}})
		if answer == nil || answer.Login.Profile.ID != "001234.abcd" {
			t.Fatalf("HTTP %d: %s", res.Status, res.Body)
		}
		if answer.Mark != "kept" {
			t.Errorf("the continue route ran in another session: mark = %v", answer.Mark)
		}
	})
	t.Run("a forged POST", func(t *testing.T) {
		h := newHarness(t)
		h.client.Get("/mark")
		h.start(t, "")
		if _, res := h.signIn(url.Values{"state": {"forged"}, "code": {"the-code"}}); res.Status != http.StatusForbidden {
			t.Errorf("HTTP %d, want 403", res.Status)
		}
		// Still the same session: a sign-in after it keeps the mark.
		state := h.start(t, "").Query().Get("state")
		answer, res := h.signIn(url.Values{"state": {state}, "code": {"the-code"}})
		if answer == nil || answer.Mark != "kept" {
			t.Errorf("after a forged POST: HTTP %d, %+v; want the session kept", res.Status, answer)
		}
	})
	t.Run("a POST with no login cookie", func(t *testing.T) {
		h := newHarness(t)
		res := h.post("/auth/apple/callback", url.Values{"state": {"any"}, "code": {"the-code"}})
		if res.Status != http.StatusSeeOther || len(res.Header.Values("Set-Cookie")) != 0 {
			t.Errorf("HTTP %d, Set-Cookie %v; want 303 and no cookie", res.Status, res.Header.Values("Set-Cookie"))
		}
	})
	t.Run("a callback route that runs the session", func(t *testing.T) {
		h := newHarness(t)
		state := h.start(t, "").Query().Get("state")
		res := h.client.Post("/auth/apple/callback-with-session", url.Values{"state": {state}, "code": {"the-code"}})
		if res.Status != http.StatusInternalServerError || !errors.Is(res.Cause, ErrCallbackSession) {
			t.Errorf("HTTP %d, cause %v; want 500 ErrCallbackSession", res.Status, res.Cause)
		}
	})
}

func TestReturnTo(t *testing.T) {
	h := newHarness(t)
	for _, refused := range []string{
		"https://evil.example/x",
		"//evil.example/x",
		"/\\evil.example",
		"javascript:alert(1)",
		"http://example.com.evil.example/",
		"https://example.com/",
		"http://user@example.com/",
		"dashboard",
	} {
		res := h.client.Get("/auth/apple/redirect?return=" + url.QueryEscape(refused))
		if res.Status != http.StatusBadRequest || res.Cookie(CookieName) != nil {
			t.Errorf("return %q: HTTP %d, cookie %v; want 400 and no login", refused, res.Status, res.Cookie(CookieName))
		}
	}
	for _, allowed := range []string{"/", "/dashboard?tab=1#top", "http://example.com/settings"} {
		state := h.start(t, allowed).Query().Get("state")
		login, status := h.callback(url.Values{"state": {state}, "code": {"the-code"}})
		if login == nil || login.ReturnTo != allowed {
			t.Errorf("return %q: HTTP %d, login %+v", allowed, status, login)
		}
	}
}

func TestEachLoginHasItsOwnScopes(t *testing.T) {
	h := newHarness(t)
	h.mutate = func(login *Login) { login.Profile.Token.Scopes[0] = "mutated" }
	for range 2 {
		authorize := h.start(t, "")
		if scope := authorize.Query().Get("scope"); scope != "name email" {
			t.Fatalf("authorize scope = %q, want name email", scope)
		}
		login, status := h.callback(url.Values{"state": {authorize.Query().Get("state")}, "code": {"the-code"}})
		if login == nil {
			t.Fatalf("HTTP %d", status)
		}
		if got := login.Profile.Token.Scopes; len(got) != 2 || got[1] != "email" {
			t.Fatalf("scopes = %v", got)
		}
	}

	// Nor does the slice given to New reach a login.
	_, p8 := p8Key(t)
	scopes := []string{"email"}
	signIn, err := New(Config{ClientID: "c", TeamID: "t", KeyID: "k", PrivateKey: p8, Scopes: scopes})
	if err != nil {
		t.Fatal(err)
	}
	scopes[0] = "mutated"
	if signIn.cfg.Scopes[0] != "email" {
		t.Errorf("the configured scopes followed the caller's slice: %v", signIn.cfg.Scopes)
	}
}

func TestAppleKeysAreCachedAndRefetchedOnceForAnUnknownKey(t *testing.T) {
	h := newHarness(t)
	signIn := func() bool {
		state := h.start(t, "").Query().Get("state")
		login, _ := h.callback(url.Values{"state": {state}, "code": {"the-code"}})

		return login != nil
	}

	if !signIn() || !signIn() {
		t.Fatal("signing in with k1 failed")
	}
	if n := h.fake.keyFetch.Load(); n != 1 {
		t.Fatalf("two sign-ins fetched the keys %d times, want 1", n)
	}

	// Apple rotates in k2: the unknown key makes one fetch, and it is found.
	h.fake.set(func(f *fakeApple) { f.published["k2"] = rsaKey(t, 1); f.signKid = "k2" })
	if !signIn() {
		t.Fatal("a token signed with the rotated-in key was refused")
	}
	if n := h.fake.keyFetch.Load(); n != 2 {
		t.Fatalf("keys fetched %d times after the rotation, want 2", n)
	}

	// A key Apple never published: one more fetch, then refused.
	h.fake.set(func(f *fakeApple) { f.signKid = "k-none" })
	if signIn() {
		t.Fatal("a token signed with an unpublished key signed someone in")
	}
	if n := h.fake.keyFetch.Load(); n != 3 {
		t.Fatalf("keys fetched %d times for an unknown key, want 3 (one refetch)", n)
	}
}

func TestKeySetFetchesAgainOnceStale(t *testing.T) {
	h := newHarness(t)
	keys := NewKeySet(h.fake.server.URL+"/auth/keys", h.fake.server.Client(), time.Hour)
	now := time.Now()
	for _, at := range []time.Time{now, now.Add(30 * time.Minute), now.Add(61 * time.Minute)} {
		if _, err := keys.key(context.Background(), "k1", at); err != nil {
			t.Fatal(err)
		}
	}
	if n := h.fake.keyFetch.Load(); n != 2 {
		t.Errorf("fetched %d times, want 2 (once, then after the hour)", n)
	}
}

// A fetch of Apple's keys holds no lock a lookup of a held key needs, and
// lookups that miss while one fetch runs share it.
func TestAKeyFetchBlocksNoLookupOfAHeldKey(t *testing.T) {
	var fetches atomic.Int32
	entered, release := make(chan struct{}, 4), make(chan struct{})
	var blocking atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		fetches.Add(1)
		if blocking.Load() {
			entered <- struct{}{}
			<-release
		}
		key := rsaKey(t, 0)
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{
			"kty": "RSA", "kid": "k1",
			"n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
			"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
		}}})
	}))
	t.Cleanup(server.Close)
	// Runs before server.Close, so a failure does not leave a handler blocked.
	unblock := sync.OnceFunc(func() { close(release) })
	t.Cleanup(unblock)
	keys := NewKeySet(server.URL, server.Client(), time.Hour)
	now := time.Now()
	if _, err := keys.key(context.Background(), "k1", now); err != nil {
		t.Fatal(err)
	}

	blocking.Store(true)
	missed := make(chan error, 2)
	for range 2 {
		go func() {
			_, err := keys.key(context.Background(), "k-new", now)
			missed <- err
		}()
	}
	<-entered

	held := make(chan error, 1)
	go func() {
		_, err := keys.key(context.Background(), "k1", now)
		held <- err
	}()
	select {
	case err := <-held:
		if err != nil {
			t.Errorf("the held key: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("a lookup of a held key waited for the fetch")
	}

	unblock()
	for range 2 {
		if err := <-missed; err == nil {
			t.Error("an unknown key was found")
		}
	}
	if n := fetches.Load(); n != 2 {
		t.Errorf("fetched %d times, want 2: the first, and one for both misses", n)
	}
}

func TestClientSecret(t *testing.T) {
	key, p8 := p8Key(t)
	secret, err := NewClientSecret("TEAM123", "KEY123", "com.example.web", p8, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	fake := &fakeApple{secretOf: &key.PublicKey}
	now := time.Now()

	first, err := secret.Token(now)
	if err != nil {
		t.Fatal(err)
	}
	claims := fake.checkSecret(first)
	if claims == nil {
		t.Fatal("the secret's ES256 signature does not verify")
	}
	iat, _ := unix(claims["iat"])
	exp, _ := unix(claims["exp"])
	if exp.Sub(iat) != time.Hour || !exp.After(iat) {
		t.Errorf("signed for %s, want an hour", exp.Sub(iat))
	}

	if again, _ := secret.Token(now.Add(50 * time.Minute)); again != first {
		t.Error("the secret was signed again with ten minutes of its hour left")
	}
	renewed, _ := secret.Token(now.Add(55 * time.Minute))
	if renewed == first || fake.checkSecret(renewed) == nil {
		t.Error("the secret was not renewed in the last tenth of its lifetime")
	}
	if c := fake.checkSecret(renewed); c != nil {
		if exp, _ := unix(c["exp"]); !exp.After(now.Add(55 * time.Minute)) {
			t.Error("the renewed secret is not valid past the renewal")
		}
	}
}

func TestClientSecretRefuses(t *testing.T) {
	_, p8 := p8Key(t)
	rsaDER, _ := x509.MarshalPKCS8PrivateKey(rsaKey(t, 0))
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	p384DER, _ := x509.MarshalPKCS8PrivateKey(p384)
	cases := map[string]func() error{
		"more than six months": func() error {
			_, err := NewClientSecret("T", "K", "C", p8, MaxSecretLifetime+time.Second)
			return err
		},
		"under a minute": func() error {
			_, err := NewClientSecret("T", "K", "C", p8, 59*time.Second)
			return err
		},
		"half a second": func() error {
			_, err := NewClientSecret("T", "K", "C", p8, 500*time.Millisecond)
			return err
		},
		"not whole seconds": func() error {
			_, err := NewClientSecret("T", "K", "C", p8, 90*time.Second+time.Millisecond)
			return err
		},
		"negative": func() error {
			_, err := NewClientSecret("T", "K", "C", p8, -time.Hour)
			return err
		},
		"no team":   func() error { _, err := NewClientSecret("", "K", "C", p8, 0); return err },
		"no key id": func() error { _, err := NewClientSecret("T", "", "C", p8, 0); return err },
		"no client": func() error { _, err := NewClientSecret("T", "K", "", p8, 0); return err },
		"not PEM":   func() error { _, err := NewClientSecret("T", "K", "C", []byte("nope"), 0); return err },
		"an RSA key": func() error {
			_, err := NewClientSecret("T", "K", "C", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: rsaDER}), 0)
			return err
		},
		"a P-384 key": func() error {
			_, err := NewClientSecret("T", "K", "C", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: p384DER}), 0)
			return err
		},
	}
	for name, make := range cases {
		if make() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := NewClientSecret("T", "K", "C", p8, MaxSecretLifetime); err != nil {
		t.Errorf("six months refused: %v", err)
	}
}

// At the shortest lifetime, and at an instant past a whole second, each
// secret's expiry follows its issue and each is renewed before it expires.
func TestTheShortestSecretIsRenewedBeforeItExpires(t *testing.T) {
	key, p8 := p8Key(t)
	fake := &fakeApple{secretOf: &key.PublicKey}
	secret, err := NewClientSecret("T", "KEY123", "C", p8, MinSecretLifetime)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Unix(1_800_000_000, 999_000_000)
	var last string
	var lastExp time.Time
	for at := start; at.Before(start.Add(5 * time.Minute)); at = at.Add(time.Second) {
		token, err := secret.Token(at)
		if err != nil {
			t.Fatal(err)
		}
		if token == last {
			if !at.Before(lastExp) {
				t.Fatalf("at %s the secret given expired at %s", at, lastExp)
			}
			continue
		}
		claims := fake.checkSecret(token)
		iat, _ := unix(claims["iat"])
		exp, _ := unix(claims["exp"])
		if !exp.After(iat) || !exp.After(at) {
			t.Fatalf("at %s: iat %s, exp %s", at, iat, exp)
		}
		last, lastExp = token, exp
	}
}

func TestConfigFromEnv(t *testing.T) {
	_, p8 := p8Key(t)
	t.Setenv("APPLE_CLIENT_ID", "com.example.web")
	t.Setenv("APPLE_TEAM_ID", "TEAM123")
	t.Setenv("APPLE_KEY_ID", "KEY123")
	t.Setenv("APPLE_REDIRECT_URI", "/apple/back")

	t.Run("the key inline, its line breaks escaped", func(t *testing.T) {
		t.Setenv("APPLE_PRIVATE_KEY", strings.ReplaceAll(string(p8), "\n", `\n`))
		cfg, err := ConfigFromEnv()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := New(cfg); err != nil {
			t.Fatal(err)
		}
		if cfg.ClientID != "com.example.web" || cfg.TeamID != "TEAM123" || cfg.KeyID != "KEY123" || cfg.RedirectURI != "/apple/back" {
			t.Errorf("cfg = %+v", cfg)
		}
	})
	t.Run("the key by path", func(t *testing.T) {
		t.Setenv("APPLE_PRIVATE_KEY", "")
		path := filepath.Join(t.TempDir(), "AuthKey_KEY123.p8")
		if err := os.WriteFile(path, p8, 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("APPLE_PRIVATE_KEY_PATH", path)
		cfg, err := ConfigFromEnv()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := New(cfg); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("no key", func(t *testing.T) {
		t.Setenv("APPLE_PRIVATE_KEY", "")
		t.Setenv("APPLE_PRIVATE_KEY_PATH", "")
		cfg, _ := ConfigFromEnv()
		if _, err := New(cfg); err == nil {
			t.Error("New accepted a config with no key")
		}
	})
}

func TestFake(t *testing.T) {
	h := newHarness(t)
	faked := h.client.WithContext(func(ctx context.Context) context.Context {
		return Fake(ctx, &social.Profile{ID: "fake-1", Email: "ada@example.com", EmailVerified: true})
	})
	if loc := faked.Get("/auth/apple/redirect").Header.Get("Location"); loc != "https://social.fake/apple/authorize" {
		t.Errorf("faked redirect went to %q", loc)
	}
	res := faked.Post("/auth/apple/callback", url.Values{})
	var answer continued
	if err := json.Unmarshal([]byte(res.Body), &answer); err != nil || answer.Login == nil || answer.Login.Profile.ID != "fake-1" || answer.Login.Profile.Provider != Provider {
		t.Errorf("faked login = %s (HTTP %d)", res.Body, res.Status)
	}

	if posted := faked.WithoutRedirects().Post("/auth/apple/callback", url.Values{}); posted.Status != http.StatusSeeOther || posted.Header.Get("Location") != "/auth/apple/continue" {
		t.Errorf("faked callback answered HTTP %d to %q, want 303 to the continue route", posted.Status, posted.Header.Get("Location"))
	}
	if res := faked.Get("/auth/apple/continue"); !strings.Contains(res.Body, `"fake-1"`) {
		t.Errorf("faked continue = %s (HTTP %d)", res.Body, res.Status)
	}

	denied := h.client.WithContext(FakeDenied)
	if res := denied.Post("/auth/apple/callback", url.Values{}); res.Status != http.StatusForbidden {
		t.Errorf("faked denial answered HTTP %d", res.Status)
	}
}
