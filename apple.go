// Package apple signs users in with Apple for Laravel for Go's social login
// (go.laravel.com/auth/social).
//
// Apple does not fit social's OAuth2 providers: it has no user info endpoint,
// so the user's id and email are only in the ID token; it answers by a form
// POST from appleid.apple.com when the name or email is asked for; and its
// client secret is a JWT the app signs. So this package owns Apple's whole
// login: [Apple.Redirect] sends the user to Apple with a state and a nonce,
// and [Apple.User], on the callback's POST, checks the state, exchanges the
// code with a signed client secret, verifies the ID token against Apple's keys
// and returns the user as a [social.Profile], which the app signs in as it
// signs in a Google or GitHub user.
//
//	route.Get("/auth/apple/redirect", func(r *web.Request) *web.Response {
//		return signIn.Redirect(r, "/dashboard")
//	})
//	route.Post("/auth/apple/callback", func(r *web.Request) *web.Response {
//		login, err := signIn.User(r)
//		if err != nil {
//			return apple.Clear(web.Fail(err))
//		}
//		// Find or create the user by login.Profile.Provider and
//		// login.Profile.ID, sign them in with auth.Login, then:
//		return apple.Clear(web.Redirect(login.ReturnTo))
//	})
//
// The callback's path is excluded from the CSRF check, since Apple's POST
// carries no token: the login's state, kept in a cookie of this package, is
// what proves the POST answers a login this browser started.
package apple

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"go.laravel.com/auth/social"
	"go.laravel.com/cookie"
	"go.laravel.com/inertia"
	"go.laravel.com/urls"
	"go.laravel.com/web"
)

// Provider is the name this package gives Apple in [social.Profile.Provider].
const Provider social.Provider = "apple"

// Apple's endpoints.
const (
	AuthorizeURL = "https://appleid.apple.com/auth/authorize"
	TokenURL     = "https://appleid.apple.com/auth/token"
	KeysURL      = "https://appleid.apple.com/auth/keys"
)

// CookieName is the cookie that holds a login between the redirect and the
// callback.
const CookieName = "apple_login"

// loginLifetime is how long a login started by [Apple.Redirect] may take.
const loginLifetime = 10 * time.Minute

// ErrReturnTo is the HTTP 400 error of [Apple.Redirect] for a return URL that is
// neither a path on this site nor a URL of the same origin.
var ErrReturnTo = &web.Error{Status: http.StatusBadRequest, Message: "The return URL must be on this site."}

// Config is what signing in with Apple needs. ClientID, TeamID, KeyID and
// PrivateKey come from Apple's developer account; [ConfigFromEnv] reads them
// from the environment.
type Config struct {
	// ClientID is the Services ID that names the web app at Apple, such as
	// com.example.web.
	ClientID string
	// TeamID is the developer team's id.
	TeamID string
	// KeyID is the id of the Sign in with Apple key.
	KeyID string
	// PrivateKey is the key's .p8 file: a PEM block of a PKCS #8 P-256 key.
	PrivateKey []byte
	// RedirectURI is the callback registered as a Return URL at Apple. A path
	// resolves against the app's URL. Empty is /auth/apple/callback.
	RedirectURI string
	// Scopes are asked for on every login. Empty is name and email.
	Scopes []string
	// SecretLifetime is how long each client secret is signed for. Zero is
	// [DefaultSecretLifetime]; at most [MaxSecretLifetime].
	SecretLifetime time.Duration
	// HTTPClient makes the requests to Apple. Nil is a client with a
	// fifteen-second timeout.
	HTTPClient *http.Client
	// AuthorizeURL, TokenURL and KeysURL replace Apple's endpoints, for tests.
	AuthorizeURL, TokenURL, KeysURL string
	// Now replaces the clock, for tests.
	Now func() time.Time
}

// ConfigFromEnv reads a Config from APPLE_CLIENT_ID, APPLE_TEAM_ID,
// APPLE_KEY_ID, APPLE_REDIRECT_URI, and the key from APPLE_PRIVATE_KEY (the
// .p8 file's contents) or else APPLE_PRIVATE_KEY_PATH (its path). It reads the
// variables only; [New] says what is missing.
func ConfigFromEnv() (Config, error) {
	cfg := Config{
		ClientID:    os.Getenv("APPLE_CLIENT_ID"),
		TeamID:      os.Getenv("APPLE_TEAM_ID"),
		KeyID:       os.Getenv("APPLE_KEY_ID"),
		RedirectURI: os.Getenv("APPLE_REDIRECT_URI"),
	}
	if key := os.Getenv("APPLE_PRIVATE_KEY"); key != "" {
		// A key put in a .env on one line keeps its line breaks as \n.
		cfg.PrivateKey = []byte(strings.ReplaceAll(key, `\n`, "\n"))
	} else if path := os.Getenv("APPLE_PRIVATE_KEY_PATH"); path != "" {
		key, err := os.ReadFile(path)
		if err != nil {
			return cfg, fmt.Errorf("apple: reading APPLE_PRIVATE_KEY_PATH: %w", err)
		}
		cfg.PrivateKey = key
	}

	return cfg, nil
}

// Apple signs users in with Apple. Make one with [New] when the app starts and
// share it: it keeps the client secret and Apple's keys between logins.
type Apple struct {
	cfg    Config
	secret *ClientSecret
	keys   *KeySet
}

// New returns an Apple for cfg, or an error naming what cfg lacks.
func New(cfg Config) (*Apple, error) {
	secret, err := NewClientSecret(cfg.TeamID, cfg.KeyID, cfg.ClientID, cfg.PrivateKey, cfg.SecretLifetime)
	if err != nil {
		return nil, err
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 15 * time.Second}
	}
	if cfg.RedirectURI == "" {
		cfg.RedirectURI = "/auth/apple/callback"
	}
	if len(cfg.Scopes) == 0 {
		cfg.Scopes = []string{"name", "email"}
	}
	if cfg.AuthorizeURL == "" {
		cfg.AuthorizeURL = AuthorizeURL
	}
	if cfg.TokenURL == "" {
		cfg.TokenURL = TokenURL
	}
	if cfg.KeysURL == "" {
		cfg.KeysURL = KeysURL
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}

	return &Apple{cfg: cfg, secret: secret, keys: NewKeySet(cfg.KeysURL, cfg.HTTPClient, 0)}, nil
}

// pending is a login between the redirect and the callback, kept in the
// cookie [CookieName].
type pending struct {
	State       string `json:"state"`
	NonceHash   string `json:"nonce_hash"`
	CallbackURL string `json:"callback_url"`
	ReturnTo    string `json:"return_to,omitempty"`
	Expires     int64  `json:"expires"`
}

// Redirect sends the user to Apple to sign in, and keeps the login's state,
// the hash of its nonce and returnTo in the cookie [CookieName]. The cookie is
// SameSite=None and Secure, because Apple's callback is a cross-site POST, on
// which the browser sends no SameSite=Lax cookie (the session's included).
//
// returnTo is where the app sends the user once signed in, handed back by
// [Apple.User]: empty, a path on this site, or a URL of the app's own origin.
// Any other answers [ErrReturnTo].
func (a *Apple) Redirect(r *web.Request, returnTo string) *web.Response {
	returnTo, ok := sameSite(r, returnTo)
	if !ok {
		return web.Fail(ErrReturnTo)
	}
	if _, faked := fakeOf(r.Context()); faked {
		return inertia.Location("https://social.fake/apple/authorize")
	}
	state, nonce := rand.Text(), rand.Text()
	nonceHash := sha256.Sum256([]byte(nonce))
	login := pending{
		State:       state,
		NonceHash:   base64.RawURLEncoding.EncodeToString(nonceHash[:]),
		CallbackURL: urls.To(r, a.cfg.RedirectURI),
		ReturnTo:    returnTo,
		Expires:     a.cfg.Now().Add(loginLifetime).Unix(),
	}
	value, err := json.Marshal(login)
	if err != nil {
		return web.Fail(err)
	}
	authorize, err := url.Parse(a.cfg.AuthorizeURL)
	if err != nil {
		return web.Fail(providerError("the authorize URL is invalid: %v", err))
	}
	query := authorize.Query()
	query.Set("client_id", a.cfg.ClientID)
	query.Set("redirect_uri", login.CallbackURL)
	query.Set("response_type", "code")
	query.Set("response_mode", "form_post")
	query.Set("scope", strings.Join(a.cfg.Scopes, " "))
	query.Set("state", state)
	query.Set("nonce", nonce)
	authorize.RawQuery = query.Encode()

	kept := cookie.New(CookieName, string(value), loginLifetime)
	kept.Path, kept.SameSite, kept.Secure = "/", http.SameSiteNoneMode, true

	return inertia.Location(authorize.String()).WithCookie(kept)
}

// Login is a finished sign-in with Apple.
type Login struct {
	// Profile is the user: Provider is [Provider], ID Apple's sub, Email and
	// EmailVerified as Apple's ID token states them, Name only on the user's
	// first sign-in (Apple sends it once), Token the tokens of the exchange and
	// Raw the ID token's claims.
	Profile *social.Profile
	// ReturnTo is the return URL given to [Apple.Redirect], or empty.
	ReturnTo string
}

// User finishes the login on the callback's POST: it checks the state against
// the cookie [Apple.Redirect] set, exchanges the code for tokens with a signed
// client secret, verifies the ID token (signature, issuer, audience, expiry and
// nonce) and returns the user. It returns [social.ErrInvalidState] when the
// POST does not answer a login this browser started, [social.ErrDenied] when
// the user cancelled at Apple, and a [*social.ProviderError] when Apple fails
// or a check fails: none of them signs anyone in. Pass the response to [Clear]
// whatever the outcome.
func (a *Apple) User(r *web.Request) (*Login, error) {
	if fake, faked := fakeOf(r.Context()); faked {
		if fake.err != nil {
			return nil, fake.err
		}
		profile := *fake.profile
		profile.Provider = Provider

		return &Login{Profile: &profile}, nil
	}
	login, ok := a.pendingOf(r)
	if !ok || subtle.ConstantTimeCompare([]byte(r.PostFormValue("state")), []byte(login.State)) != 1 {
		return nil, social.ErrInvalidState
	}
	if reason := r.PostFormValue("error"); reason != "" {
		if reason == "user_cancelled_authorize" {
			return nil, social.ErrDenied
		}

		return nil, providerError("Apple returned %s to the callback", reason)
	}
	code := r.PostFormValue("code")
	if code == "" {
		return nil, social.ErrInvalidState
	}
	nonceHash, err := base64.RawURLEncoding.DecodeString(login.NonceHash)
	if err != nil {
		return nil, social.ErrInvalidState
	}

	issued, err := a.exchange(r.Context(), code, login.CallbackURL)
	if err != nil {
		return nil, err
	}
	claims, err := verifyIDToken(r.Context(), a.keys, issued.IDToken, a.cfg.ClientID, nonceHash, a.cfg.Now())
	if err != nil {
		return nil, providerError("%v", err)
	}

	email := text(claims, "email")
	verified := false
	switch claim := claims["email_verified"].(type) {
	case bool:
		verified = claim
	case string:
		verified = claim == "true"
	}
	token := social.Token{Access: issued.AccessToken, Refresh: issued.RefreshToken, Scopes: a.cfg.Scopes}
	if issued.ExpiresIn > 0 {
		token.ExpiresAt = a.cfg.Now().Add(time.Duration(issued.ExpiresIn) * time.Second)
	}
	returnTo, _ := sameSite(r, login.ReturnTo)

	return &Login{
		Profile: &social.Profile{
			Provider:      Provider,
			ID:            text(claims, "sub"),
			Name:          nameOf(r.PostFormValue("user")),
			Email:         email,
			EmailVerified: verified && email != "",
			Token:         token,
			Raw:           claims,
		},
		ReturnTo: returnTo,
	}, nil
}

// Clear returns res with the login's cookie removed. Pass the callback's
// response to it whether the login succeeded or not.
func Clear(res *web.Response) *web.Response {
	gone := cookie.Forget(CookieName)
	gone.Path, gone.SameSite, gone.Secure = "/", http.SameSiteNoneMode, true

	return res.WithCookie(gone)
}

func (a *Apple) pendingOf(r *web.Request) (pending, bool) {
	value := r.CookieValue(CookieName)
	if value == "" {
		return pending{}, false
	}
	var login pending
	if err := json.Unmarshal([]byte(value), &login); err != nil || login.State == "" {
		return pending{}, false
	}
	if a.cfg.Now().Unix() > login.Expires {
		return pending{}, false
	}

	return login, true
}

type tokenResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	ExpiresIn    int64  `json:"expires_in"`
	IDToken      string `json:"id_token"`
	Error        string `json:"error"`
}

func (a *Apple) exchange(ctx context.Context, code, callbackURL string) (*tokenResponse, error) {
	secret, err := a.secret.Token(a.cfg.Now())
	if err != nil {
		return nil, providerError("%v", err)
	}
	form := url.Values{
		"client_id":     {a.cfg.ClientID},
		"client_secret": {secret},
		"code":          {code},
		"grant_type":    {"authorization_code"},
		"redirect_uri":  {callbackURL},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.cfg.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, providerError("the token URL is invalid: %v", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	res, err := a.cfg.HTTPClient.Do(req)
	if err != nil {
		return nil, providerError("couldn't reach Apple's token endpoint: %v", err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return nil, providerError("reading Apple's token response: %v", err)
	}
	var issued tokenResponse
	if err := json.Unmarshal(body, &issued); err != nil {
		return nil, providerError("Apple's token endpoint answered HTTP %d without JSON", res.StatusCode)
	}
	if res.StatusCode != http.StatusOK || issued.Error != "" {
		return nil, providerError("Apple refused the code: HTTP %d %s", res.StatusCode, issued.Error)
	}
	if issued.IDToken == "" {
		return nil, providerError("Apple's token response has no id_token")
	}

	return &issued, nil
}

// nameOf reads the name from the user field Apple posts on a user's first
// sign-in only. The field comes from the browser, not from Apple's signed
// token, so nothing but the display name is taken from it.
func nameOf(field string) string {
	if field == "" {
		return ""
	}
	var user struct {
		Name struct {
			FirstName string `json:"firstName"`
			LastName  string `json:"lastName"`
		} `json:"name"`
	}
	if err := json.Unmarshal([]byte(field), &user); err != nil {
		return ""
	}

	return strings.TrimSpace(user.Name.FirstName + " " + user.Name.LastName)
}

// sameSite returns returnTo when it is empty, a path on this site, or an
// absolute URL of the app's own origin.
func sameSite(r *web.Request, returnTo string) (string, bool) {
	if returnTo == "" {
		return "", true
	}
	if strings.ContainsAny(returnTo, "\\\r\n\t") {
		return "", false
	}
	target, err := url.Parse(returnTo)
	if err != nil || target.User != nil {
		return "", false
	}
	if target.Scheme == "" && target.Host == "" {
		// A path, but not //host, which browsers read as another site.
		if !strings.HasPrefix(returnTo, "/") || strings.HasPrefix(returnTo, "//") {
			return "", false
		}

		return returnTo, true
	}
	app, err := url.Parse(urls.To(r, "/"))
	if err != nil || !strings.EqualFold(target.Scheme, app.Scheme) || !strings.EqualFold(target.Host, app.Host) {
		return "", false
	}

	return returnTo, true
}

func providerError(format string, args ...any) error {
	return &social.ProviderError{Provider: Provider, Reason: fmt.Sprintf("apple: "+format, args...)}
}

type fakeKey struct{}

type fake struct {
	profile *social.Profile
	err     error
}

// Fake returns a copy of ctx in which signing in with Apple is short-circuited,
// for the app's tests: [Apple.Redirect] redirects to
// https://social.fake/apple/authorize, and [Apple.User] returns a copy of
// profile with its Provider set, without a cookie, a state or Apple. It is
// this package's [social.Fake], which cannot reach a provider outside
// social.User.
func Fake(ctx context.Context, profile *social.Profile) context.Context {
	return context.WithValue(ctx, fakeKey{}, fake{profile: profile})
}

// FakeDenied returns a copy of ctx in which [Apple.User] returns
// [social.ErrDenied], as if the user cancelled at Apple.
func FakeDenied(ctx context.Context) context.Context {
	return context.WithValue(ctx, fakeKey{}, fake{err: social.ErrDenied})
}

func fakeOf(ctx context.Context) (fake, bool) {
	outcome, ok := ctx.Value(fakeKey{}).(fake)

	return outcome, ok
}
