# go-social-apple

Sign in with Apple for [Laravel for Go](https://go.laravel.com)'s social login (`go.laravel.com/auth/social`).

```sh
go get github.com/stephenr85/go-social-apple
```

Apple does not fit `social.OAuth2`: it has no user info endpoint (the user's id and email are only in the ID token),
it answers by a form `POST` when the name or email is asked for, and its client secret is a JWT the app signs. So this
package owns Apple's whole login and hands the app a `*social.Profile`, which the app signs in exactly as it signs in a
Google or GitHub user:

- `Redirect` sends the user to Apple with a state and a nonce (`response_mode=form_post`, scopes `name email`).
- `Callback` takes Apple's cross-site form `POST`. It runs without the app's session: it keeps Apple's answer in the
  login cookie and answers `303 See Other` to the continue route, a `GET` on the app's own site.
- `User`, on that `GET`, where the browser sends the app's session as usual, checks the state, exchanges the code with a client secret it signs and renews
  itself, and verifies the ID token: its RS256 signature against Apple's published keys (fetched, cached for a day and
  fetched once more when a token names a key it does not hold), its issuer, audience, expiry and nonce. A token that
  fails any check signs no one in.

## Setting up at Apple

In your Apple developer account (Certificates, Identifiers & Profiles):

1. An **App ID** with *Sign in with Apple* enabled.
2. A **Services ID** (this is the client id, such as `com.example.web`), with *Sign in with Apple* configured for your
   domain and the **Return URL** `https://your-app.example/auth/apple/callback`. Apple accepts only `https` return URLs.
3. A **Key** with *Sign in with Apple* enabled. Apple lets you download its `.p8` file once. Note its Key ID, and your
   Team ID.

## Configuration

`apple.ConfigFromEnv()` reads:

| Variable | What |
| --- | --- |
| `APPLE_CLIENT_ID` | The Services ID |
| `APPLE_TEAM_ID` | The Team ID |
| `APPLE_KEY_ID` | The key's Key ID |
| `APPLE_PRIVATE_KEY` | The `.p8` file's contents (line breaks may be written as `\n`), or else: |
| `APPLE_PRIVATE_KEY_PATH` | the `.p8` file's path |
| `APPLE_REDIRECT_URI` | Optional: the callback, a path or URL; `/auth/apple/callback` when empty |

`Config.ContinueURI` is the route the callback sends the browser on to, `/auth/apple/continue` by default.

Keep the key out of the repository. Each client secret is signed for a day (`Config.SecretLifetime`: whole seconds,
from a minute to Apple's six months) and signed again before it runs out.

The site must be served over HTTPS, and `SESSION_DOMAIN` must be empty: the login cookie is a `__Host-` cookie, which a
browser keeps only when it is `Secure`, has `Path=/` and has no `Domain`. With `SESSION_DOMAIN` set the framework would
give the cookie that domain, so `Redirect` refuses with `apple.ErrSessionDomain` (HTTP 500) rather than start a login
the browser would drop.

## Routes

Three routes, from [`example_test.go`](example_test.go), which the tests compile:

```go
import (
	"cmp"

	apple "github.com/stephenr85/go-social-apple"
	"go.laravel.com/auth"
	"go.laravel.com/middleware"
	"go.laravel.com/web"
)

cfg, err := apple.ConfigFromEnv()
if err != nil {
	return err
}
signIn, err := apple.New(cfg) // once, at start: it keeps the client secret and Apple's keys
if err != nil {
	return err
}

// In the web routes:
route.Get("/auth/apple/redirect", func(r *web.Request) *web.Response {
	return signIn.Redirect(r, r.URL.Query().Get("return"))
})
// Apple's cross-site POST: no session, so it cannot sign anyone out or start a
// session, and no CSRF token, which the login's state stands in for.
route.Post("/auth/apple/callback", signIn.Callback).
	Without(middleware.StartSession{}, middleware.ValidateCSRFToken{})
// The callback's 303 lands here, a GET with the app's own session.
route.Get("/auth/apple/continue", func(r *web.Request) *web.Response {
	login, err := signIn.User(r)
	if err != nil {
		return apple.Clear(web.Fail(err))
	}
	user, err := account(r, accounts, login.Profile) // see below
	if err != nil {
		return apple.Clear(web.Fail(err))
	}
	if err := auth.Login(r, user, false); err != nil {
		return apple.Clear(web.Fail(err))
	}
	return apple.Clear(web.Redirect(cmp.Or(login.ReturnTo, "/dashboard")))
})
```

If the app's web group has middleware of its own that reads the session (`auth.Session`, say), add it to the
callback's `Without` too: there is no session on that route, and `Callback` answers HTTP 500
(`apple.ErrCallbackSession`) on a route that still runs `StartSession`.

### Accounts and linking

The account is the provider and Apple's id for the user, `login.Profile.Provider` (`"apple"`) and `login.Profile.ID`
(Apple's `sub`). Never find a user by email: a profile whose email matches another user's is not that user, and with
Hide My Email the address is a relay. Linking Apple to a user who already has an account is the app's explicit step:
the app records the intent in its session (on a settings page, after the user signs in again there) before sending
them to `Redirect`, and the continue route, which runs in that same session, reads it. `account` in
[`example_test.go`](example_test.go) does this.

### What to know about the callback

- **The login's cookie.** Apple's callback is a cross-site `POST`, on which browsers do not send a `SameSite=Lax`
  cookie, the session's included. So `Redirect` keeps the login (its state, the SHA-256 of its nonce, the callback URL
  and the return URL) in its own cookie, `__Host-apple_login`: `Secure`, `Path=/`, no `Domain`, `SameSite=None`,
  `HttpOnly`, ten minutes, encrypted by the web group's `EncryptCookies`. `Callback` adds Apple's answer to it, once;
  `Clear` removes it, so pass every continue response through it. Being `__Host-`, the cookie cannot be set by a
  sibling subdomain.
- **The session is the app's own.** `Callback` neither reads nor writes the session, so Apple's `POST` cannot sign a
  signed-in user out or replace their session. The continue route runs in the session the browser had before the
  redirect, so what the app put there, a linking intent for one, is still there.
- **The return URL** must be a path on this site (`/settings`, not `//other.example`) or an absolute URL of the app's
  own origin. Anything else makes `Redirect` answer HTTP 400 (`apple.ErrReturnTo`) and start no login.
- **The name** comes only on a user's first sign-in, in the `user` field Apple posts; keep it then. It is the one thing
  read from that field, which the browser sends unsigned. The email is read from the verified ID token only, and
  `EmailVerified` is Apple's `email_verified` claim. A user who hides their email has a `privaterelay.appleid.com`
  address (`profile.Raw["is_private_email"]`).
- **Errors** are the social package's, from `User` on the continue route: `social.ErrInvalidState` (403) for an
  answer to no login this browser started, a continue with no answer from Apple, or a login older than ten minutes; `social.ErrDenied` (403) when the user cancelled at Apple; and a
  `*social.ProviderError` (502) when Apple fails or a check of the ID token fails.

## Testing an app that uses it

`social.Fake` cannot reach a provider outside `social.User`, so this package has its own. `WithContext` returns a new
client and leaves the one it is called on as it was, so keep the client it returns:

```go
signedIn := client.WithContext(func(ctx context.Context) context.Context {
	return apple.Fake(ctx, &social.Profile{ID: "001234.abcd", Email: "ada@example.com", EmailVerified: true})
})
res := signedIn.Get("/auth/apple/continue") // User returns the faked profile

cancelled := client.WithContext(apple.FakeDenied)
res = cancelled.Get("/auth/apple/continue") // User returns social.ErrDenied
```

Faked, `Callback` only answers 303 to the continue route.

## This package's tests

`go vet ./...` and `go test ./...`. The tests make their keys as they run and answer for Apple with a fake token and
keys endpoint; no key is kept in the repository. They cover a full form-post sign-in as a browser makes it (Apple's `POST`
with only the login cookie, then the continue `GET` with the session), that the session is kept on success and on
failure, the login cookie's attributes and a substituted cookie, the client secret and its renewal, each failed check
of the ID token (the audience in each shape), the cached and rotated keys, a key fetch that blocks no lookup, the
return URL and the name sent only on the first sign-in. A sign-in against Apple itself needs an enrolled developer account and has not been part of them.

## License

MIT; see [LICENSE](LICENSE).
