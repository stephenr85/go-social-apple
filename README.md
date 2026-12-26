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
- `User`, on the callback's `POST`, checks the state, exchanges the code with a client secret it signs and renews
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

Keep the key out of the repository. Each client secret is signed for a day (`Config.SecretLifetime`, at most Apple's
six months) and signed again before it runs out.

## Routes

```go
import (
	apple "github.com/stephenr85/go-social-apple"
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
route.Post("/auth/apple/callback", func(r *web.Request) *web.Response {
	login, err := signIn.User(r)
	if err != nil {
		return apple.Clear(web.Fail(err))
	}
	profile := login.Profile
	// Find or create the user by profile.Provider ("apple") and profile.ID (Apple's sub),
	// link by profile.VerifiedEmail() only, then sign them in with auth.Login(r, user, false).
	return apple.Clear(web.Redirect(cmp.Or(login.ReturnTo, "/dashboard")))
})
```

and exclude the callback from the CSRF check, since Apple's `POST` carries no CSRF token:

```go
Middleware: func(m *laravel.Middleware, cfg *config.Config) {
	m.Replace(middleware.ValidateCSRFToken{Except: []string{"auth/apple/callback"}})
},
```

What stands in for the token is the login's state, which `Redirect` keeps in a cookie of this package and `User`
compares in constant time.

### What to know about the callback

- **The login's cookie.** Apple's callback is a cross-site `POST`, on which browsers do not send a `SameSite=Lax`
  cookie, the session's included. So `Redirect` keeps the login (its state, the SHA-256 of its nonce, the callback URL
  and the return URL) in its own cookie, `apple_login`: `SameSite=None`, `Secure`, `HttpOnly`, ten minutes, encrypted
  by the web group's `EncryptCookies`. `Clear` removes it; pass every callback response through it.
- **A fresh session.** Because the session cookie is not sent on that `POST`, the callback runs in a new session, and
  `auth.Login` signs the user into it. Anything the app put in the session before the redirect is not there; a URL to
  come back to goes through `Redirect`'s `returnTo` and comes back as `Login.ReturnTo`.
- **The return URL** must be a path on this site (`/settings`, not `//other.example`) or an absolute URL of the app's
  own origin. Anything else makes `Redirect` answer HTTP 400 (`apple.ErrReturnTo`) and start no login.
- **The name** comes only on a user's first sign-in, in the `user` field Apple posts; keep it then. It is the one thing
  read from that field, which the browser sends unsigned. The email is read from the verified ID token only, and
  `EmailVerified` is Apple's `email_verified` claim. A user who hides their email has a `privaterelay.appleid.com`
  address (`profile.Raw["is_private_email"]`).
- **Errors** are the social package's: `social.ErrInvalidState` (403) for a `POST` that answers no login this browser
  started, or one older than ten minutes; `social.ErrDenied` (403) when the user cancelled at Apple; and a
  `*social.ProviderError` (502) when Apple fails or a check of the ID token fails.

## Testing an app that uses it

`social.Fake` cannot reach a provider outside `social.User`, so this package has its own:

```go
client.WithContext(func(ctx context.Context) context.Context {
	return apple.Fake(ctx, &social.Profile{ID: "001234.abcd", Email: "ada@example.com", EmailVerified: true})
})
client.WithContext(apple.FakeDenied)
```

## This package's tests

`go vet ./...` and `go test ./...`. The tests make their keys as they run and answer for Apple with a fake token and
keys endpoint; no key is kept in the repository. They cover a full form-post sign-in, the client secret and its
renewal, each failed check of the ID token, the cached and rotated keys, the return URL and the name sent only on the
first sign-in. A sign-in against Apple itself needs an enrolled developer account and has not been part of them.

## License

MIT; see [LICENSE](LICENSE).
