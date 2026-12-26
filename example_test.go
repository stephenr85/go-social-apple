package apple_test

import (
	"cmp"
	"context"
	"strconv"

	apple "github.com/stephenr85/go-social-apple"
	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/auth/social"
	"go.laravel.com/config"
	"go.laravel.com/middleware"
	"go.laravel.com/routing"
	"go.laravel.com/web"
)

// User is the app's user.
type User struct {
	ID       int64
	Password string
}

func (u User) AuthIdentifier() string    { return strconv.FormatInt(u.ID, 10) }
func (u User) AuthPassword() string      { return u.Password }
func (u User) AuthRememberToken() string { return "" }

// Accounts is the app's store of users and the provider accounts they sign in
// with, each keyed by provider and the provider's id for the user.
type Accounts interface {
	// ByProvider returns the user with the provider's account, or nil.
	ByProvider(ctx context.Context, provider social.Provider, id string) (*User, error)
	// ByID returns the user with the id, or nil.
	ByID(ctx context.Context, id string) (*User, error)
	// Link adds the provider's account to the user.
	Link(ctx context.Context, user *User, provider social.Provider, id string) error
	// Create makes a user with the provider's account.
	Create(ctx context.Context, profile *social.Profile) (*User, error)
}

// linkKey is the session key the app's settings page sets, after the user
// signs in again there, to the AuthIdentifier of the user who asked to link
// Apple.
const linkKey = "link_apple_to"

// account returns the user who signs in with profile. The account is the
// provider and the provider's id (Apple's sub), never the email: a profile
// whose email matches another user's is not that user. Linking Apple to an
// existing user is the app's explicit step, asked for in the app's own
// session before the redirect and read here, where that session runs.
func account(r *web.Request, accounts Accounts, profile *social.Profile) (*User, error) {
	ctx := r.Context()
	user, err := accounts.ByProvider(ctx, profile.Provider, profile.ID)
	if err != nil || user != nil {
		return user, err
	}
	if linkTo, ok := r.Session().Get(linkKey).(string); ok && linkTo != "" {
		r.Session().Put(linkKey, nil)
		user, err := accounts.ByID(ctx, linkTo)
		if err != nil || user == nil {
			return nil, cmp.Or(err, auth.ErrUnauthenticated)
		}

		return user, accounts.Link(ctx, user, profile.Provider, profile.ID)
	}

	return accounts.Create(ctx, profile)
}

// routes are the app's web routes for Apple.
func routes(signIn *apple.Apple, accounts Accounts) func(route *routing.Router, cfg *config.Config) {
	return func(route *routing.Router, cfg *config.Config) {
		route.Get("/auth/apple/redirect", func(r *web.Request) *web.Response {
			return signIn.Redirect(r, r.URL.Query().Get("return"))
		})
		// Apple's cross-site POST: no session, so it cannot sign anyone out or
		// start a session, and no CSRF token, which the login's state stands
		// in for. Take out, too, any middleware of the app's own that reads
		// the session.
		route.Post("/auth/apple/callback", signIn.Callback).
			Without(middleware.StartSession{}, middleware.ValidateCSRFToken{})
		// The callback's 303 lands here, a GET with the app's own session.
		route.Get("/auth/apple/continue", func(r *web.Request) *web.Response {
			login, err := signIn.User(r)
			if err != nil {
				return apple.Clear(web.Fail(err))
			}
			user, err := account(r, accounts, login.Profile)
			if err != nil {
				return apple.Clear(web.Fail(err))
			}
			if err := auth.Login(r, user, false); err != nil {
				return apple.Clear(web.Fail(err))
			}

			return apple.Clear(web.Redirect(cmp.Or(login.ReturnTo, "/dashboard")))
		})
	}
}

// The app's start: one Apple for the process, since it keeps the client
// secret and Apple's keys.
func Example() {
	var accounts Accounts // the app's own

	cfg, err := apple.ConfigFromEnv()
	if err != nil {
		panic(err)
	}
	signIn, err := apple.New(cfg)
	if err != nil {
		panic(err)
	}
	_ = laravel.Options{Routes: laravel.Routes{Web: routes(signIn, accounts)}}
}
