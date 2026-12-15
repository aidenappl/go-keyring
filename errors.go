package keyring

import "errors"

// Sentinel errors returned by Client methods and the Resolve family.
var (
	// ErrUnauthorized is returned when the API responds with 401 or 403,
	// indicating the credentials are invalid or the token is inactive. A
	// cycled token also lands here: cycling replaces the access key ID as
	// well as the secret, so a service still holding the old pair gets 401.
	ErrUnauthorized = errors.New("keyring: unauthorized — credentials invalid or token inactive")

	// ErrUnavailable is returned when the Keyring API cannot be reached
	// within the configured timeout, or answers with a 5xx status.
	ErrUnavailable = errors.New("keyring: API unavailable")

	// ErrMalformedResponse is returned when the API returns a response body
	// that cannot be parsed, or an unexpected non-5xx status. A 5xx status
	// wraps both ErrUnavailable and ErrMalformedResponse (the latter for
	// compatibility with callers written before v1.2.0).
	ErrMalformedResponse = errors.New("keyring: malformed response from API")

	// ErrNotFound is returned when a key is set neither in the environment
	// nor in the secrets granted to the token.
	ErrNotFound = errors.New("keyring: not found")

	// ErrNotConfigured is returned (wrapped alongside ErrNotFound) by the
	// Resolve family when a key is absent from the environment and Keyring
	// cannot be used: KEYRING_URL / KEYRING_ACCESS_KEY_ID /
	// KEYRING_SECRET_ACCESS_KEY are not all set, or KEYRING_SOURCE=env.
	ErrNotConfigured = errors.New("keyring: not configured")
)
