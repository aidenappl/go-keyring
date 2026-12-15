package keyring

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
)

// SourceEnvVar selects where configuration is resolved from. Setting it to
// "env" skips the Keyring API entirely and reads only the process environment.
//
// Services set this in tests and CI so a test process can never pick up
// production secrets from a developer's configured Keyring.
const SourceEnvVar = "KEYRING_SOURCE"

// EnvOnly reports whether Keyring lookups are disabled via SourceEnvVar.
func EnvOnly() bool { return strings.EqualFold(os.Getenv(SourceEnvVar), "env") }

// keyIDHint returns a short, non-identifying prefix of an access key ID for
// error messages, so a stale or cycled token can be recognised without the
// full ID (and never the secret) appearing in logs.
func keyIDHint(id string) string {
	switch {
	case id == "":
		return "(empty)"
	case len(id) >= 8:
		return id[:4] + "…"
	case len(id) >= 4:
		return id[:2] + "…"
	default:
		return "…"
	}
}

// LookupErr resolves a configuration value and reports why it could not.
//
// Resolution order is the same as Lookup: the process environment first, then
// the Keyring API (unless EnvOnly()). The error, when non-nil, wraps exactly one
// of these causes so callers can errors.Is on it:
//
//   - ErrNotFound + ErrNotConfigured: not in the environment, and Keyring is not
//     configured (KEYRING_* unset) or KEYRING_SOURCE=env.
//   - ErrNotFound: not in the environment, and Keyring answered without it.
//   - ErrUnauthorized: Keyring rejected the token (401/403). The message names
//     only a prefix of KEYRING_ACCESS_KEY_ID — never the secret.
//   - ErrUnavailable: Keyring could not be reached or answered 5xx.
//   - ErrMalformedResponse: Keyring answered something unparseable.
func LookupErr(ctx context.Context, key string) (string, error) {
	if v, ok := os.LookupEnv(key); ok && v != "" {
		return v, nil
	}
	if EnvOnly() {
		return "", fmt.Errorf("keyring: %q not set in the environment (%s=env): %w: %w",
			key, SourceEnvVar, ErrNotFound, ErrNotConfigured)
	}
	c, err := New()
	if err != nil {
		// Keyring is not configured in this environment; env is all we have.
		return "", fmt.Errorf("keyring: %q not set in the environment, and Keyring is not configured (%v): %w: %w",
			key, err, ErrNotFound, ErrNotConfigured)
	}
	v, err := c.Get(ctx, key)
	switch {
	case errors.Is(err, ErrUnauthorized):
		return "", fmt.Errorf("keyring: %q not set in the environment, and Keyring rejected the token — check KEYRING_ACCESS_KEY_ID and KEYRING_SECRET_ACCESS_KEY (a cycled token changes both): %w", key, err)
	case errors.Is(err, ErrUnavailable):
		return "", fmt.Errorf("keyring: %q not set in the environment, and Keyring is unavailable: %w", key, err)
	case err != nil && !errors.Is(err, ErrNotFound):
		return "", fmt.Errorf("keyring: %q not set in the environment, and Keyring failed: %w", key, err)
	case err != nil || v == "":
		return "", fmt.Errorf("keyring: %q not found in the environment or Keyring: %w", key, ErrNotFound)
	}
	return v, nil
}

// Lookup resolves a configuration value, reporting whether it was found.
//
// Resolution order:
//
//  1. the process environment (so local development and tests can override, and
//     so a value already injected by InjectEnv is reused without a network call)
//  2. the Keyring API, when it is configured and EnvOnly() is false
//
// Unlike Get, a Keyring that is unreachable or unconfigured is not an error —
// Lookup simply reports the value as not found, which lets a service run purely
// from environment variables. Use LookupErr or Resolve to learn why a value was
// not found (absent, rejected credentials, Keyring down).
func Lookup(ctx context.Context, key string) (string, bool) {
	v, err := LookupErr(ctx, key)
	return v, err == nil
}

// Resolve returns the value for key, or an error that says why it could not:
// not set anywhere (ErrNotFound), Keyring not configured (ErrNotConfigured),
// credentials rejected (ErrUnauthorized), or Keyring unavailable
// (ErrUnavailable). See LookupErr.
func Resolve(ctx context.Context, key string) (string, error) {
	return LookupErr(ctx, key)
}

// MustResolve returns the value for key and panics when it cannot be resolved.
// Intended for service startup, where missing configuration is fatal. The panic
// value is the error from Resolve, so a rejected token or a Keyring outage is
// reported as such rather than as a missing key.
//
// Prefer this over MustGet: it succeeds when the value is present in the
// environment even if the Keyring API is unreachable or unconfigured, which is
// the normal situation in tests and CI.
func MustResolve(key string) string {
	v, err := Resolve(context.Background(), key)
	if err != nil {
		panic(err)
	}
	return v
}

// ResolveOr returns the value for key, or fallback when it cannot be resolved
// for any reason. It never contacts Keyring when the value is already in the
// environment.
func ResolveOr(ctx context.Context, key, fallback string) string {
	if v, ok := Lookup(ctx, key); ok {
		return v
	}
	return fallback
}
