package keyring

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// These tests deliberately leave KEYRING_URL unset, which is the situation in
// CI and in any test process: Keyring is unreachable, so resolution must fall
// back to the environment instead of failing.

func TestLookup_FromEnvironment(t *testing.T) {
	t.Setenv("TEST_SECRET", "from-env")

	v, ok := Lookup(context.Background(), "TEST_SECRET")
	if !ok || v != "from-env" {
		t.Errorf("Lookup = (%q, %v), want (%q, true)", v, ok, "from-env")
	}
}

func TestLookup_MissingIsNotAnError(t *testing.T) {
	if v, ok := Lookup(context.Background(), "DEFINITELY_NOT_SET_ANYWHERE"); ok {
		t.Errorf("Lookup = (%q, true), want not found", v)
	}
}

func TestLookup_EmptyEnvValueIsNotFound(t *testing.T) {
	// An empty value is treated as unset, so a fallback still applies.
	t.Setenv("EMPTY_SECRET", "")
	if _, ok := Lookup(context.Background(), "EMPTY_SECRET"); ok {
		t.Error("an empty env value should not count as found")
	}
}

func TestEnvOnly_SkipsKeyring(t *testing.T) {
	t.Setenv(SourceEnvVar, "env")
	if !EnvOnly() {
		t.Fatal("EnvOnly = false, want true")
	}
	t.Setenv("ENV_ONLY_SECRET", "value")
	if v, ok := Lookup(context.Background(), "ENV_ONLY_SECRET"); !ok || v != "value" {
		t.Errorf("Lookup = (%q, %v), want (%q, true)", v, ok, "value")
	}
}

func TestEnvOnly_DefaultsOff(t *testing.T) {
	if EnvOnly() {
		t.Error("EnvOnly should be false when KEYRING_SOURCE is unset")
	}
}

func TestResolve_ErrorNamesTheKey(t *testing.T) {
	_, err := Resolve(context.Background(), "MISSING_KEY_XYZ")
	if err == nil {
		t.Fatal("Resolve returned nil error for a missing key")
	}
	if got := err.Error(); got == "" {
		t.Error("Resolve error should describe the missing key")
	}
}

func TestResolveOr_FallsBack(t *testing.T) {
	if got := ResolveOr(context.Background(), "NOT_SET_ANYWHERE", "fallback"); got != "fallback" {
		t.Errorf("ResolveOr = %q, want %q", got, "fallback")
	}

	t.Setenv("SET_SOMEWHERE", "real")
	if got := ResolveOr(context.Background(), "SET_SOMEWHERE", "fallback"); got != "real" {
		t.Errorf("ResolveOr = %q, want %q", got, "real")
	}
}

func TestMustResolve_ReturnsAndPanics(t *testing.T) {
	t.Setenv("PRESENT_SECRET", "here")
	if got := MustResolve("PRESENT_SECRET"); got != "here" {
		t.Errorf("MustResolve = %q, want %q", got, "here")
	}

	defer func() {
		if recover() == nil {
			t.Error("MustResolve should panic when the key is absent everywhere")
		}
	}()
	MustResolve("ABSENT_SECRET_XYZ")
}

// keyringServer starts an httptest Keyring and points KEYRING_* at it. The
// access key ID is long enough that only its 4-character prefix may appear in
// errors; the secret must never appear.
func keyringServer(t *testing.T, h http.HandlerFunc) (accessKeyID, secret string) {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	accessKeyID, secret = "AKIDtestprefix1234", "super-secret-value"
	t.Setenv("KEYRING_URL", srv.URL)
	t.Setenv("KEYRING_ACCESS_KEY_ID", accessKeyID)
	t.Setenv("KEYRING_SECRET_ACCESS_KEY", secret)
	t.Setenv(SourceEnvVar, "")
	return accessKeyID, secret
}

func TestResolve_AgainstKeyring(t *testing.T) {
	cases := []struct {
		name     string
		handler  http.HandlerFunc
		closed   bool // server unreachable
		key      string
		want     string
		wantErr  error
		notErr   []error
		wantText string
	}{
		{
			name: "200 with key",
			handler: func(w http.ResponseWriter, r *http.Request) {
				_, _ = fmt.Fprint(w, `{"data":[{"key":"APP_DSN","value":"dsn-value"}]}`)
			},
			key: "APP_DSN", want: "dsn-value",
		},
		{
			name: "200 without key",
			handler: func(w http.ResponseWriter, r *http.Request) {
				_, _ = fmt.Fprint(w, `{"data":[{"key":"OTHER","value":"x"}]}`)
			},
			key: "APP_DSN", wantErr: ErrNotFound,
			notErr: []error{ErrUnauthorized, ErrUnavailable, ErrNotConfigured}, wantText: "not found",
		},
		{
			name: "401 unknown access key",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = fmt.Fprint(w, `{"success":false,"error":"unknown_access_key"}`)
			},
			key: "APP_DSN", wantErr: ErrUnauthorized,
			notErr: []error{ErrNotFound, ErrUnavailable}, wantText: "AKID…",
		},
		{
			name: "403 inactive token",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusForbidden)
			},
			key: "APP_DSN", wantErr: ErrUnauthorized, notErr: []error{ErrNotFound},
		},
		{
			name: "404 from the API",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusNotFound)
			},
			key: "APP_DSN", wantErr: ErrMalformedResponse,
			notErr: []error{ErrNotFound, ErrUnauthorized, ErrUnavailable},
		},
		{
			name: "503",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusServiceUnavailable)
			},
			key: "APP_DSN", wantErr: ErrUnavailable,
			notErr: []error{ErrNotFound, ErrUnauthorized}, wantText: "unavailable",
		},
		{
			name:    "unreachable",
			handler: func(w http.ResponseWriter, r *http.Request) {},
			closed:  true,
			key:     "APP_DSN", wantErr: ErrUnavailable,
			notErr: []error{ErrNotFound, ErrUnauthorized},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			keyID, secret := keyringServer(t, tc.handler)
			if tc.closed {
				srv := httptest.NewServer(tc.handler)
				srv.Close()
				t.Setenv("KEYRING_URL", srv.URL)
			}

			got, err := Resolve(context.Background(), tc.key)
			if tc.wantErr == nil {
				if err != nil || got != tc.want {
					t.Fatalf("Resolve = (%q, %v), want (%q, nil)", got, err, tc.want)
				}
				if v, ok := Lookup(context.Background(), tc.key); !ok || v != tc.want {
					t.Errorf("Lookup = (%q, %v), want (%q, true)", v, ok, tc.want)
				}
				return
			}
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("Resolve error = %v, want errors.Is(..., %v)", err, tc.wantErr)
			}
			for _, e := range tc.notErr {
				if errors.Is(err, e) {
					t.Errorf("Resolve error = %v, must not match %v", err, e)
				}
			}
			msg := err.Error()
			if !strings.Contains(msg, tc.key) {
				t.Errorf("error %q does not name the key %q", msg, tc.key)
			}
			if tc.wantText != "" && !strings.Contains(msg, tc.wantText) {
				t.Errorf("error %q does not contain %q", msg, tc.wantText)
			}
			if strings.Contains(msg, secret) || strings.Contains(msg, keyID) {
				t.Errorf("error %q leaks the secret or the full access key ID", msg)
			}
			// Lookup stays (string, bool): every failure is "not found".
			if _, ok := Lookup(context.Background(), tc.key); ok {
				t.Error("Lookup reported found on a failure")
			}
			// MustResolve panics with the same classified error.
			func() {
				defer func() {
					r := recover()
					perr, isErr := r.(error)
					if !isErr || !errors.Is(perr, tc.wantErr) {
						t.Errorf("MustResolve panic = %v, want errors.Is(..., %v)", r, tc.wantErr)
					}
				}()
				MustResolve(tc.key)
			}()
		})
	}
}

func TestResolve_EnvWinsOverRejectedKeyring(t *testing.T) {
	keyringServer(t, func(w http.ResponseWriter, r *http.Request) {
		t.Error("Keyring must not be contacted when the value is in the environment")
		w.WriteHeader(http.StatusUnauthorized)
	})
	t.Setenv("APP_DSN", "from-env")
	if got, err := Resolve(context.Background(), "APP_DSN"); err != nil || got != "from-env" {
		t.Errorf("Resolve = (%q, %v), want (%q, nil)", got, err, "from-env")
	}
}

func TestResolve_NotConfigured(t *testing.T) {
	t.Setenv("KEYRING_URL", "")
	_, err := Resolve(context.Background(), "MISSING_KEY_XYZ")
	if !errors.Is(err, ErrNotFound) || !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("Resolve error = %v, want ErrNotFound and ErrNotConfigured", err)
	}
	if errors.Is(err, ErrUnauthorized) || errors.Is(err, ErrUnavailable) {
		t.Errorf("Resolve error = %v, must not be unauthorized/unavailable", err)
	}

	t.Setenv(SourceEnvVar, "env")
	_, err = Resolve(context.Background(), "MISSING_KEY_XYZ")
	if !errors.Is(err, ErrNotFound) || !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("env-only Resolve error = %v, want ErrNotFound and ErrNotConfigured", err)
	}
}

func TestKeyIDHint(t *testing.T) {
	cases := map[string]string{"": "(empty)", "abc": "…", "abcdef": "ab…", "AKIDtestprefix": "AKID…"}
	for in, want := range cases {
		if got := keyIDHint(in); got != want {
			t.Errorf("keyIDHint(%q) = %q, want %q", in, got, want)
		}
	}
}
