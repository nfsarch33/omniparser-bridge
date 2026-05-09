package signing

import (
	"errors"
	"testing"
	"time"
)

func TestNewSignerRejectsShortSecret(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		key  []byte
	}{
		{name: "empty", key: nil},
		{name: "31_bytes", key: bytesOfLen(31)},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := NewSigner(tc.key)
			if !errors.Is(err, ErrSecretTooShort) {
				t.Fatalf("want ErrSecretTooShort, got %v", err)
			}
		})
	}
}

func TestSignAndVerifyRoundTrip(t *testing.T) {
	t.Parallel()
	signer := newTestSigner(t)
	clock := func() time.Time { return time.Unix(1_700_000_000, 0).UTC() }

	body := []byte(`{"image":"data:image/png;base64,iVBORw0KGgo="}`)
	signed, err := signer.Sign(SignInput{
		Body:        body,
		IssuedAt:    clock(),
		PathAndArgs: "/v1/parse",
	})
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	if len(signed.Signature) != HexSignatureLen {
		t.Fatalf("signature length = %d, want %d", len(signed.Signature), HexSignatureLen)
	}

	got, err := signer.Verify(VerifyInput{
		Body:         body,
		PathAndArgs:  "/v1/parse",
		IssuedAt:     signed.IssuedAt,
		Signature:    signed.Signature,
		Now:          clock(),
		ReplayWindow: time.Minute,
	})
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if !got.Valid {
		t.Fatalf("verify result valid=false, want true")
	}
}

func TestVerifyTamperedBodyIsRejected(t *testing.T) {
	t.Parallel()
	signer := newTestSigner(t)
	now := time.Unix(1_700_000_000, 0).UTC()

	signed, err := signer.Sign(SignInput{
		Body:        []byte(`{"a":1}`),
		IssuedAt:    now,
		PathAndArgs: "/v1/parse",
	})
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	_, err = signer.Verify(VerifyInput{
		Body:         []byte(`{"a":2}`), // tampered
		PathAndArgs:  "/v1/parse",
		IssuedAt:     signed.IssuedAt,
		Signature:    signed.Signature,
		Now:          now,
		ReplayWindow: time.Minute,
	})
	if !errors.Is(err, ErrSignatureMismatch) {
		t.Fatalf("want ErrSignatureMismatch, got %v", err)
	}
}

func TestVerifyTamperedPathIsRejected(t *testing.T) {
	t.Parallel()
	signer := newTestSigner(t)
	now := time.Unix(1_700_000_000, 0).UTC()
	body := []byte(`{}`)

	signed, err := signer.Sign(SignInput{
		Body:        body,
		IssuedAt:    now,
		PathAndArgs: "/v1/parse",
	})
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	_, err = signer.Verify(VerifyInput{
		Body:         body,
		PathAndArgs:  "/v2/parse", // tampered
		IssuedAt:     signed.IssuedAt,
		Signature:    signed.Signature,
		Now:          now,
		ReplayWindow: time.Minute,
	})
	if !errors.Is(err, ErrSignatureMismatch) {
		t.Fatalf("want ErrSignatureMismatch, got %v", err)
	}
}

func TestVerifyOutsideReplayWindowIsRejected(t *testing.T) {
	t.Parallel()
	signer := newTestSigner(t)
	issued := time.Unix(1_700_000_000, 0).UTC()
	body := []byte(`{}`)

	signed, err := signer.Sign(SignInput{Body: body, IssuedAt: issued, PathAndArgs: "/v1/parse"})
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	cases := []struct {
		name string
		now  time.Time
	}{
		{name: "future_skew", now: issued.Add(2 * time.Minute)},
		{name: "stale_request", now: issued.Add(-2 * time.Minute)},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := signer.Verify(VerifyInput{
				Body:         body,
				PathAndArgs:  "/v1/parse",
				IssuedAt:     signed.IssuedAt,
				Signature:    signed.Signature,
				Now:          tc.now,
				ReplayWindow: time.Minute,
			})
			if !errors.Is(err, ErrReplayWindowExceeded) {
				t.Fatalf("want ErrReplayWindowExceeded, got %v", err)
			}
		})
	}
}

func TestVerifyInvalidSignatureFormatIsRejected(t *testing.T) {
	t.Parallel()
	signer := newTestSigner(t)
	cases := []struct {
		name string
		sig  string
	}{
		{name: "empty", sig: ""},
		{name: "wrong_len", sig: "abcd"},
		{name: "non_hex", sig: bytesAsString(HexSignatureLen, 'z')},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := signer.Verify(VerifyInput{
				Body:         []byte(`{}`),
				PathAndArgs:  "/v1/parse",
				IssuedAt:     time.Unix(1, 0).UTC(),
				Signature:    tc.sig,
				Now:          time.Unix(1, 0).UTC(),
				ReplayWindow: time.Minute,
			})
			if !errors.Is(err, ErrSignatureMalformed) {
				t.Fatalf("want ErrSignatureMalformed, got %v", err)
			}
		})
	}
}

func newTestSigner(t *testing.T) *Signer {
	t.Helper()
	signer, err := NewSigner(bytesOfLen(32))
	if err != nil {
		t.Fatalf("NewSigner: %v", err)
	}
	return signer
}

func bytesOfLen(n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = byte('a' + (i % 26))
	}
	return out
}

func bytesAsString(n int, b byte) string {
	out := make([]byte, n)
	for i := range out {
		out[i] = b
	}
	return string(out)
}
