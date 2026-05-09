// Package signing implements the HMAC-SHA256 envelope used to
// authenticate every POST that crosses the omniparser-bridge from a
// MacBook agent to a wsl1 OmniParser worker.
//
// The wire format is intentionally minimal:
//
//	X-OmniBridge-Issued-At: 1700000000          (unix seconds, UTC)
//	X-OmniBridge-Signature: <64 hex chars>      (lowercase hex of HMAC-SHA256)
//
// The MAC is taken over the canonical preimage
// "<unix-secs>\n<path-and-args>\n<body-bytes>" so that path tampering,
// query-arg substitution, or body mutation all invalidate the
// signature. Verify uses crypto/subtle.ConstantTimeCompare to prevent
// timing oracles. A configurable replay window (default 60 s)
// rejects both stale and clock-skewed requests.
//
// The 32-byte minimum mirrors the existing ecommerce
// internal/adapter/signedurl pattern so operators have a single
// secret-length contract across the fleet.
package signing

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"time"
)

// HexSignatureLen is the wire-format length of an HMAC-SHA256
// signature encoded as lowercase hex (32 bytes -> 64 hex chars).
const HexSignatureLen = 64

// MinSecretBytes is the minimum acceptable HMAC key length. Mirrors
// the v2.3.0 licence-key generator and v2.5.0 Stripe-webhook secret
// length floors in the ecommerce stack.
const MinSecretBytes = 32

// Sentinel errors. Callers should match with errors.Is for stable
// behaviour across version bumps.
var (
	// ErrSecretTooShort indicates the HMAC key is shorter than
	// MinSecretBytes.
	ErrSecretTooShort = errors.New("signing: secret must be at least 32 bytes")
	// ErrSignatureMalformed indicates the signature is the wrong
	// length or contains non-hex characters.
	ErrSignatureMalformed = errors.New("signing: signature is malformed")
	// ErrSignatureMismatch indicates a constant-time MAC compare
	// failed; the request was tampered or signed with a different
	// secret.
	ErrSignatureMismatch = errors.New("signing: signature mismatch")
	// ErrReplayWindowExceeded indicates the request's IssuedAt is
	// outside the configured replay window.
	ErrReplayWindowExceeded = errors.New("signing: replay window exceeded")
)

// SignInput carries everything the Signer needs to mint an outbound
// signature. Body is hashed in full (not streamed) because OmniParser
// requests carry small base64 payloads.
type SignInput struct {
	Body        []byte
	PathAndArgs string
	IssuedAt    time.Time
}

// SignedEnvelope is the output of Sign. Callers stamp these onto the
// outbound HTTP request as headers + the original body.
type SignedEnvelope struct {
	IssuedAt  time.Time
	Signature string
}

// VerifyInput carries everything Verify needs to validate an inbound
// request. ReplayWindow MUST be > 0.
type VerifyInput struct {
	Body         []byte
	PathAndArgs  string
	IssuedAt     time.Time
	Signature    string
	Now          time.Time
	ReplayWindow time.Duration
}

// VerifyResult reports the verifier's verdict. Callers should treat
// any non-nil error as a hard reject regardless of Valid.
type VerifyResult struct {
	Valid bool
}

// Signer mints and verifies HMAC-SHA256 envelopes.
type Signer struct {
	secret []byte
}

// NewSigner constructs a Signer. The secret is copied so callers can
// reuse the source slice without surprising the verifier.
func NewSigner(secret []byte) (*Signer, error) {
	if len(secret) < MinSecretBytes {
		return nil, ErrSecretTooShort
	}
	return &Signer{secret: append([]byte(nil), secret...)}, nil
}

// Sign returns a SignedEnvelope for the given input. IssuedAt is
// truncated to whole seconds so the wire format and verifier preimage
// stay byte-identical even when callers pass nanosecond-precise
// times.
func (s *Signer) Sign(in SignInput) (SignedEnvelope, error) {
	issued := in.IssuedAt.UTC().Truncate(time.Second)
	mac := computeMAC(s.secret, issued, in.PathAndArgs, in.Body)
	return SignedEnvelope{
		IssuedAt:  issued,
		Signature: hex.EncodeToString(mac),
	}, nil
}

// Verify checks that the wire-format signature matches the canonical
// preimage AND that IssuedAt sits inside the replay window. The two
// checks are kept separate so failure modes are observable without a
// timing oracle: signature MAC is compared first (constant time),
// then the replay window is evaluated only on a MAC match.
func (s *Signer) Verify(in VerifyInput) (VerifyResult, error) {
	if len(in.Signature) != HexSignatureLen {
		return VerifyResult{}, ErrSignatureMalformed
	}
	gotMAC, err := hex.DecodeString(in.Signature)
	if err != nil {
		return VerifyResult{}, fmt.Errorf("%w: %s", ErrSignatureMalformed, err.Error())
	}
	issued := in.IssuedAt.UTC().Truncate(time.Second)
	wantMAC := computeMAC(s.secret, issued, in.PathAndArgs, in.Body)
	if subtle.ConstantTimeCompare(gotMAC, wantMAC) != 1 {
		return VerifyResult{}, ErrSignatureMismatch
	}
	if in.ReplayWindow <= 0 {
		return VerifyResult{}, fmt.Errorf("signing: replay window must be > 0")
	}
	skew := in.Now.UTC().Sub(issued)
	if skew < 0 {
		skew = -skew
	}
	if skew > in.ReplayWindow {
		return VerifyResult{}, ErrReplayWindowExceeded
	}
	return VerifyResult{Valid: true}, nil
}

// computeMAC returns the canonical HMAC-SHA256 over the preimage:
//
//	"<unix-secs>\n<path-and-args>\n<body-bytes>"
//
// The newlines act as fixed separators so callers cannot construct a
// preimage collision by shifting bytes between fields.
func computeMAC(secret []byte, issued time.Time, pathAndArgs string, body []byte) []byte {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(strconv.FormatInt(issued.Unix(), 10)))
	mac.Write([]byte{'\n'})
	mac.Write([]byte(pathAndArgs))
	mac.Write([]byte{'\n'})
	mac.Write(body)
	return mac.Sum(nil)
}
