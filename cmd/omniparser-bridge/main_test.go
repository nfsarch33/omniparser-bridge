package main

import (
	"strings"
	"testing"
	"time"
)

func TestStrDefault(t *testing.T) {
	t.Parallel()
	cases := []struct {
		in       string
		fallback string
		want     string
	}{
		{in: "", fallback: "8090", want: "8090"},
		{in: "9091", fallback: "8090", want: "9091"},
	}
	for _, tc := range cases {
		if got := strDefault(tc.in, tc.fallback); got != tc.want {
			t.Errorf("strDefault(%q,%q)=%q want %q", tc.in, tc.fallback, got, tc.want)
		}
	}
}

func TestDurationFromEnvFallbackOnInvalid(t *testing.T) {
	t.Setenv("OMNIPARSER_TEST_BAD_DUR", "abc")
	if got := durationFromEnv("OMNIPARSER_TEST_BAD_DUR", 5*time.Second); got != 5*time.Second {
		t.Fatalf("got %v want 5s", got)
	}
}

func TestDurationFromEnvUsesValue(t *testing.T) {
	t.Setenv("OMNIPARSER_TEST_DUR", "42")
	if got := durationFromEnv("OMNIPARSER_TEST_DUR", time.Second); got != 42*time.Second {
		t.Fatalf("got %v want 42s", got)
	}
}

func TestLoadSecretRejectsEmpty(t *testing.T) {
	t.Setenv(envSecret, "")
	_, err := loadSecret()
	if err == nil || !strings.Contains(err.Error(), envSecret) {
		t.Fatalf("want descriptive error, got %v", err)
	}
}

func TestLoadEndpointRejectsEmpty(t *testing.T) {
	t.Setenv(envEndpoint, "")
	_, err := loadEndpoint()
	if err == nil || !strings.Contains(err.Error(), envEndpoint) {
		t.Fatalf("want descriptive error, got %v", err)
	}
}

func TestLoadAddrAcceptsCustomPort(t *testing.T) {
	t.Setenv(envPort, "9087")
	addr, err := loadAddr()
	if err != nil {
		t.Fatalf("loadAddr: %v", err)
	}
	if addr != ":9087" {
		t.Fatalf("addr = %q", addr)
	}
}

func TestLoadAddrRejectsBadPort(t *testing.T) {
	t.Setenv(envPort, "not-a-port")
	_, err := loadAddr()
	if err == nil {
		t.Fatalf("want error on non-numeric port")
	}
}
