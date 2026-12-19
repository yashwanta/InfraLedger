package main

import (
	"strings"
	"testing"
)

// Test-only key (all zeros); real keys come from the RELEASE_SEED_KEY secret.
var zeroKey = strings.Repeat("0", 64)

func TestSeedStable(t *testing.T) {
	a, err := seed(zeroKey, "trinetra-patchsentinel", "0.6.0")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := seed(zeroKey, "trinetra-patchsentinel", "0.6.0")
	c, _ := seed(zeroKey, "trinetra-patchsentinel", "0.6.1")
	d, _ := seed(zeroKey, "trinetra-other", "0.6.0")
	if a != b || a == c || a == d || len(a) != 11 {
		t.Fatalf("seed not stable or not distinct: %q %q %q %q", a, b, c, d)
	}
}

func TestSeedTrimsPasteArtefacts(t *testing.T) {
	want, _ := seed(zeroKey, "repo", "1.0.0")
	k := strings.Repeat("ab", 32)
	wantAB, _ := seed(k, "repo", "1.0.0")
	for _, tc := range []struct{ key, want string }{
		{zeroKey + "\r\n", want},
		{" \t" + zeroKey + "\n", want},
		{strings.ToUpper(k), wantAB},
		{k + "\r\n", wantAB},
	} {
		got, err := seed(tc.key, "repo", "1.0.0")
		if err != nil || got != tc.want {
			t.Errorf("key with paste artefacts: got %q, %v", got, err)
		}
	}
}

func TestSeedRejectsBadInput(t *testing.T) {
	for _, tc := range [][3]string{
		{"", "repo", "1.0.0"},
		{"abc", "repo", "1.0.0"},
		{strings.Repeat("G", 64), "repo", "1.0.0"},
		{zeroKey[:63], "repo", "1.0.0"},
		{zeroKey + "0", "repo", "1.0.0"},
		{zeroKey[:32] + " " + zeroKey[32:], "repo", "1.0.0"},
		{zeroKey, "re po", "1.0.0"},
		{zeroKey, "repo", "v1.0.0"},
		{zeroKey, "repo", "1.0"},
	} {
		if _, err := seed(tc[0], tc[1], tc[2]); err == nil {
			t.Errorf("accepted %q %q", tc[1], tc[2])
		} else if tc[0] != "" && strings.Contains(err.Error(), tc[0]) {
			t.Errorf("error message contains the key")
		}
	}
}
