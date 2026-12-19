// Command releaseseed prints the garble seed of a release build (release workflow ADR in docs/adr).
//
//	seed = base64 (no padding) of the first 8 bytes of
//	       HMAC-SHA256(key, "trinetra-release-seed:" + repo + ":" + version)
//
// The key is the RELEASE_SEED_KEY organisation secret: 64 hex characters
// (32 random bytes). Spaces and line breaks around it (a common paste
// artefact, e.g. from PowerShell's Set-Clipboard) are ignored, and upper-case
// hex is accepted. It is read only from the environment and is never
// printed, not even on error. The same key and version always give the same
// seed, so a crash trace can be read later without keeping per-release files.
//
// Usage: RELEASE_SEED_KEY=… go -C tools run ./releaseseed <repo> <X.Y.Z>
package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
)

var (
	keyRe     = regexp.MustCompile(`^[0-9a-f]{64}$`)
	repoRe    = regexp.MustCompile(`^[A-Za-z0-9._-]{1,100}$`)
	versionRe = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`)
)

func seed(keyHex, repo, version string) (string, error) {
	keyHex = strings.ToLower(strings.TrimSpace(keyHex))
	if !keyRe.MatchString(keyHex) {
		return "", fmt.Errorf("RELEASE_SEED_KEY is missing or not 64 hex characters (got %d characters after trimming)", len(keyHex))
	}
	if !repoRe.MatchString(repo) || !versionRe.MatchString(version) {
		return "", errors.New("usage: releaseseed <repo> <X.Y.Z>")
	}
	key, _ := hex.DecodeString(keyHex)
	m := hmac.New(sha256.New, key)
	m.Write([]byte("trinetra-release-seed:" + repo + ":" + version))
	return base64.RawStdEncoding.EncodeToString(m.Sum(nil)[:8]), nil
}

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: releaseseed <repo> <X.Y.Z>   (key in RELEASE_SEED_KEY)")
		os.Exit(2)
	}
	s, err := seed(os.Getenv("RELEASE_SEED_KEY"), os.Args[1], os.Args[2])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println(s)
}
