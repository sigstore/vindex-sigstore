// Copyright 2026 The Sigstore Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package mapfn_test compiles each MapFn to WebAssembly, runs it in the VIndex
// WASM host, and checks that it emits the same keys as the native Go mapper.
package mapfn_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sigstore/vindex-sigstore/pkg/mapper/claim"
	"github.com/sigstore/vindex-sigstore/pkg/mapper/hashedrekord"
	"github.com/sigstore/vindex-sigstore/pkg/mapper/identity"
	"github.com/transparency-dev/incubator/vindex"
)

// The claims carried by the first leaf of each MapFn.
const (
	testIdentity = "alice@example.com"
	testIssuer   = "https://accounts.google.com"
	testRepoURI  = "https://github.com/org/repo"
)

// Fulcio X.509 extensions for the OIDC issuer (v2) and the source repository
// URI.
var (
	oidIssuerV2            = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 8}
	oidSourceRepositoryURI = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 12}
)

// buildWASM compiles ./<name> with the flags used by the Makefile and
// Dockerfile.mapfn and returns the module bytes.
func buildWASM(t *testing.T, name string) []byte {
	t.Helper()
	out := filepath.Join(t.TempDir(), name+".wasm")
	cmd := exec.Command("go", "build", "-trimpath", "-buildvcs=false", "-ldflags=-buildid=", "-buildmode=c-shared", "-o", out, "./"+name)
	cmd.Env = append(os.Environ(), "GOOS=wasip1", "GOARCH=wasm", "CGO_ENABLED=0")
	if msg, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("building %s MapFn: %v\n%s", name, err, msg)
	}
	wasm, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	return wasm
}

// newHost compiles the named MapFn and loads it in the VIndex WASM host.
func newHost(t *testing.T, name string) *vindex.WASMHost {
	t.Helper()
	host, err := vindex.NewWASMHost(t.Context(), buildWASM(t, name), 1)
	if err != nil {
		t.Fatalf("NewWASMHost: %v", err)
	}
	t.Cleanup(func() { _ = host.Close(context.Background()) })
	return host
}

// sortedUnique sorts keys and removes duplicates, so that key order and
// repeated emits do not affect the comparison.
func sortedUnique(keys []string) []string {
	slices.Sort(keys)
	return slices.Compact(keys)
}

func nativeKeys(mapLeaf func(leaf []byte, emit func(key []byte)), leaf []byte) []string {
	var keys []string
	mapLeaf(leaf, func(key []byte) { keys = append(keys, string(key)) })
	return sortedUnique(keys)
}

func doubleSHA256Hex(s string) string {
	d := identity.DoubleSHA256([]byte(s))
	return hex.EncodeToString(d[:])
}

// identityLeaf builds an identity v0.0.1 leaf from name-value pairs.
func identityLeaf(leafOwnerHash [32]byte, pairs ...[2]string) []byte {
	leaf := []byte{identity.LeafVersionV1}
	leaf = append(leaf, leafOwnerHash[:]...)
	leaf = append(leaf, make([]byte, 32)...) // message digest
	for _, p := range pairs {
		name, value := identity.DoubleSHA256([]byte(p[0])), identity.DoubleSHA256([]byte(p[1]))
		leaf = append(leaf, name[:]...)
		leaf = append(leaf, value[:]...)
	}
	return append(leaf, make([]byte, 32)...) // receipt digest
}

// hashedrekordLeaf builds a hashedrekord v0.0.2 leaf with the given verifier,
// which is "x509Certificate" or "publicKey".
func hashedrekordLeaf(verifier string, der []byte) []byte {
	return []byte(`{"spec":{"hashedRekordV002":{"signature":{"verifier":{"` + verifier + `":{"rawBytes":"` +
		base64.StdEncoding.EncodeToString(der) + `"}}}}}}`)
}

// fulcioCertificate returns a DER-encoded certificate with email SANs and the
// Fulcio issuer and source repository URI extensions.
func fulcioCertificate(t *testing.T, emails []string, issuer, repoURI string) []byte {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	utf8String := func(s string) []byte {
		der, err := asn1.Marshal(s)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	tmpl := &x509.Certificate{
		SerialNumber:   big.NewInt(1),
		NotBefore:      time.Now().Add(-time.Hour),
		NotAfter:       time.Now().Add(time.Hour),
		EmailAddresses: emails,
		ExtraExtensions: []pkix.Extension{
			{Id: oidIssuerV2, Value: utf8String(issuer)},
			{Id: oidSourceRepositoryURI, Value: utf8String(repoURI)},
		},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// The most email SANs and claims that the leaves built by manySANsLeaf and
// manyClaimsLeaf can carry within limit.MaxLeafOutputSize (16,379 bytes):
//   - hashedrekord: each SAN's key takes 33 bytes of output and the source
//     repository URI key takes 81, so 493 SANs take 16,350 bytes.
//   - identity: the identity key takes 133 bytes of output and each claim key
//     takes 198, so 82 claims take 16,369 bytes.
const (
	maxSANs   = 493
	maxClaims = 82
)

// manySANsLeaf builds a hashedrekord leaf with n one-character email SANs.
func manySANsLeaf(t *testing.T, n int) []byte {
	t.Helper()
	return hashedrekordLeaf("x509Certificate", fulcioCertificate(t, slices.Repeat([]string{"a"}, n), testIssuer, testRepoURI))
}

// manyClaimsLeaf builds an identity leaf with n source repository URI claims.
func manyClaimsLeaf(n int) []byte {
	pairs := [][2]string{{identity.ClaimIdentity, testIdentity}, {identity.ClaimIssuer, testIssuer}}
	for i := range n {
		pairs = append(pairs, [2]string{claim.SourceRepositoryURI, testRepoURI + strconv.Itoa(i)})
	}
	return identityLeaf([32]byte{4}, pairs...)
}

func TestWASMMatchesNative(t *testing.T) {
	tests := []struct {
		name    string
		mapLeaf func(leaf []byte, emit func(key []byte))
		leaves  [][]byte
		// wantKey is a key the first leaf must emit.
		wantKey string
	}{
		{
			name:    "hashedrekordv002",
			mapLeaf: hashedrekord.MapLeaf,
			leaves: [][]byte{
				hashedrekordLeaf("x509Certificate", fulcioCertificate(t, []string{testIdentity}, testIssuer, testRepoURI)),
				hashedrekordLeaf("publicKey", []byte("public key")),
				[]byte("not json"),
				// The largest leaf within the output limit, and one over it.
				manySANsLeaf(t, maxSANs),
				manySANsLeaf(t, maxSANs+1),
			},
			wantKey: testIdentity + ":" + testIssuer,
		},
		{
			name:    "identityv001",
			mapLeaf: identity.MapLeaf,
			leaves: [][]byte{
				identityLeaf([32]byte{1},
					[2]string{identity.ClaimIdentity, testIdentity},
					[2]string{identity.ClaimIssuer, testIssuer},
					[2]string{claim.SourceRepositoryURI, testRepoURI},
					[2]string{"not-indexed", "value"}),
				// Managed public key: no identity or issuer pair.
				identityLeaf([32]byte{2}),
				// Identity without an issuer: emits no keys.
				identityLeaf([32]byte{3}, [2]string{identity.ClaimIdentity, testIdentity}),
				[]byte("too short"),
				// The largest leaf within the output limit, and one over it.
				manyClaimsLeaf(maxClaims),
				manyClaimsLeaf(maxClaims + 1),
			},
			wantKey: doubleSHA256Hex(testIdentity) + ":" + doubleSHA256Hex(testIssuer),
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			mapped, err := newHost(t, tc.name).MapBundle(t.Context(), tc.leaves)
			if err != nil {
				t.Fatalf("MapBundle: %v", err)
			}
			if len(mapped) != len(tc.leaves) {
				t.Fatalf("MapBundle returned results for %d leaves, want %d", len(mapped), len(tc.leaves))
			}
			for i, leaf := range tc.leaves {
				var got []string
				for _, entry := range mapped[i] {
					got = append(got, entry.Key)
				}
				got = sortedUnique(got)
				want := nativeKeys(tc.mapLeaf, leaf)
				if !slices.Equal(got, want) {
					t.Errorf("leaf %d: WASM keys %q, native keys %q", i, got, want)
				}
				if i == 0 && !slices.Contains(got, tc.wantKey) {
					t.Errorf("leaf 0: keys %q do not include %q", got, tc.wantKey)
				}
			}
		})
	}
}

// TestFullBundleFitsOutputBuffer checks that a bundle of 256 of the largest
// leaves within limit.MaxLeafOutputSize fits the SDK's output buffer. VIndex
// halts if a bundle overflows it.
func TestFullBundleFitsOutputBuffer(t *testing.T) {
	tests := []struct {
		name    string
		mapLeaf func(leaf []byte, emit func(key []byte))
		// largest is the largest leaf of its kind within the limit. tooLarge
		// has one more SAN or claim, so it is over the limit.
		largest, tooLarge []byte
	}{
		{
			name:     "hashedrekordv002",
			mapLeaf:  hashedrekord.MapLeaf,
			largest:  manySANsLeaf(t, maxSANs),
			tooLarge: manySANsLeaf(t, maxSANs+1),
		},
		{
			name:     "identityv001",
			mapLeaf:  identity.MapLeaf,
			largest:  manyClaimsLeaf(maxClaims),
			tooLarge: manyClaimsLeaf(maxClaims + 1),
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			// The two leaves must be on either side of the limit.
			if len(nativeKeys(tc.mapLeaf, tc.largest)) == 0 {
				t.Fatal("largest leaf within the output limit emitted no keys")
			}
			if len(nativeKeys(tc.mapLeaf, tc.tooLarge)) != 0 {
				t.Fatal("leaf over the output limit emitted keys, want none")
			}

			mapped, err := newHost(t, tc.name).MapBundle(t.Context(), slices.Repeat([][]byte{tc.largest}, 256))
			if err != nil {
				t.Fatalf("MapBundle of 256 of the largest leaves: %v", err)
			}
			for i, entries := range mapped {
				if len(entries) == 0 {
					t.Errorf("leaf %d emitted no keys", i)
				}
			}
		})
	}
}

// TestHashedrekordLargeCertificates checks that a bundle of certificates that
// are far over the output limit does not exhaust the memory of the WASM
// guest, which would halt VIndex.
func TestHashedrekordLargeCertificates(t *testing.T) {
	// Each leaf is just under the 65,535 bytes a log entry may have, and its
	// 15,500 SANs would each emit a key of about 1 KB. 63 is the most such
	// leaves the host accepts in one bundle.
	issuer := "https://" + strings.Repeat("i", 1000)
	leaf := hashedrekordLeaf("x509Certificate", fulcioCertificate(t, slices.Repeat([]string{"a"}, 15500), issuer, testRepoURI))
	mapped, err := newHost(t, "hashedrekordv002").MapBundle(t.Context(), slices.Repeat([][]byte{leaf}, 63))
	if err != nil {
		t.Fatalf("MapBundle: %v", err)
	}
	for i, entries := range mapped {
		if len(entries) != 0 {
			t.Errorf("leaf %d emitted %d keys, want none", i, len(entries))
		}
	}
}
