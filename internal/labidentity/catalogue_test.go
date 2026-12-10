package labidentity

import (
	"encoding/hex"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestPublicCatalogue(t *testing.T) {
	a, err := PublicCatalogue()
	if err != nil {
		t.Fatal(err)
	}
	b, err := PublicCatalogue()
	if err != nil || !reflect.DeepEqual(a, b) {
		t.Fatal("unstable public catalogue", err)
	}
	if a.Schema != 1 || !a.SyntheticOnly || a.ProductionReady || len(a.Identities) != 4 {
		t.Fatal(a)
	}
	want := map[string]string{
		"recipient-alpha": "2fb76d623f034c8b95c665f7164b55b9b801ff7c52032f0254173a7a876605c3",
		"recipient-beta":  "4925023e614e7a3d550c8152e093bba0ad8328c777dc17e39e64e264a867775d",
		"sender-alpha":    "24814825308291401fd3d516ad38cf8d86b986360146e21ef00aeb3fd3ec5db4",
		"sender-beta":     "e306fcde0fbc47558627c6697294f1584be19a0a3f48e46eeb6780af1dfa3814",
	}
	seen := map[string]bool{}
	for _, i := range a.Identities {
		t.Run(i.ID, func(t *testing.T) {
			raw, err := hex.DecodeString(i.Fingerprint)
			if err != nil || len(raw) != 32 || seen[i.Fingerprint] || want[i.ID] != i.Fingerprint {
				t.Fatal(i)
			}
			seen[i.Fingerprint] = true
			if !strings.HasPrefix(i.ID, i.Role+"-") || (i.Role == "recipient" && i.Algorithm != "ML-KEM-768+X25519") || (i.Role == "sender" && i.Algorithm != "ML-DSA-65") {
				t.Fatal(i)
			}
		})
	}
	raw, err := json.Marshal(a)
	if err != nil || strings.Contains(string(raw), "private") || strings.Contains(string(raw), "seed") {
		t.Fatal("secret fields in public report")
	}
}
