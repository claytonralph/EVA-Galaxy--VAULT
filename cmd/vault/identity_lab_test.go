package main

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/claytonralph/Eva-Galaxy-Vault/internal/labidentity"
	"testing"
)

func TestPublicIdentityCommand(t *testing.T) {
	for _, tc := range []struct {
		name   string
		args   []string
		code   int
		cancel bool
	}{
		{"list", []string{"identity-lab"}, 0, false}, {"extra", []string{"identity-lab", "private"}, 2, false}, {"cancelled", []string{"identity-lab"}, 1, true}, {"no-keygen", []string{"keygen"}, 2, false}, {"no-restore", []string{"restore"}, 2, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if tc.cancel {
				cancel()
			}
			var out, errOut bytes.Buffer
			if code := run(ctx, tc.args, &out, &errOut); code != tc.code {
				t.Fatal(code, errOut.String())
			}
			if tc.code == 0 {
				var c labidentity.Catalogue
				if json.Unmarshal(out.Bytes(), &c) != nil || c.ProductionReady || !c.SyntheticOnly || len(c.Identities) != 4 {
					t.Fatal(out.String())
				}
			} else if out.Len() != 0 {
				t.Fatal("unexpected output")
			}
		})
	}
}
