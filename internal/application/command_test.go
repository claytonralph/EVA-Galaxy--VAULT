package application

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/nexus"
	"github.com/claytonralph/Eva-Galaxy-Vault/internal/resource"
)

func TestReadOnlyApplication(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "selected"), 0700); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string]string{"selected/private.txt": "abc", "selected/empty": "", "sibling": "exclude"} {
		if err := os.WriteFile(filepath.Join(root, filepath.FromSlash(name)), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name    string
		args    []string
		code    int
		handled bool
	}{
		{"capabilities", []string{"capabilities"}, 0, true},
		{"directory", []string{"plan-sources", root, "dir:selected"}, 0, true},
		{"single-file", []string{"plan-sources", root, "file:selected/private.txt"}, 0, true},
		{"missing", []string{"plan-sources", root, "file:missing"}, 1, true},
		{"traversal", []string{"plan-sources", root, "file:../outside"}, 1, true},
		{"duplicate", []string{"plan-sources", root, "dir:selected", "dir:selected"}, 1, true},
		{"invalid-kind", []string{"plan-sources", root, "other:selected"}, 2, true},
		{"empty-selection", []string{"plan-sources", root}, 2, true},
		{"cancel", []string{"plan-sources", root, "dir:selected"}, 1, true},
		{"admission", []string{"plan-sources", root, "dir:selected"}, 1, true},
		{"credential-route", []string{"restore"}, 0, false},
		{"create-route", []string{"create"}, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			pool := resource.NewAdmission(resource.Limits{Operations: 1, Bytes: nexus.MaxLabStageBytes})
			if tc.name == "cancel" {
				cancel()
			}
			if tc.name == "admission" {
				pool = resource.NewAdmission(resource.Limits{Operations: 1, Bytes: 1})
			}
			var out, errOut bytes.Buffer
			handled, code := RunReadOnlyCommand(ctx, pool, tc.args, &out, &errOut)
			if handled != tc.handled || code != tc.code || pool.Used() != (resource.Limits{}) {
				t.Fatal(handled, code, out.String(), errOut.String())
			}
			if !handled || code != 0 {
				if out.Len() != 0 || (handled && errOut.Len() == 0) {
					t.Fatal("unexpected output")
				}
				return
			}
			if errOut.Len() != 0 {
				t.Fatal(errOut.String())
			}
			if tc.name == "capabilities" {
				var m map[string]any
				if err := json.Unmarshal(out.Bytes(), &m); err != nil || m["production_ready"] != false || m["credential_modes"] != "not_enabled" || m["archive_creation"] != "not_enabled" || m["restoration"] != "not_enabled" {
					t.Fatal(m, err)
				}
				return
			}
			var report SourceReport
			if err := json.Unmarshal(out.Bytes(), &report); err != nil {
				t.Fatal(err)
			}
			wantFiles := 2
			if tc.name == "single-file" {
				wantFiles = 1
			}
			if report.Files != wantFiles || report.Directories != 1 || report.Entries != wantFiles+1 || report.LogicalBytes != 3 || report.ContentIntegrity != "not_checked" || report.ArchiveCreated || strings.Contains(out.String(), "private.txt") {
				t.Fatal(report, out.String())
			}
		})
	}
	data, err := os.ReadFile(filepath.Join(root, "selected", "private.txt"))
	if err != nil || string(data) != "abc" {
		t.Fatal("source changed", err)
	}
}
