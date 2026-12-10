//go:build go1.27 && nx2portable && finalis_lab && linux

package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestGuardianKeyCustody(t *testing.T) {
	config := t.TempDir()
	workspace := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", config)
	if _, e := guardianKey(workspace, false); e == nil {
		t.Fatal("inspect provisioned key")
	}
	key, e := guardianKey(workspace, true)
	if e != nil {
		t.Fatal(e)
	}
	got, e := guardianKey(workspace, false)
	if e != nil || key != got {
		t.Fatal("key changed", e)
	}
	path := filepath.Join(config, "EVA-GALAXY-VAULT", "guardian-v1", "receipt.key")
	if e = os.Chmod(path, 0644); e != nil {
		t.Fatal(e)
	}
	if _, e = guardianKey(workspace, false); e == nil {
		t.Fatal("public key accepted")
	}
	if e = os.Chmod(path, 0600); e != nil {
		t.Fatal(e)
	}
	if e = os.Remove(path); e != nil {
		t.Fatal(e)
	}
	if _, e = guardianKey(workspace, false); e == nil {
		t.Fatal("missing key accepted")
	}
	t.Setenv("XDG_CONFIG_HOME", workspace)
	if _, e = guardianKey(workspace, true); e == nil {
		t.Fatal("key in workspace accepted")
	}
	alias := filepath.Join(t.TempDir(), "alias")
	if e = os.Symlink(workspace, alias); e != nil {
		t.Fatal(e)
	}
	t.Setenv("XDG_CONFIG_HOME", alias)
	if _, e = guardianKey(workspace, true); e == nil {
		t.Fatal("aliased workspace key accepted")
	}
}
