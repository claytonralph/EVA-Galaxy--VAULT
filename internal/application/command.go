package application

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/nexus"
	"github.com/claytonralph/Eva-Galaxy-Vault/internal/resource"
)

// RunReadOnlyCommand handles only capability, release-status and metadata preflight commands.
// It never enables archive creation, credential recovery or restoration.
func RunReadOnlyCommand(ctx context.Context, pool *resource.Admission, args []string, out, errOut io.Writer) (bool, int) {
	return runReadOnlyCommand(args, out, errOut, func(root string, selected []nexus.Entry) (SourceReport, error) {
		return PreflightSources(ctx, pool, root, selected)
	})
}

// RunAdmittedReadOnlyCommand uses the application-owned shared budget pool.
// Memory is a declared allowance, not a measured operating-system quota.
func RunAdmittedReadOnlyCommand(ctx context.Context, pool *resource.BudgetPool, memoryBytes uint64, args []string, out, errOut io.Writer) (bool, int) {
	return runReadOnlyCommand(args, out, errOut, func(root string, selected []nexus.Entry) (SourceReport, error) {
		return PreflightAdmittedSources(ctx, pool, root, selected, memoryBytes)
	})
}

func runReadOnlyCommand(args []string, out, errOut io.Writer, preflight func(string, []nexus.Entry) (SourceReport, error)) (bool, int) {
	if len(args) == 0 {
		return false, 0
	}
	reject := func(message string, code int) (bool, int) { fmt.Fprintln(errOut, message); return true, code }
	switch args[0] {
	case "release-status":
		if len(args) != 1 {
			return reject("Usage: vault release-status", 2)
		}
		if err := json.NewEncoder(out).Encode(CurrentReleaseStatus()); err != nil {
			return reject("Release status report failed.", 1)
		}
		return true, 0
	case "capabilities":
		if len(args) != 1 {
			return reject("Usage: vault capabilities", 2)
		}
		report := struct {
			SourcePreflight string `json:"source_preflight"`
			Inspection      string `json:"inspection"`
			ArchiveCreation string `json:"archive_creation"`
			Restoration     string `json:"restoration"`
			CredentialModes string `json:"credential_modes"`
			MaxSourceBytes  uint64 `json:"max_source_bytes"`
			MaxEntries      int    `json:"max_entries"`
			ProductionReady bool   `json:"production_ready"`
		}{"metadata_only", "qlc1_ciphertext_only", "not_enabled", "not_enabled", "not_enabled", nexus.MaxLabStageBytes, nexus.MaxLabStageEntries, false}
		if err := json.NewEncoder(out).Encode(report); err != nil {
			return reject("Capability report failed.", 1)
		}
		return true, 0
	case "plan-sources":
		if len(args) < 3 || len(args)-2 > nexus.MaxLabStageEntries {
			return reject("Usage: vault plan-sources <absolute-root> <file:relative-path|dir:relative-path>...", 2)
		}
		selected := make([]nexus.Entry, 0, len(args)-2)
		for _, arg := range args[2:] {
			kind, path, ok := strings.Cut(arg, ":")
			if !ok || path == "" || (kind != "file" && kind != "dir") {
				return reject("Invalid source selection.", 2)
			}
			selected = append(selected, nexus.Entry{Path: path, Directory: kind == "dir"})
		}
		report, err := preflight(args[1], selected)
		if err != nil {
			return reject("Laboratory source preflight failed.", 1)
		}
		if err := json.NewEncoder(out).Encode(report); err != nil {
			return reject("Source preflight report failed.", 1)
		}
		return true, 0
	default:
		return false, 0
	}
}
