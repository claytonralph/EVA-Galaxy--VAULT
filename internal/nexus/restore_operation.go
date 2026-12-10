package nexus

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/bounded"
	"github.com/claytonralph/Eva-Galaxy-Vault/internal/resource"
)

// LabRestoreOperationBudget declares input ciphertext and restored logical
// bytes, not measured memory or disk consumption.
type LabRestoreOperationBudget struct {
	InputBytes int64
	Restore    RestoreBudget
}

// RunLabRestoreOperation admits a bounded complete ciphertext input before
// calling the trusted supplied-key laboratory restorer. The callback must
// authenticate the entire input before staging or publishing any plaintext.
// This does not confer credential authority. The parent and its ancestors
// must remain private, stable and exclusively controlled. The callback must
// perform its own destination checks and cleanup; blocked reads require
// caller-managed deadlines. This bounded in-memory path is not streaming.
func RunLabRestoreOperation(ctx context.Context, pool *resource.Admission, source io.Reader, budget LabRestoreOperationBudget, parent, name string, restore func(context.Context, io.Reader, RestoreBudget, string, string) (LabTreePublication, error)) (LabTreePublication, error) {
	var zero LabTreePublication
	if ctx == nil || ctx.Err() != nil || source == nil || restore == nil || budget.InputBytes <= 0 || budget.InputBytes > MaxLabOutputBytes || budget.Restore.Entries > MaxLabStageEntries || budget.Restore.TotalBytes > MaxLabStageBytes || budget.Restore.FileBytes > MaxLabStageBytes || !filepath.IsAbs(parent) || filepath.Clean(parent) != parent || !validComponent(name) || strings.Contains(name, "/") || strings.HasPrefix(strings.ToLower(name), ".eva-tree-") {
		return zero, errManifest
	}
	release, err := pool.TryReserve(ctx, uint64(budget.InputBytes)+budget.Restore.TotalBytes)
	if err != nil {
		return zero, err
	}
	defer release()
	original, err := captureLabParentInfo(parent)
	if err != nil {
		return zero, errManifest
	}
	dest := filepath.Join(parent, name)
	if _, err := os.Lstat(dest); !os.IsNotExist(err) {
		return zero, errManifest
	}
	wire, err := io.ReadAll(io.LimitReader(bounded.Reader{Context: ctx, Source: source}, budget.InputBytes+1))
	if err != nil || len(wire) == 0 || int64(len(wire)) > budget.InputBytes || ctx.Err() != nil {
		return zero, errManifest
	}
	current, err := captureLabParentInfo(parent)
	if err != nil || !os.SameFile(original, current) {
		return zero, errManifest
	}
	if _, err := os.Lstat(dest); !os.IsNotExist(err) {
		return zero, errManifest
	}
	if ctx.Err() != nil {
		return zero, ctx.Err()
	}
	return restore(ctx, bytes.NewReader(wire), budget.Restore, parent, name)
}
