package application

import (
	"context"
	"io"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/resource"
)

// InspectAdmittedStableFile reserves declared read-only inspection costs before
// opening a file. One work unit represents one admitted input byte, not CPU
// time. Memory is a caller-declared allowance, not a measured allocation or
// enforced heap limit. The trusted inspector must retain the existing complete
// verification contract. No credential processing or filesystem writes occur
// in this wrapper. The underlying stable-path assumptions still apply.
func InspectAdmittedStableFile[T any](ctx context.Context, pool *resource.BudgetPool, path string, maxBytes int64, memoryBytes uint64, inspect func(io.Reader, int64) (T, error)) (T, error) {
	var zero T
	if ctx == nil || ctx.Err() != nil || maxBytes <= 0 || memoryBytes == 0 || inspect == nil {
		return zero, ErrInspection
	}
	release, err := pool.Reserve(ctx, resource.Budget{MemoryBytes: memoryBytes, WorkUnits: uint64(maxBytes)})
	if err != nil {
		return zero, ErrInspection
	}
	defer release()
	return InspectStableFile(ctx, path, maxBytes, inspect)
}
