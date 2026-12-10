package seal

import (
	"context"
	"io"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/resource"
)

// InspectLabQuantumAdmitted reserves the caller's entire declared inspection
// budget before reading the stream and releases it on return, including errors.
// The shared pool accounts for participating inspections only. It does not
// limit actual OS memory, disk usage, open file descriptors or other processes.
func InspectLabQuantumAdmitted(ctx context.Context, pool *resource.Admission, source io.Reader, maxBytes int64, pin *[32]byte) (InspectionEvidence, error) {
	if source == nil || pin == nil || maxBytes <= 0 || maxBytes > MaxLabQuantumContainerBytes {
		return InspectionEvidence{}, errStatement
	}
	release, err := pool.TryReserve(ctx, uint64(maxBytes))
	if err != nil {
		return InspectionEvidence{}, errStatement
	}
	defer release()
	return InspectLabQuantumContainer(ctx, source, maxBytes, pin)
}
