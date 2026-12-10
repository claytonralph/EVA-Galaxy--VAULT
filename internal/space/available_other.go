//go:build !linux && !darwin && !windows

package space

func availableBytes(string) (uint64, error) { return 0, ErrObservation }
