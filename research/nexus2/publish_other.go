//go:build go1.27 && !linux && !windows && !darwin

package nexus2

// No check-then-replace fallback on unsupported platforms.
func renameNoReplace(old, new string) error { return ErrStage }

const NoReplaceAtomic = false
