//go:build go1.27 && !linux && !darwin && !windows

package nexus2

import "os"

func openArchiveInput(string) (*os.File, error) { return nil, ErrPublic }
