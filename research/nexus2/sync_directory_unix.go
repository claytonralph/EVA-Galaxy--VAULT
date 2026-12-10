//go:build go1.27 && !windows

package nexus2

import (
	"errors"
	"os"
)

func syncOpenedDirectory(d *os.File) error {
	return errors.Join(d.Sync(), d.Close())
}
