//go:build go1.27 && nx2portable && finalis_lab && (linux || darwin || windows)

package nexus2

import "io"

// ReadFinalisFixture is only for the small public session convenience record.
// Archive payloads now use OpenFinalisStream and never this bounded reader.
func ReadFinalisFixture(path string) ([]byte, error) {
	f, err := OpenFinalisStream(path, 4096)
	if err != nil {
		return nil, err
	}
	b, err := io.ReadAll(io.LimitReader(f, 4097))
	closeErr := f.Close()
	if err != nil || closeErr != nil || len(b) == 0 || uint64(len(b)) != f.Size() {
		return nil, ErrPublic
	}
	return b, nil
}
