//go:build go1.27 && nx2portable && finalis_lab && (linux || darwin)

package nexus2

import "os"

func finalisFileStamp(f *os.File) (uint64, func(*os.File) bool, error) {
	before, e := f.Stat()
	if e != nil || !before.Mode().IsRegular() || before.Size() < 0 {
		return 0, nil, ErrPublic
	}
	return uint64(before.Size()), func(g *os.File) bool { after, e := g.Stat(); return e == nil && sameSourceInfo(before, after) }, nil
}
