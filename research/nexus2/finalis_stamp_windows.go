//go:build go1.27 && nx2portable && finalis_lab && windows

package nexus2

import (
	"golang.org/x/sys/windows"
	"os"
)

func finalisFileStamp(f *os.File) (uint64, func(*os.File) bool, error) {
	before, e := winSourceIdentity(windows.Handle(f.Fd()))
	if e != nil || before.dir() {
		return 0, nil, ErrPublic
	}
	return before.size, func(g *os.File) bool {
		h := windows.Handle(g.Fd())
		after, e := winSourceIdentity(h)
		return e == nil && before == after && winCheckStreams(h, false) == nil
	}, nil
}
