//go:build go1.27

package nexus2

import "math/bits"

// Padme is the Padmé padding function of Nikitin et al., "Reducing Metadata
// Leakage from Encrypted Files and Communication with PURBs" (PETS 2019),
// applied to a length in chunk units. It leaks O(log log L) bits of L and adds
// at most 15/129 (about 11.63%) overhead for non-overflowing lengths. Padme(L) >= L; Padme(0)=0, Padme(1)=1.
func Padme(l uint64) uint64 {
	if l < 2 {
		return l
	}
	e := uint64(bits.Len64(l) - 1) // floor(log2 L)
	s := uint64(bits.Len64(e))     // floor(log2 E) + 1
	lastBits := e - s
	mask := (uint64(1) << lastBits) - 1
	return (l + mask) &^ mask
}

// chunkCount returns the canonical N for metadata chunks m, encoded data bytes
// d and padding policy pad (specification §6.4). ok is false on overflow.
func chunkCount(m uint32, d uint64, pad byte) (uint64, bool) {
	dataMin := (d + ChunkBytes - 1) / ChunkBytes
	if dataMin == 0 {
		dataMin = 1
	}
	nMin := uint64(m) + dataMin
	if nMin < dataMin {
		return 0, false
	}
	switch pad {
	case PadNone:
		return nMin, true
	case PadPadme:
		return Padme(nMin), true
	}
	return 0, false
}
