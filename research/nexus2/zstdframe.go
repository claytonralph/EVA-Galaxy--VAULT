//go:build go1.27

package nexus2

import "encoding/binary"

// CheckZstdFrame applies the NX2 Zstandard frame profile (specification §9.2)
// to an encoded block body BEFORE any decoder runs. It parses only the RFC 8878
// §3.1.1 frame header; exactly-one-frame and output length are checked again by
// the decoder (Codec.Decompress). Rules:
//
//   - Zstandard frame magic 0xFD2FB528 (skippable frames rejected);
//   - Unused bit 4 and Reserved bit 3 of the Frame_Header_Descriptor are zero;
//   - Dictionary_ID_flag = 0 (no dictionary), Content_Checksum_flag = 0;
//   - Frame_Content_Size present and equal to the declared logical length;
//   - window size (Window_Descriptor, or FCS for single-segment) <= 1 MiB.
func CheckZstdFrame(b []byte, logical uint32) bool {
	_, _, ok := zstdHeader(b, logical)
	return ok
}

func zstdHeader(b []byte, logical uint32) (off int, window uint64, ok bool) {
	if len(b) < 6 || binary.LittleEndian.Uint32(b) != 0xFD2FB528 {
		return 0, 0, false
	}
	fhd := b[4]
	fcsFlag, single, unused, reserved, checksum, did := fhd>>6, fhd>>5&1, fhd>>4&1, fhd>>3&1, fhd>>2&1, fhd&3
	if unused != 0 || reserved != 0 || checksum != 0 || did != 0 {
		return 0, 0, false
	}
	off = 5
	if single == 0 {
		wd := b[off]
		off++
		exp, mant := uint64(wd>>3), uint64(wd&7)
		base := uint64(1) << (10 + exp)
		window = base + (base/8)*mant
	}
	var fcs uint64
	switch fcsFlag {
	case 0:
		if single == 0 {
			return 0, 0, false // FCS absent
		}
		if len(b) < off+1 {
			return 0, 0, false
		}
		fcs = uint64(b[off])
		off++
	case 1:
		if len(b) < off+2 {
			return 0, 0, false
		}
		fcs = uint64(binary.LittleEndian.Uint16(b[off:])) + 256
		off += 2
	case 2:
		if len(b) < off+4 {
			return 0, 0, false
		}
		fcs = uint64(binary.LittleEndian.Uint32(b[off:]))
		off += 4
	case 3:
		if len(b) < off+8 {
			return 0, 0, false
		}
		fcs = binary.LittleEndian.Uint64(b[off:])
		off += 8
	}
	if single == 1 {
		window = fcs
	}
	return off, window, fcs == uint64(logical) && window <= ZstdWindowMax && len(b) > off
}

// CheckZstdSingleFrame additionally checks block framing without decoding or
// allocating. It rejects concatenated frames, trailing bytes, truncated block
// bodies, reserved block types and blocks above the RFC 8878 bound before any
// codec executes. The decoder must still verify compressed payload semantics,
// exact logical size and the catalogue digest. No format value is changed.
func CheckZstdSingleFrame(b []byte, logical uint32) bool {
	if logical == 0 || logical > BlockLogical || len(b) > BlockLogical {
		return false
	}
	off, window, ok := zstdHeader(b, logical)
	if !ok {
		return false
	}
	var known uint64
	allKnown := true
	for {
		if len(b)-off < 3 {
			return false
		}
		h := uint32(b[off]) | uint32(b[off+1])<<8 | uint32(b[off+2])<<16
		off += 3
		last, kind, size := h&1 != 0, (h>>1)&3, uint64(h>>3)
		if kind == 3 || size > min(window, uint64(128<<10)) {
			return false
		}
		payload := size
		switch kind {
		case 0:
			known += size
		case 1:
			known += size
			payload = 1
		case 2:
			allKnown = false
		}
		if known > uint64(logical) || payload > uint64(len(b)-off) {
			return false
		}
		off += int(payload)
		if last {
			return off == len(b) && (!allKnown || known == uint64(logical))
		}
	}
}
