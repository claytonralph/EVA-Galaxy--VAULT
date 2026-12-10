//go:build c1lab && linux && cgo

// Package compression is an isolated C1 laboratory proposal, not a vault format.
// It accepts only already authenticated in-memory payloads. Never call it on
// public archive bytes or place it on an operational credential route.
package compression

/*
#cgo pkg-config: libzstd
#define ZSTD_STATIC_LINKING_ONLY
#include <zstd.h>
#include <stdlib.h>

static int inspect_frame(const void *src, size_t n, size_t logical, size_t window) {
    ZSTD_frameHeader h;
    size_t r = ZSTD_getFrameHeader(&h, src, n);
    if (ZSTD_isError(r) || r != 0 || h.frameType != ZSTD_frame ||
        h.frameContentSize != logical || h.windowSize > window || h.dictID != 0) return 0;
    r = ZSTD_findFrameCompressedSize(src, n);
    return !ZSTD_isError(r) && r == n;
}
static size_t decode_frame(void *dst, size_t cap, const void *src, size_t n) {
    ZSTD_DCtx *d = ZSTD_createDCtx();
    if (!d) return (size_t)-1;
    size_t r = ZSTD_DCtx_setParameter(d, ZSTD_d_windowLogMax, 22);
    if (!ZSTD_isError(r)) r = ZSTD_decompressDCtx(d, dst, cap, src, n);
    ZSTD_freeDCtx(d);
    return r;
}
*/
import "C"

import (
	"context"
	"encoding/binary"
	"errors"
	"unsafe"
)

const (
	HeaderBytes  = 32
	MaxEntry     = 4 << 20
	MaxEncoded   = MaxEntry + (64 << 10)
	MaxEntries   = 64
	MaxAggregate = 16 << 20
	MaxWire      = 20 << 20
	MaxWork      = 36 << 20
	Bucket       = 4096
	magic        = "EGC1LAB1"
)

var ErrRejected = errors.New("C1 laboratory payload rejected")

type Codec byte

const (
	Raw Codec = iota
	Zstandard
)

type Options struct{ Compress, Pad bool }
type Limits struct{ Entries, EntryBytes, LogicalBytes, WireBytes, WorkBytes uint64 }

func LaboratoryLimits() Limits    { return Limits{MaxEntries, MaxEntry, MaxAggregate, MaxWire, MaxWork} }
func Version() string             { return C.GoString(C.ZSTD_versionString()) }
func ptr(b []byte) unsafe.Pointer { return unsafe.Pointer(unsafe.SliceData(b)) }

// Encode creates a proposal envelope. Compression is opportunistic; expansion
// falls back to RAW. Padding is an experimental 4 KiB bucket, not an approved policy.
func Encode(ctx context.Context, data []byte, opt Options) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || len(data) > MaxEntry {
		return nil, ErrRejected
	}
	codec, body := Raw, data
	var tmp []byte
	if opt.Compress && len(data) > 0 {
		bound := C.ZSTD_compressBound(C.size_t(len(data)))
		if bound > MaxEncoded {
			return nil, ErrRejected
		}
		tmp = make([]byte, int(bound))
		defer clear(tmp)
		n := C.ZSTD_compress(ptr(tmp), bound, ptr(data), C.size_t(len(data)), 3)
		if C.ZSTD_isError(n) != 0 {
			return nil, ErrRejected
		}
		if int(n) < len(data) {
			codec, body = Zstandard, tmp[:int(n)]
		}
	}
	size := HeaderBytes + len(body)
	pad := 0
	if opt.Pad {
		pad = (Bucket - size%Bucket) % Bucket
	}
	out := make([]byte, size+pad)
	copy(out, magic)
	out[8] = byte(codec)
	if opt.Pad {
		out[9] = 1
	}
	binary.BigEndian.PutUint64(out[12:20], uint64(len(data)))
	binary.BigEndian.PutUint64(out[20:28], uint64(len(body)))
	binary.BigEndian.PutUint32(out[28:32], uint32(pad))
	copy(out[HeaderBytes:], body)
	if ctx.Err() != nil {
		clear(out)
		return nil, ErrRejected
	}
	return out, nil
}

type frame struct {
	codec                 Codec
	logical, encoded, pad uint64
	body                  []byte
}

func parse(in []byte, maxEntry uint64) (frame, error) {
	var f frame
	if len(in) < HeaderBytes || len(in) > HeaderBytes+MaxEncoded+Bucket-1 || string(in[:8]) != magic || in[8] > byte(Zstandard) || in[9] > 1 || in[10] != 0 || in[11] != 0 {
		return f, ErrRejected
	}
	f.codec = Codec(in[8])
	f.logical = binary.BigEndian.Uint64(in[12:20])
	f.encoded = binary.BigEndian.Uint64(in[20:28])
	f.pad = uint64(binary.BigEndian.Uint32(in[28:32]))
	if f.logical > maxEntry || f.logical > MaxEntry || f.encoded > MaxEncoded || f.pad >= Bucket || f.encoded+f.pad != uint64(len(in)-HeaderBytes) {
		return frame{}, ErrRejected
	}
	expected := uint64(0)
	if in[9] == 1 {
		expected = (Bucket - (HeaderBytes+f.encoded)%Bucket) % Bucket
	}
	if f.pad != expected {
		return frame{}, ErrRejected
	}
	f.body = in[HeaderBytes : HeaderBytes+int(f.encoded)]
	for _, v := range in[HeaderBytes+int(f.encoded):] {
		if v != 0 {
			return frame{}, ErrRejected
		}
	}
	if f.codec == Raw {
		if f.encoded != f.logical {
			return frame{}, ErrRejected
		}
	} else if f.encoded == 0 || f.encoded >= f.logical || C.inspect_frame(ptr(f.body), C.size_t(f.encoded), C.size_t(f.logical), MaxEntry) == 0 {
		return frame{}, ErrRejected
	}
	return f, nil
}

// DecodeAuthenticatedBatch is all-or-nothing. The caller must first verify the
// complete outer archive, including its signature, ciphertext and content.
// The name is a contract, not an authentication mechanism. All input slices
// must remain immutable and exclusively controlled during the call.
// Admission precedes decompression and allocation of any logical output.
func DecodeAuthenticatedBatch(ctx context.Context, inputs [][]byte, lim Limits) ([][]byte, error) {
	if ctx == nil || ctx.Err() != nil || lim.Entries > MaxEntries || lim.EntryBytes > MaxEntry || lim.LogicalBytes > MaxAggregate || lim.WireBytes > MaxWire || lim.WorkBytes > MaxWork || uint64(len(inputs)) > lim.Entries {
		return nil, ErrRejected
	}
	var logical, wire uint64
	frames := make([]frame, 0, len(inputs))
	for _, in := range inputs {
		if ctx.Err() != nil || uint64(len(in)) > lim.WireBytes-wire {
			return nil, ErrRejected
		}
		f, e := parse(in, lim.EntryBytes)
		if e != nil {
			return nil, e
		}
		if f.logical > lim.LogicalBytes-logical {
			return nil, ErrRejected
		}
		logical += f.logical
		wire += uint64(len(in))
		if logical+wire > lim.WorkBytes {
			return nil, ErrRejected
		}
		frames = append(frames, f)
	}
	out := make([][]byte, len(frames))
	ok := false
	defer func() {
		if !ok {
			for _, b := range out {
				clear(b)
			}
		}
	}()
	for i, f := range frames {
		if ctx.Err() != nil {
			return nil, ErrRejected
		}
		b := make([]byte, int(f.logical))
		out[i] = b
		if f.codec == Raw {
			copy(b, f.body)
		} else {
			n := C.decode_frame(ptr(b), C.size_t(len(b)), ptr(f.body), C.size_t(len(f.body)))
			if C.ZSTD_isError(n) != 0 || uint64(n) != f.logical {
				return nil, ErrRejected
			}
		}
	}
	if ctx.Err() != nil {
		return nil, ErrRejected
	}
	ok = true
	return out, nil
}
