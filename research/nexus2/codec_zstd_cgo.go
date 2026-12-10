//go:build go1.27 && nx2zstd && cgo && !nx2portable

package nexus2

/*
#cgo LDFLAGS: -lzstd
#include <stddef.h>
// Stable public libzstd API (zstd.h, "stable API" section), declared here so
// the laboratory build needs only the runtime library, not development headers.
typedef struct ZSTD_DCtx_s ZSTD_DCtx;
size_t ZSTD_compress(void *dst, size_t cap, const void *src, size_t n, int level);
size_t ZSTD_compressBound(size_t n);
unsigned ZSTD_isError(size_t code);
size_t ZSTD_findFrameCompressedSize(const void *src, size_t n);
ZSTD_DCtx *ZSTD_createDCtx(void);
size_t ZSTD_freeDCtx(ZSTD_DCtx *d);
size_t ZSTD_DCtx_setParameter(ZSTD_DCtx *d, int param, int value);
size_t ZSTD_decompressDCtx(ZSTD_DCtx *d, void *dst, size_t cap, const void *src, size_t n);
const char *ZSTD_versionString(void);
enum { NX2_d_windowLogMax = 100 }; // ZSTD_d_windowLogMax, stable value

static size_t nx2_decode(void *dst, size_t cap, const void *src, size_t n) {
    size_t r = ZSTD_findFrameCompressedSize(src, n);
    if (ZSTD_isError(r) || r != n) return (size_t)-1; // exactly one frame, no trailing bytes
    ZSTD_DCtx *d = ZSTD_createDCtx();
    if (!d) return (size_t)-1;
    r = ZSTD_DCtx_setParameter(d, NX2_d_windowLogMax, 20);
    if (!ZSTD_isError(r)) r = ZSTD_decompressDCtx(d, dst, cap, src, n);
    ZSTD_freeDCtx(d);
    return r;
}
*/
import "C"

import "unsafe"

// ZstdLevel is the fixed laboratory compression level (C1 used level 3).
const ZstdLevel = 3

type libzstd struct{}

func init() { DefaultCodec = libzstd{} }

func p(b []byte) unsafe.Pointer { return unsafe.Pointer(unsafe.SliceData(b)) }

func (libzstd) Name() string {
	return "libzstd " + C.GoString(C.ZSTD_versionString()) + " (cgo, level 3)"
}

func (libzstd) Compress(src []byte) ([]byte, bool) {
	if len(src) == 0 || len(src) > BlockLogical {
		return nil, false
	}
	dst := make([]byte, int(C.ZSTD_compressBound(C.size_t(len(src)))))
	n := C.ZSTD_compress(p(dst), C.size_t(len(dst)), p(src), C.size_t(len(src)), ZstdLevel)
	if C.ZSTD_isError(n) != 0 || int(n) >= len(src) {
		return nil, false
	}
	return dst[:int(n)], true
}

func (libzstd) Decompress(dst, frame []byte) bool {
	if len(dst) == 0 || len(dst) > BlockLogical || len(frame) == 0 || !CheckZstdSingleFrame(frame, uint32(len(dst))) {
		return false
	}
	r := C.nx2_decode(p(dst), C.size_t(len(dst)), p(frame), C.size_t(len(frame)))
	return C.ZSTD_isError(r) == 0 && int(r) == len(dst)
}
