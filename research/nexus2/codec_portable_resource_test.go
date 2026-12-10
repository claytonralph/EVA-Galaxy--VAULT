//go:build go1.27 && nx2portable

package nexus2

import (
	"bytes"
	"fmt"
	"runtime"
	"sync"
	"testing"
)

// A warmed, shared decoder must retain exact caller-buffer ownership, respect
// both ends of a bounded slice and handle simultaneous callers. This is a
// resource observation, not a proof of maximum heap or hostile-stream RSS.
func TestZstdPortableResourceAndConcurrency(t *testing.T) {
	c := DefaultCodec
	if c == nil {
		t.Fatal("portable codec absent")
	}
	type sample struct{ plain, frame []byte }
	samples := make([]sample, 0, 5)
	for i, n := range []int{32, 4096, 65536, 524288, BlockLogical} {
		plain := make([]byte, n)
		for j := range plain {
			plain[j] = byte((j/31 + i*17 + j/4096) % 251)
		}
		frame, ok := c.Compress(plain)
		if !ok {
			t.Fatalf("sample %d not compressed", n)
		}
		samples = append(samples, sample{plain, frame})
	}
	decode := func(s sample, scratch []byte) error {
		for i := range scratch {
			scratch[i] = 0xa5
		}
		dst := scratch[16 : 16+len(s.plain)]
		if !c.Decompress(dst, s.frame) || !bytes.Equal(dst, s.plain) {
			return fmt.Errorf("decode mismatch: %d", len(dst))
		}
		for _, b := range scratch[:16] {
			if b != 0xa5 {
				return fmt.Errorf("prefix canary")
			}
		}
		for _, b := range scratch[16+len(dst):] {
			if b != 0xa5 {
				return fmt.Errorf("suffix canary")
			}
		}
		return nil
	}
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			scratch := make([]byte, BlockLogical+32)
			for j := 0; j < 20; j++ {
				if err := decode(samples[(i+j)%len(samples)], scratch); err != nil {
					errs <- err
					return
				}
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	s := samples[len(samples)-1]
	dst := make([]byte, len(s.plain))
	if !c.Decompress(dst, s.frame) {
		t.Fatal("warmup")
	}
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	for i := 0; i < 256; i++ {
		if !c.Decompress(dst, s.frame) {
			t.Fatal("repeat")
		}
	}
	runtime.GC()
	runtime.ReadMemStats(&after)
	t.Logf("256 warm max-block decodes: allocated_bytes=%d heap_before=%d heap_after=%d heap_sys_before=%d heap_sys_after=%d", after.TotalAlloc-before.TotalAlloc, before.HeapAlloc, after.HeapAlloc, before.HeapSys, after.HeapSys)
	t.Logf("warm allocations/run %.3f", testing.AllocsPerRun(100, func() {
		if !c.Decompress(dst, s.frame) {
			panic("decode")
		}
	}))
}
