//go:build go1.27 && linux

package nexus2

import (
	"bufio"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/resource"
)

// genSource produces large deterministic incompressible files (AES-CTR keystream)
// without holding them in memory.
type genSource struct {
	files map[string]uint64
	dirs  []string
}

func (g *genSource) Entries() ([]SourceEntry, error) {
	var out []SourceEntry
	for _, d := range g.dirs {
		out = append(out, SourceEntry{Path: d, Dir: true})
	}
	for p, n := range g.files {
		out = append(out, SourceEntry{Path: p, Size: n})
	}
	return out, nil
}

type ctrReader struct {
	s    cipher.Stream
	left uint64
}

func (r *ctrReader) Read(p []byte) (int, error) {
	if r.left == 0 {
		return 0, io.EOF
	}
	if uint64(len(p)) > r.left {
		p = p[:r.left]
	}
	clear(p)
	r.s.XORKeyStream(p, p)
	r.left -= uint64(len(p))
	return len(p), nil
}

func (g *genSource) Open(p string) (io.ReadCloser, error) {
	k := sha256.Sum256([]byte("NX2 large fixture|" + p))
	b, _ := aes.NewCipher(k[:])
	return io.NopCloser(&ctrReader{s: cipher.NewCTR(b, make([]byte, 16)), left: g.files[p]}), nil
}

func vmHWM(t testing.TB) uint64 {
	f, err := os.Open("/proc/self/status")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	s := bufio.NewScanner(f)
	for s.Scan() {
		if strings.HasPrefix(s.Text(), "VmHWM:") {
			v, _ := strconv.ParseUint(strings.Fields(s.Text())[1], 10, 64)
			if v == 0 {
				t.Fatal("invalid RSS high-water mark")
			}
			return v // KiB
		}
	}
	t.Fatal("RSS high-water mark unavailable")
	return 0
}

func resetHWM(t testing.TB) {
	if err := os.WriteFile("/proc/self/clear_refs", []byte("5"), 0); err != nil {
		t.Fatalf("cannot reset RSS high-water mark: %v", err)
	}
}

// largeLogicalBytes accepts exact decimal bytes or the legacy GiB setting.
// A malformed or ambiguous request must fail, not silently skip.
func largeLogicalBytes(rawBytes, rawGiB string) (uint64, error) {
	if rawBytes != "" && rawGiB != "" {
		return 0, fmt.Errorf("select one size setting")
	}
	if rawBytes == "" && rawGiB == "" {
		return 0, nil
	}
	var n uint64
	if rawBytes != "" {
		var err error
		n, err = strconv.ParseUint(rawBytes, 10, 64)
		if err != nil {
			return 0, err
		}
	} else {
		g, err := strconv.ParseFloat(rawGiB, 64)
		if err != nil || math.IsNaN(g) || math.IsInf(g, 0) || g <= 0 || g > 1024 || math.Trunc(g*(1<<30)) != g*(1<<30) {
			return 0, fmt.Errorf("invalid GiB size")
		}
		n = uint64(g * (1 << 30))
	}
	// The multi-segment benchmark requires several GiB and uses four files.
	if n < 4*(1<<30) || n > 1024*(1<<30) {
		return 0, fmt.Errorf("size outside benchmark range (4 GiB to 1 TiB)")
	}
	return n, nil
}

// TestLargeStreaming accepts NX2_LARGE_BYTES (exact bytes) or NX2_LARGE_GIB.
// NX2_LARGE_MODE selects PERSONAL, QUANTUM (default), or FORTRESS.
// Optional NX2_LARGE_DIR is an existing trusted parent, never a work directory
// to overwrite. NX2_LARGE_REPORT must be a new path outside the work directory.
func TestLargeStreaming(t *testing.T) {
	total, err := largeLogicalBytes(os.Getenv("NX2_LARGE_BYTES"), os.Getenv("NX2_LARGE_GIB"))
	if err != nil {
		t.Fatal(err)
	}
	if total == 0 {
		t.Skip("set NX2_LARGE_BYTES or NX2_LARGE_GIB")
	}
	mode, modeIndex, err := largeMode(os.Getenv("NX2_LARGE_MODE"))
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp(os.Getenv("NX2_LARGE_DIR"), "nx2-large-")
	if err != nil {
		t.Fatal(err)
	}
	t.Log("private work directory:", dir)
	t.Cleanup(func() {
		if t.Failed() {
			t.Log("failed benchmark work retained:", dir)
			return
		}
		if err := os.RemoveAll(dir); err != nil {
			t.Error(err)
		}
	})
	var fs syscall.Statfs_t
	if err := syscall.Statfs(dir, &fs); err != nil {
		t.Fatal(err)
	}
	free := fs.Bavail * uint64(fs.Bsize)
	// Conservative bound covering padded ciphertext, restored bytes, and metadata.
	need := total*3 + (256 << 20)
	// After planning, use the exact planned archive size plus restored data instead.
	t.Logf("available bytes=%d; conservative capacity estimate=%d", free, need)
	if free < total*2+(256<<20) {
		t.Fatalf("insufficient initial space: %d bytes available", free)
	}
	// Four files of unequal size plus a small one, in two directories.
	src := &genSource{dirs: []string{"set", "set/inner"}, files: map[string]uint64{
		"set/a.bin": total / 2, "set/inner/b.bin": total / 4, "set/c.bin": total - total/2 - total/4 - 12345, "tail.txt": 12345,
	}}
	f := modeFixtures(t)[modeIndex]
	report := map[string]any{"gib": float64(total) / (1 << 30), "mode": mode, "padding": true, "compression": false, "initial_free_bytes": free, "logical_bytes": total, "go": runtime.Version(), "gomaxprocs": runtime.GOMAXPROCS(0)}
	phase := func(name string, fn func()) {
		runtime.GC()
		resetHWM(t)
		t0 := time.Now()
		fn()
		el := time.Since(t0).Seconds()
		hwm := vmHWM(t)
		report[name] = map[string]any{"seconds": el, "peak_rss_mib": float64(hwm) / 1024, "mib_per_s": float64(total) / (1 << 20) / el}
		t.Logf("%-8s %7.1fs  %7.1f MiB/s  peak RSS %6.1f MiB", name, el, float64(total)/(1<<20)/el, float64(hwm)/1024)
	}
	var plan *Plan
	phase("plan", func() {
		var err error
		if plan, err = PlanArchive(context.Background(), src, Options{Pad: true}); err != nil {
			t.Fatal(err)
		}
	})
	if plan.Cat.Logical != total {
		t.Fatalf("fixture logical size mismatch: %d != %d", plan.Cat.Logical, total)
	}
	if err := syscall.Statfs(dir, &fs); err != nil {
		t.Fatal(err)
	}
	// Core length is bounded; reserve a further 256 MiB for overhead.
	if fs.Bavail*uint64(fs.Bsize) < plan.Bytes(0)+total+(256<<20) {
		t.Fatal("insufficient planned archive and restore capacity")
	}
	archive := filepath.Join(dir, "large.egvx")
	var res Result
	phase("seal", func() {
		var err error
		if res, err = CreateFile(context.Background(), archive, plan, sealParams(t, f), signer(t)); err != nil {
			t.Fatal(err)
		}
	})
	st, err := os.Stat(archive)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Published || !res.Durable {
		t.Fatal("archive publication not durable")
	}
	report["archive_bytes"] = st.Size()
	report["chunks"] = res.Header.ChunkCount
	report["segments_used"] = (uint64(res.Header.ChunkCount)-1)/SegmentChunks + 1
	report["overhead_ratio"] = float64(st.Size())/float64(total) - 1
	if uint64(st.Size()) != res.Bytes || res.Header.ChunkCount <= SegmentChunks {
		t.Fatal("size or segment coverage", st.Size(), res.Header.ChunkCount)
	}
	out := filepath.Join(dir, "out")
	if err := os.Mkdir(out, 0o700); err != nil {
		t.Fatal(err)
	}
	j, err := resource.OpenLifecycleJournal(filepath.Join(dir, "large.vj01"))
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	phase("extract", func() { // public pass + credential + decrypt pass + publish
		r, err := ExtractFile(context.Background(), archive, out, "restored", signer(t).Public(), opener(t, f), nil, Limits{}, j)
		if err != nil || !r.Published || r.Residue != "" {
			t.Fatal(err)
		}
	})
	// Independent check of the published bytes against the plan digests.
	for _, e := range plan.Cat.Entries {
		if e.Kind != KindFile {
			continue
		}
		fh, err := os.Open(filepath.Join(out, "restored", filepath.FromSlash(e.Path)))
		if err != nil {
			t.Fatal(err)
		}
		h := sha256.New()
		n, readErr := io.Copy(h, fh)
		closeErr := fh.Close()
		if readErr != nil || closeErr != nil {
			t.Fatalf("restore hash read=%v close=%v", readErr, closeErr)
		}
		var d [32]byte
		h.Sum(d[:0])
		if uint64(n) != e.Size || d != e.Digest {
			t.Fatal("published content differs", e.Path)
		}
	}
	report["published_verified"] = true
	report["files_verified"] = len(src.files)
	report["restored_logical_bytes"] = total
	if p := os.Getenv("NX2_LARGE_REPORT"); p != "" {
		b, err := json.MarshalIndent(report, "", " ")
		if err != nil {
			t.Fatal(err)
		}
		fh, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		_, err = fh.Write(append(b, '\n'))
		closeErr := fh.Close()
		if err != nil || closeErr != nil {
			t.Fatalf("report write=%v close=%v", err, closeErr)
		}
	}
	fmt.Println("NX2 LARGE:", report["chunks"], "chunks,", report["segments_used"], "segments")

}

func largeMode(raw string) (string, int, error) {
	switch raw {
	case "", "QUANTUM":
		return "QUANTUM", 1, nil
	case "PERSONAL":
		return "PERSONAL", 0, nil
	case "FORTRESS":
		return "FORTRESS", 2, nil
	default:
		return "", 0, fmt.Errorf("invalid NX2_LARGE_MODE")
	}
}

func TestLargeModeAdmission(t *testing.T) {
	for i, m := range []string{"PERSONAL", "QUANTUM", "FORTRESS"} {
		got, n, err := largeMode(m)
		if got != m || n != i || err != nil {
			t.Fatalf("mode %s: %s %d %v", m, got, n, err)
		}
	}
	if m, i, err := largeMode(""); m != "QUANTUM" || i != 1 || err != nil {
		t.Fatal("default mode")
	}
	if _, _, err := largeMode("other"); err == nil {
		t.Fatal("unknown mode accepted")
	}
}

func TestLargeSizeAdmission(t *testing.T) {
	for _, c := range []struct {
		b, g string
		want uint64
		fail bool
	}{
		{"", "", 0, false}, {"10000000000", "", 10000000000, false}, {"", "4.5", 4831838208, false},
		{"10000000000", "10", 0, true}, {"garbage", "", 0, true}, {"", "NaN", 0, true}, {"", "Inf", 0, true},
		{"0", "", 0, true}, {"1", "", 0, true}, {"", "-5", 0, true}, {"", "1025", 0, true}, {"18446744073709551615", "", 0, true},
	} {
		got, err := largeLogicalBytes(c.b, c.g)
		if (err != nil) != c.fail || (!c.fail && got != c.want) {
			t.Errorf("%q %q: got %d,%v", c.b, c.g, got, err)
		}
	}
}
