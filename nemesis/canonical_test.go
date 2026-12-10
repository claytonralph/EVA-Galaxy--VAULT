//go:build go1.27

package nemesis

import (
	"bytes"
	"context"
	"testing"

	"github.com/klauspost/compress/zstd"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/credential"
	nx "github.com/claytonralph/Eva-Galaxy-Vault/research/nexus2"
)

type levelCodec struct {
	enc *zstd.Encoder
	dec *zstd.Decoder
}

func newLevelCodec(t testing.TB, l zstd.EncoderLevel) *levelCodec {
	enc, err := zstd.NewWriter(nil, zstd.WithEncoderConcurrency(1), zstd.WithEncoderCRC(false),
		zstd.WithWindowSize(nx.ZstdWindowMax), zstd.WithSingleSegment(true), zstd.WithEncoderLevel(l))
	if err != nil {
		t.Fatal(err)
	}
	dec, err := zstd.NewReader(nil, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxWindow(nx.ZstdWindowMax), zstd.WithDecoderMaxMemory(nx.BlockLogical))
	if err != nil {
		t.Fatal(err)
	}
	return &levelCodec{enc, dec}
}
func (c *levelCodec) Name() string { return "nemesis level codec" }
func (c *levelCodec) Compress(src []byte) ([]byte, bool) {
	f := c.enc.EncodeAll(src, nil)
	return f, len(f) < len(src) && nx.CheckZstdSingleFrame(f, uint32(len(src)))
}
func (c *levelCodec) Decompress(dst, frame []byte) bool {
	out, err := c.dec.DecodeAll(frame, dst[:0:len(dst)])
	return err == nil && len(out) == len(dst)
}

// NEM-NX2-07. Unsupported claim PO-NX-6 ("for each (tree, policies, Core)
// there is exactly one accepted plaintext stream"; spec §6.4 "one canonical
// encoding per logical content and policy"). With compression allowed, two
// conforming encoders produce different data sections, different D and
// different public N for the same tree, and the reader accepts both. The
// public N therefore also fingerprints the encoder implementation/version.
// The Python "byte-exact writer 15/15" evidence held only for the cgo libzstd
// build; against the shipped nx2portable codec it is 9/15 (see evidence log).
func TestDemoNX2CompressedEncodingNotCanonical(t *testing.T) {
	text := bytes.Repeat([]byte("NEMESIS canonicality probe: the quick brown fox 0123456789\n"), 40000)
	src := memSource{"t.txt": text}
	pw := prepared(t, "x")
	seed := publicSeed("sender-alpha")
	signer, _ := nx.NewSigner(seed[:])
	type out struct {
		n   uint32
		d   uint64
		raw []byte
	}
	var results []out
	for _, lvl := range []zstd.EncoderLevel{zstd.SpeedFastest, zstd.SpeedBestCompression} {
		codec := newLevelCodec(t, lvl)
		plan, err := nx.PlanArchive(context.Background(), src, nx.Options{Compress: true, Codec: codec})
		if err != nil {
			t.Fatal(err)
		}
		var buf bytes.Buffer
		if _, err := nx.Write(context.Background(), &buf, plan, nx.SealParams{Limiter: limiter(t), Mode: credential.Personal,
			Factors: []credential.Factors{{Password: pw}}, Policy: policy(credential.Personal), Argon: argon64, Revision: 1}, signer); err != nil {
			t.Fatal(err)
		}
		fx := fixture{raw: buf.Bytes(), pin: signer.Public(), pw: pw}
		ctx := context.Background()
		ins, err := nx.Inspect(ctx, bytes.NewReader(fx.raw), uint64(len(fx.raw)), fx.pin)
		if err != nil {
			t.Fatal(err)
		}
		k, err := nx.OpenKeys(limiter(t), ins, credential.Factors{Password: pw}, policy(credential.Personal))
		if err != nil {
			t.Fatal(err)
		}
		// Read with the OTHER level's decoder: any conforming decoder accepts.
		sum, err := nx.Extract(ctx, bytes.NewReader(fx.raw), ins, k, newLevelCodec(t, zstd.SpeedDefault), func(*nx.Catalogue) (nx.Stage, error) { return discard{}, nil })
		if err != nil {
			t.Fatalf("level %v archive rejected: %v", lvl, err)
		}
		results = append(results, out{plan.N, sum.Catalogue.Data, fx.raw})
	}
	if results[0].d == results[1].d {
		t.Fatal("encoders agreed; non-canonicality not reproduced on this input")
	}
	t.Logf("EVIDENCE: same tree, both accepted: D=%d N=%d vs D=%d N=%d (public N differs: %v)",
		results[0].d, results[0].n, results[1].d, results[1].n, results[0].n != results[1].n)
}
