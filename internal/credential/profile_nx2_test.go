//go:build go1.27

package credential

import (
	"bytes"
	"errors"
	"testing"
)

// The NX2 laboratory profile must change ONLY the format byte and chunk
// admission. These tests pin that boundary.

func nx2Params(m Mode, n uint32) CreateParams {
	return CreateParams{Mode: m, Revision: 1, ChunkCount: n, Argon: a64, Profile: ProfileNX2Lab}
}

func TestNX2ProfileRoundTripAllModes(t *testing.T) {
	r := recipient(t)
	cases := []struct {
		m      Mode
		create Factors
		open   Factors
		wrong  Factors
	}{
		{Personal, Factors{Password: pw(t, "nx2 personal")}, Factors{Password: pw(t, "nx2 personal")}, Factors{Password: pw(t, "nx2 Personal")}},
		{Quantum, Factors{Recipient: r.PublicKey()}, Factors{Private: r}, Factors{Private: recipient(t)}},
		{Fortress, Factors{Password: pw(t, "nx2 fortress"), Recipient: r.PublicKey()}, Factors{Password: pw(t, "nx2 fortress"), Private: r}, Factors{Password: pw(t, "nx2 fortress")}},
	}
	for _, c := range cases {
		fk, h, err := newLabForTest(limiter(t), nx2Params(c.m, 40), []Factors{c.create}, policy(c.m))
		if err != nil {
			t.Fatal(c.m, err)
		}
		enc := h.Encode()
		if enc[8] != NX2LabFormatVersion || h.ChunkBytes != NX2ChunkBytes || h.ChunkCount != 40 {
			t.Fatal("NX2 core fields")
		}
		if _, err := Decode(enc); err == nil {
			t.Fatal("format-4 decoder accepted NX2 core")
		}
		d, err := DecodeProfile(enc, ProfileNX2Lab)
		if err != nil || !bytes.Equal(d.Encode(), enc) || d.HeaderHash() != h.HeaderHash() {
			t.Fatal("NX2 decode is not canonical", err)
		}
		got, err := openFileKey(limiter(t), d, c.open, policy(c.m))
		if err != nil || !bytes.Equal(got, fk) {
			t.Fatal(c.m, "NX2 open", err)
		}
		if _, err := openFileKey(limiter(t), d, c.wrong, policy(c.m)); err == nil {
			t.Fatal(c.m, "wrong factor opened")
		}
		// Schedule keys follow the unchanged A1 formula over the NX2 contentCtx.
		s, err := OpenLab(limiter(t), d, c.open, policy(c.m))
		if err != nil {
			t.Fatal(err)
		}
		chunk, meta, err := s.CapsuleKeys()
		s.Close()
		prk := prkFK(fk)
		ctx := d.contentCtx()
		if err != nil || !bytes.Equal(chunk, expand32(prk, labelChunk, ctx[:])) || !bytes.Equal(meta, expand32(prk, labelMeta, ctx[:])) || bytes.Equal(chunk, meta) {
			t.Fatal("NX2 schedule deviates from A1")
		}
	}
}

func TestNX2ProfileFormat4Unchanged(t *testing.T) {
	_, h := create(t, Personal, []Factors{{Password: pw(t, "f4")}})
	enc := h.Encode()
	if enc[8] != FormatVersion || h.Profile != ProfileAegisLab01 {
		t.Fatal("default profile is not format 4")
	}
	if _, err := DecodeProfile(enc, ProfileNX2Lab); err == nil {
		t.Fatal("NX2 decoder accepted format 4")
	}
	if _, err := DecodeProfile(enc, ContentProfile(9)); err == nil {
		t.Fatal("unknown profile decoded")
	}
}

func TestNX2ProfileAdmission(t *testing.T) {
	f := []Factors{{Password: pw(t, "adm")}}
	for _, n := range []uint32{0, 1, NX2LabMaxChunkCount + 1} {
		if _, _, err := newLabForTest(limiter(t), nx2Params(Personal, n), f, policy(Personal)); err == nil {
			t.Fatal("NX2 admitted chunk count", n)
		}
	}
	for _, n := range []uint32{NX2MinChunkCount, NX2LabMaxChunkCount} {
		if _, _, err := newLabForTest(limiter(t), nx2Params(Personal, n), f, policy(Personal)); err != nil {
			t.Fatal("NX2 rejected chunk count", n, err)
		}
	}
	_, h, err := newLabForTest(limiter(t), nx2Params(Personal, 2), f, policy(Personal))
	if err != nil {
		t.Fatal(err)
	}
	for name, mut := range map[string]func(*Header){
		"format-4 chunk size": func(d *Header) { d.ChunkBytes = ChunkBytes },
		"chunk size zero":     func(d *Header) { d.ChunkBytes = 0 },
		"unknown profile":     func(d *Header) { d.Profile = 7 },
		"format-4 profile":    func(d *Header) { d.Profile = ProfileAegisLab01; d.ChunkCount = MaxChunkCount + 1 },
	} {
		d := *h
		mut(&d)
		if _, err := Admit(&d, policy(Personal)); !errors.Is(err, ErrAdmission) {
			t.Fatal(name, "admitted")
		}
	}
	// A format-4 header cannot be re-labelled NX2 without breaking Commit:
	// CoreFull covers the format byte.
	_, h4 := create(t, Personal, []Factors{{Password: pw(t, "relabel")}})
	h4.Profile, h4.ChunkBytes, h4.ChunkCount = ProfileNX2Lab, NX2ChunkBytes, 3
	d, err := DecodeProfile(h4.Encode(), ProfileNX2Lab)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := openFileKey(limiter(t), d, Factors{Password: pw(t, "relabel")}, policy(Personal)); err == nil {
		t.Fatal("relabelled format-4 core opened under NX2")
	}
}
