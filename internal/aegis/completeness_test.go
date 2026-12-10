package aegis

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
)

// Synthetic framing model only. These helpers exist solely in the test binary;
// they are neither an archive format nor file encryption/extraction functions.
func fixtureContext(kind byte, position uint32) []byte {
	b := []byte{'T', 'E', 'S', 'T', 1, kind, 0, 0, 0, 0}
	binary.BigEndian.PutUint32(b[6:], position)
	return b
}

func TestSyntheticCompleteness(t *testing.T) {
	key := fixtureKey(t)
	parts := [][]byte{[]byte("first synthetic record"), []byte("second synthetic record")}
	frames := make([][]byte, 0, 3)
	for i, p := range parts {
		frame, err := sealRecord(key, p, fixtureContext(1, uint32(i)))
		if err != nil {
			t.Fatal(err)
		}
		frames = append(frames, frame)
	}
	end, err := sealRecord(key, nil, fixtureContext(2, uint32(len(parts))))
	if err != nil {
		t.Fatal(err)
	}
	frames = append(frames, end)
	// The test expects exactly two records and one authenticated terminal marker.
	// A production reader must derive and authenticate these expectations itself.
	restore := func(in [][]byte) ([]byte, error) {
		if len(in) != 3 {
			return nil, errors.New("fixture length mismatch")
		}
		var staged []byte
		for i := 0; i < 2; i++ {
			p, err := openRecord(key, in[i], fixtureContext(1, uint32(i)))
			if err != nil {
				return nil, err
			}
			staged = append(staged, p...)
		}
		p, err := openRecord(key, in[2], fixtureContext(2, 2))
		if err != nil || len(p) != 0 {
			return nil, errors.New("fixture terminal rejected")
		}
		return staged, nil
	}
	got, err := restore(frames)
	if err != nil || !bytes.Equal(got, bytes.Join(parts, nil)) {
		t.Fatal("complete fixture rejected")
	}
	for _, tc := range []struct {
		name   string
		frames [][]byte
	}{
		{"missing-end", frames[:2]},
		{"reordered", [][]byte{frames[1], frames[0], frames[2]}},
		{"duplicate", [][]byte{frames[0], frames[0], frames[2]}},
		{"end-substitution", [][]byte{frames[0], frames[1], frames[1]}},
		{"trailing-record", append(append([][]byte(nil), frames...), frames[0])},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if p, err := restore(tc.frames); err == nil || p != nil {
				t.Fatal("incomplete fixture exposed plaintext")
			}
		})
	}
}
