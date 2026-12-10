package aegis

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"io"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/bounded"
	"github.com/claytonralph/Eva-Galaxy-Vault/internal/nexus"
)

// Private, provisional verification-only lab transcript. No writer, file API,
// credential envelope, or public .eva format. Discards decrypted content.
const (
	labMaxRecords = 128
	labMaxBytes   = 64 << 20
)

var labHeader = []byte("VAULT-AEGIS-LAB-01")

func labContext(kind byte, index uint32) []byte {
	h := sha256.Sum256(labHeader)
	a := append([]byte{kind}, h[:]...)
	return binary.BigEndian.AppendUint32(a, index)
}

// TranscriptEvidence describes only a completely verified laboratory transcript.
// Its digest covers the exact ciphertext bytes including framing and terminal.
// This is not a transferable authorisation or a final archive-format receipt.
type TranscriptEvidence struct {
	CiphertextSHA256 [32]byte
	Records          uint32
	PlaintextBytes   uint64
}

func verifyLab(ctx context.Context, r io.Reader, key []byte) error {
	_, err := VerifyLabTranscript(ctx, r, key)
	return err
}

// VerifyLabTranscript releases no plaintext and no partial evidence on failure.
func VerifyLabTranscript(ctx context.Context, r io.Reader, key []byte) (TranscriptEvidence, error) {
	return verifyTranscript(ctx, r, key, nil, nil)
}

// VerifyLabMappedTranscript also verifies logical payload sizes and digests.
// It does not expose plaintext or accept a caller-controlled plaintext callback.
func VerifyLabMappedTranscript(ctx context.Context, r io.Reader, key []byte, entries []nexus.ContentEntry, budget nexus.RestoreBudget) (TranscriptEvidence, error) {
	check, err := nexus.NewLabContentCheck(ctx, entries, budget)
	if err != nil {
		return TranscriptEvidence{}, errRecord
	}
	return verifyTranscript(ctx, r, key, check, nil)
}

func verifyTranscript(ctx context.Context, r io.Reader, key []byte, check *nexus.ContentCheck, output *[]byte) (TranscriptEvidence, error) {
	return verifyTranscriptTo(ctx, r, key, check, output, nil)
}

func verifyTranscriptTo(ctx context.Context, r io.Reader, key []byte, check *nexus.ContentCheck, output *[]byte, sink io.Writer) (TranscriptEvidence, error) {
	if ctx == nil || ctx.Err() != nil || r == nil || len(key) != 32 {
		return TranscriptEvidence{}, errRecord
	}
	wire := sha256.New()
	r = io.TeeReader(bounded.Reader{Context: ctx, Source: r}, wire)
	header := make([]byte, len(labHeader))
	if _, err := io.ReadFull(r, header); err != nil || !bytes.Equal(header, labHeader) {
		return TranscriptEvidence{}, errRecord
	}
	h := sha256.New()
	var count uint32
	var total uint64
	for {
		if ctx.Err() != nil {
			return TranscriptEvidence{}, errRecord
		}
		var prefix [5]byte
		if _, err := io.ReadFull(r, prefix[:]); err != nil {
			return TranscriptEvidence{}, errRecord
		}
		kind, n := prefix[0], binary.BigEndian.Uint32(prefix[1:])
		if n < recordOverhead || n > maxRecordBytes+recordOverhead {
			return TranscriptEvidence{}, errRecord
		}
		switch kind {
		case 1:
			if count >= labMaxRecords || n == recordOverhead || uint64(n-recordOverhead) > labMaxBytes-total {
				return TranscriptEvidence{}, errRecord
			}
		case 2:
			if n != 44+recordOverhead {
				return TranscriptEvidence{}, errRecord
			}
		default:
			return TranscriptEvidence{}, errRecord
		}
		record := make([]byte, int(n))
		if _, err := io.ReadFull(r, record); err != nil {
			return TranscriptEvidence{}, errRecord
		}
		p, err := openRecord(key, record, labContext(kind, count))
		if err != nil {
			return TranscriptEvidence{}, errRecord
		}
		if kind == 1 {
			if check != nil && check.Consume(p) != nil {
				clear(p)
				return TranscriptEvidence{}, errRecord
			}
			if output != nil {
				if len(p) > cap(*output)-len(*output) {
					clear(p)
					return TranscriptEvidence{}, errRecord
				}
				*output = append(*output, p...)
			}
			if sink != nil {
				if n, err := sink.Write(p); err != nil || n != len(p) {
					clear(p)
					return TranscriptEvidence{}, errRecord
				}
			}
			h.Write(p)
			total += uint64(len(p))
			count++
			clear(p)
			continue
		}
		expected := binary.BigEndian.AppendUint32(nil, count)
		expected = binary.BigEndian.AppendUint64(expected, total)
		expected = append(expected, h.Sum(nil)...)
		ok := bytes.Equal(p, expected)
		clear(p)
		if !ok || ctx.Err() != nil || (check != nil && check.Finish() != nil) {
			return TranscriptEvidence{}, errRecord
		}
		var trailing [1]byte
		nRead, err := r.Read(trailing[:])
		if nRead != 0 || err != io.EOF || ctx.Err() != nil {
			return TranscriptEvidence{}, errRecord
		}
		var result TranscriptEvidence
		copy(result.CiphertextSHA256[:], wire.Sum(nil))
		result.Records = count
		result.PlaintextBytes = total
		return result, nil
	}
}
