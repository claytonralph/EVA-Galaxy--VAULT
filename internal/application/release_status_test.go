package application

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
)

type failedStatusWriter struct{}

func (failedStatusWriter) Write([]byte) (int, error) { return 0, errors.New("fixture") }

func TestReleaseStatus(t *testing.T) {
	t.Run("all-gates-open", func(t *testing.T) {
		r := CurrentReleaseStatus()
		if r.ProductionReady || r.Verdict != "conditional_laboratory_only" || len(r.OpenRelicGates) != 9 || len(r.OpenAcceptance) != 17 {
			t.Fatal(r)
		}
		for i, gate := range r.OpenRelicGates {
			if gate != fmt.Sprintf("A%d", i+1) {
				t.Fatal(gate)
			}
		}
		for i, gate := range r.OpenAcceptance {
			if gate != fmt.Sprintf("AC-%d", i+1) {
				t.Fatal(gate)
			}
		}
		if fmt.Sprint(r.PriorityReview) != "[Q1 Q2 Q6]" || fmt.Sprint(r.Deferred) != "[H-2 pending Q4]" {
			t.Fatal(r)
		}
	})
	t.Run("independent-report", func(t *testing.T) {
		r := CurrentReleaseStatus()
		r.OpenRelicGates[0] = "closed"
		r.OpenAcceptance[0] = "closed"
		r.PriorityReview[0] = "accepted"
		r.Deferred[0] = "enabled"
		r.ProductionReady = true
		fresh := CurrentReleaseStatus()
		if fresh.OpenRelicGates[0] != "A1" || fresh.OpenAcceptance[0] != "AC-1" || fresh.PriorityReview[0] != "Q1" || fresh.Deferred[0] != "H-2 pending Q4" || fresh.ProductionReady {
			t.Fatal(fresh)
		}
	})
	t.Run("json-report", func(t *testing.T) {
		var out, errOut bytes.Buffer
		handled, code := RunReadOnlyCommand(context.Background(), nil, []string{"release-status"}, &out, &errOut)
		var report ReleaseStatus
		if err := json.Unmarshal(out.Bytes(), &report); err != nil || !handled || code != 0 || errOut.Len() != 0 || report.ProductionReady || len(report.OpenAcceptance) != 17 {
			t.Fatal(report, err, code)
		}
	})
	t.Run("extra-argument-rejected", func(t *testing.T) {
		var out, errOut bytes.Buffer
		handled, code := RunReadOnlyCommand(context.Background(), nil, []string{"release-status", "approve"}, &out, &errOut)
		if !handled || code != 2 || out.Len() != 0 || errOut.Len() == 0 {
			t.Fatal(code, out.String())
		}
	})
	t.Run("report-write-error", func(t *testing.T) {
		var errOut bytes.Buffer
		handled, code := RunReadOnlyCommand(context.Background(), nil, []string{"release-status"}, failedStatusWriter{}, &errOut)
		if !handled || code != 1 || errOut.Len() == 0 {
			t.Fatal(code)
		}
	})
}
