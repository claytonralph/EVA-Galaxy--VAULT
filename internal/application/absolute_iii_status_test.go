package application

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"testing"
)

func TestAbsoluteIIIStatus(t *testing.T) {
	t.Run("register", func(t *testing.T) {
		r := CurrentReleaseStatus()
		if r.ResearchRevision != "ABSOLUTE III" || r.IndependentReview != "not_approved" || r.ProductionReady || r.ContentBinding != "H-1 lifecycle retained; literal header binding pending Q4" || r.Candidate != "ABSOLUTE III / A1 / Core format 4 laboratory" || len(r.OpenAmendments) != 10 || len(r.OpenProofObligations) != 7 {
			t.Fatal(r)
		}
		for i, id := range r.OpenAmendments {
			if id != fmt.Sprintf("AM-%d", i+1) {
				t.Fatal(id)
			}
		}
		for i, id := range r.OpenProofObligations {
			if id != fmt.Sprintf("PO-%d", i+1) {
				t.Fatal(id)
			}
		}
	})
	t.Run("independent-report", func(t *testing.T) {
		r := CurrentReleaseStatus()
		r.OpenAmendments[0] = "closed"
		r.OpenProofObligations[0] = "closed"
		fresh := CurrentReleaseStatus()
		if fresh.OpenAmendments[0] != "AM-1" || fresh.OpenProofObligations[0] != "PO-1" {
			t.Fatal(fresh)
		}
	})
	t.Run("command", func(t *testing.T) {
		var out, errOut bytes.Buffer
		handled, code := RunReadOnlyCommand(context.Background(), nil, []string{"release-status"}, &out, &errOut)
		var report ReleaseStatus
		if err := json.Unmarshal(out.Bytes(), &report); err != nil || !handled || code != 0 || errOut.Len() != 0 || report.ProductionReady || len(report.OpenAmendments) != 10 || len(report.OpenProofObligations) != 7 || report.IndependentReview != "not_approved" || len(report.OpenRelicGates) != 9 || len(report.OpenAcceptance) != 17 {
			t.Fatal(report, err, code)
		}
	})
}
