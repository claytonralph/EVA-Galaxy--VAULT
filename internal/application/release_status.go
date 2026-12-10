package application

// ReleaseStatus is a read-only checkpoint report, not an authorisation token.
// A native component pass never closes a production security gate.
type ReleaseStatus struct {
	ResearchRevision     string   `json:"research_revision"`
	OpenAmendments       []string `json:"open_amendments"`
	OpenProofObligations []string `json:"open_proof_obligations"`
	ContentBinding       string   `json:"content_binding"`
	IndependentReview    string   `json:"independent_review"`
	Candidate            string   `json:"candidate"`
	Verdict              string   `json:"verdict"`
	OpenRelicGates       []string `json:"open_relic_gates"`
	OpenAcceptance       []string `json:"open_acceptance_criteria"`
	PriorityReview       []string `json:"priority_external_review"`
	Deferred             []string `json:"deferred"`
	ProductionReady      bool     `json:"production_ready"`
}

// CurrentReleaseStatus returns independent data for this checkpoint. The
// source of truth is the private release gate and research intake register.
// There is no runtime override or inferred approval from successful tests.
func CurrentReleaseStatus() ReleaseStatus {
	return ReleaseStatus{
		ResearchRevision:     "ABSOLUTE III",
		OpenAmendments:       []string{"AM-1", "AM-2", "AM-3", "AM-4", "AM-5", "AM-6", "AM-7", "AM-8", "AM-9", "AM-10"},
		OpenProofObligations: []string{"PO-1", "PO-2", "PO-3", "PO-4", "PO-5", "PO-6", "PO-7"},
		ContentBinding:       "H-1 lifecycle retained; literal header binding pending Q4",
		IndependentReview:    "not_approved",
		Candidate:            "ABSOLUTE III / A1 / Core format 4 laboratory",
		Verdict:              "conditional_laboratory_only",
		OpenRelicGates:       []string{"A1", "A2", "A3", "A4", "A5", "A6", "A7", "A8", "A9"},
		OpenAcceptance:       []string{"AC-1", "AC-2", "AC-3", "AC-4", "AC-5", "AC-6", "AC-7", "AC-8", "AC-9", "AC-10", "AC-11", "AC-12", "AC-13", "AC-14", "AC-15", "AC-16", "AC-17"},
		PriorityReview:       []string{"Q1", "Q2", "Q6"},
		Deferred:             []string{"H-2 pending Q4"},
		ProductionReady:      false,
	}
}
