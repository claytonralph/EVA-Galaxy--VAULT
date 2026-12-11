//go:build go1.27 && nx2portable && finalis_lab && finalis_public_fixtures

package main

// Explicit opt-in for synthetic laboratory tests only. Never distribute this build.
const publicFixturesEnabled = true
