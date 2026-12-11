//go:build go1.27 && nx2portable && finalis_lab && !finalis_public_fixtures

package main

// Consumer builds never enable the deliberately public credential workflow.
const publicFixturesEnabled = false
