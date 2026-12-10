package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime"

	"github.com/claytonralph/Eva-Galaxy-Vault/internal/aegis"
	"github.com/claytonralph/Eva-Galaxy-Vault/internal/application"
	"github.com/claytonralph/Eva-Galaxy-Vault/internal/labidentity"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	control, args, cancel := application.LaboratoryControl(ctx, os.Args[1:], os.Stdin)
	code := run(control, args, os.Stdout, os.Stderr)
	cancel()
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, out, errOut io.Writer) int {
	if handled, code := application.RunAdmittedReadOnlyCommand(ctx, readOnlyBudget, sourcePlanningMemoryAllowance, args, out, errOut); handled {
		return code
	}
	if len(args) == 3 && args[0] == "inspect-quantum" {
		return inspectQuantumFile(ctx, args[1], args[2], out, errOut)
	}
	if len(args) == 1 {
		switch args[0] {
		case "identity-lab":
			if ctx.Err() != nil {
				return 1
			}
			report, err := labidentity.PublicCatalogue()
			if err != nil || ctx.Err() != nil {
				fmt.Fprintln(errOut, "Public identity fixture unavailable.")
				return 1
			}
			if err := json.NewEncoder(out).Encode(report); err != nil {
				return 1
			}
			return 0
		case "version":
			fmt.Fprintf(out, "EVA-GALAXY VAULT 1.0.0-prototype.4 read-only inspector (%s)\n", runtime.Version())
			return 0
		case "selftest":
			if err := aegis.SelfTest(); err != nil {
				fmt.Fprintln(errOut, "Synthetic self-test failed:", err)
				return 1
			}
			fmt.Fprintln(out, "Synthetic AES-GCM self-test passed. Not an archive encryption application.")
			return 0
		}
	}
	fmt.Fprintln(errOut, "Usage: vault version | selftest | identity-lab | capabilities | release-status | plan-sources <absolute-root> <file:relative-path|dir:relative-path>... | inspect-quantum <QLC1-file> <trusted-sender-sha256-hex>")
	fmt.Fprintln(errOut, "Laboratory inspection only; credential recovery and archive creation are not enabled.")
	return 2
}
