package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"github.com/claytonralph/Eva-Galaxy-Vault/research/monolith"
	"io"
	"os"
	"os/signal"
)

func run(ctx context.Context, args []string, out, errOut io.Writer) int {
	if len(args) == 1 && args[0] == "capabilities" {
		fmt.Fprintf(out, "{\"supported\":%t,\"synthetic_only\":true}\n", monolith.DesktopRecoverySupported())
		return 0
	}
	var r monolith.DesktopRecoveryReport
	var e error
	switch {
	case len(args) == 2 && (args[0] == "create" || args[0] == "simulate-interruption"):
		r, e = monolith.CreateDesktopRecoveryFixture(ctx, args[1], args[0] == "simulate-interruption")
	case len(args) == 2 && args[0] == "inspect":
		r, e = monolith.DesktopRecoveryAction(ctx, args[1], "inspect", "", false)
	case len(args) == 4 && args[0] == "reconcile-published" && args[3] == "--owner-confirmed":
		r, e = monolith.DesktopRecoveryAction(ctx, args[1], args[0], args[2], true)
	default:
		fmt.Fprintln(errOut, "Usage: vault-recovery-lab capabilities | create PARENT | simulate-interruption PARENT | inspect WORKSPACE | reconcile-published WORKSPACE ID --owner-confirmed. Public generated data only.")
		return 2
	}
	if e != nil {
		fmt.Fprintln(errOut, e)
		return 1
	}
	if e = json.NewEncoder(out).Encode(r); e != nil {
		return 1
	}
	return 0
}
func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	args := os.Args[1:]
	if len(args) > 0 && args[0] == "--control-stdin" {
		args = args[1:]
		var cancel context.CancelFunc
		ctx, cancel = context.WithCancel(ctx)
		defer cancel()
		go func() {
			s := bufio.NewScanner(os.Stdin)
			if s.Scan() && s.Text() == "cancel" {
				cancel()
			}
		}()
	}
	os.Exit(run(ctx, args, os.Stdout, os.Stderr))
}
