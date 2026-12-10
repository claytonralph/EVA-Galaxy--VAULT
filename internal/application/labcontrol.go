package application

import (
	"bufio"
	"context"
	"io"
)

// LaboratoryControl creates a cooperative cancellation context for a single
// command process. The optional control channel is stdin, never archive or
// password input. The desktop sends one cancel line. Any other input or EOF also
// cancels, preventing orphaned work if the desktop closes its pipe.
// A blocked read is not interruptible; the process owns the reader's lifetime.
func LaboratoryControl(parent context.Context, args []string, input io.Reader) (context.Context, []string, context.CancelFunc) {
	ctx, cancel := context.WithCancel(parent)
	if len(args) > 0 && args[0] == "--control-stdin" {
		args = args[1:]
		go func() {
			defer cancel()
			if input != nil {
				// One bounded line is the entire protocol. All input terminates the job.
				_, _ = bufio.NewReaderSize(input, 64).ReadSlice('\n')
			}
		}()
	}
	return ctx, args, cancel
}
