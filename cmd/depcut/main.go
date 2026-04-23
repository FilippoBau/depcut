package main

import (
	"errors"
	"fmt"
	"os"

	"github.com/spf13/cobra"
)

const (
	toolName = "depcut"
)

var toolVersion = "0.1.0-dev"

// exitCodeError wraps an exit code so main() can set os.Exit without
// cobra printing usage or error messages.
type exitCodeError struct {
	code int
	msg  string
}

func (e *exitCodeError) Error() string { return e.msg }

func newRootCmd() *cobra.Command {
	root := &cobra.Command{
		Use:           toolName,
		Short:         "Filter depcut alerts by symbol-level reachability",
		Version:       toolVersion,
		SilenceErrors: true,
		SilenceUsage:  true,
	}

	root.AddCommand(newScanCmd())
	return root
}

func main() {
	if err := newRootCmd().Execute(); err != nil {
		var ece *exitCodeError
		if errors.As(err, &ece) {
			if ece.msg != "" {
				fmt.Fprintln(os.Stderr, ece.msg)
			}
			os.Exit(ece.code)
		}
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
