package main

import (
	"flag"
	"fmt"
	"io"
	"strings"
)

func setupNvidiaCmd(args []string, out, errOut io.Writer) int {
	fs := flag.NewFlagSet("setup-nvidia", flag.ContinueOnError)
	fs.SetOutput(errOut)
	prepare := fs.Bool("prepare", false, "write the drop-in without reloading or restarting the service")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(errOut, "setup-nvidia takes no positional arguments")
		return 2
	}
	message, err := setupNvidia(*prepare)
	if err != nil {
		fmt.Fprintln(errOut, "setup-nvidia:", err)
		return 1
	}
	fmt.Fprintln(out, message)
	return 0
}

// nvidiaDevicePath matches only the control device and numbered NVIDIA GPUs.
func nvidiaDevicePath(name string) bool {
	if name == "nvidiactl" {
		return true
	}
	minor, ok := strings.CutPrefix(name, "nvidia")
	if !ok || minor == "" {
		return false
	}
	for _, c := range minor {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}
