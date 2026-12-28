//go:build !linux && !darwin

package main

import "fmt"

func runCapture(args []string) error {
	return fmt.Errorf("raw packet capture is only supported on Linux and macOS")
}
