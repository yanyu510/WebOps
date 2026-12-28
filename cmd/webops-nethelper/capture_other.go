//go:build !linux

package main

import "fmt"

func runCapture(args []string) error {
	return fmt.Errorf("AF_PACKET raw capture is only supported on Linux")
}
