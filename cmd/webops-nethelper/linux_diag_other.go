//go:build !linux && !darwin

package main

import "fmt"

func runSocketsInspect() error {
	return fmt.Errorf("socket inspection is only supported on Linux and macOS")
}

func runPathDiag() error {
	return fmt.Errorf("path diagnostics are only supported on Linux and macOS")
}
