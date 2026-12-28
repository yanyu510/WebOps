//go:build !linux

package main

import "fmt"

func runSocketsInspect() error {
	return fmt.Errorf("socket inspection is only supported on Linux")
}

func runPathDiag() error {
	return fmt.Errorf("path diagnostics are only supported on Linux")
}
