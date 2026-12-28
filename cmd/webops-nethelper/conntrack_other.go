//go:build !linux

package main

import "fmt"

func runConntrack() error {
	return fmt.Errorf("ctnetlink is only supported on Linux")
}
