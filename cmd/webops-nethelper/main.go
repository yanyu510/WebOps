package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
)

const helperVersion = "1.0.0"

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: webops-nethelper <version|capture|conntrack|http|tls|dns|sip|sipsrv|protosrv|raw|scan|echo|sockets|path|bwsrv|bwcli> [args...]")
		os.Exit(2)
	}
	sub := os.Args[1]
	args := os.Args[2:]

	var err error
	switch sub {
	case "version":
		fmt.Printf("webops-nethelper %s\n", helperVersion)
		return
	case "capture":
		err = runCapture(args)
	case "conntrack":
		err = runConntrack()
	case "http":
		err = runHTTPProbe()
	case "tls":
		err = runTLSInspect()
	case "dns":
		err = runDNSProbe()
	case "sip":
		err = runSIPProbe()
	case "sipsrv":
		err = runSIPServer()
	case "protosrv":
		err = runProtoServer()
	case "raw":
		err = runRawProbe()
	case "scan":
		err = runPortScan()
	case "echo":
		err = runEchoListener(args)
	case "sockets":
		err = runSocketsInspect()
	case "path":
		err = runPathDiag()
	case "bwsrv":
		err = runBWSink(args)
	case "bwcli":
		err = runBWClient(args)
	default:
		err = fmt.Errorf("unknown subcommand: %s", sub)
	}

	if err != nil {
		fmt.Fprintln(os.Stderr, err.Error())
		os.Exit(1)
	}
}

func readStdinJSON(dst any) error {
	raw, err := io.ReadAll(io.LimitReader(os.Stdin, 4*1024*1024))
	if err != nil {
		return fmt.Errorf("read stdin: %w", err)
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		return fmt.Errorf("decode config json: %w", err)
	}
	return nil
}

func writeJSON(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetEscapeHTML(false)
	return enc.Encode(v)
}

func round2(v float64) float64 {
	if v < 0 {
		return 0
	}
	return float64(int64(v*100+0.5)) / 100
}
