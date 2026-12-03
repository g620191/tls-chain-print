package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"
)

const defaultTimeout = 10 * time.Second

type options struct {
	target  string
	asJSON  bool
	timeout time.Duration
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	opts, err := parseOptions(args, stderr)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		fmt.Fprintf(stderr, "chain: %v\n", err)
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), opts.timeout)
	defer cancel()
	certs, err := FetchChain(ctx, opts.target, opts.timeout)
	if err != nil {
		fmt.Fprintf(stderr, "chain: %v\n", err)
		return 1
	}
	links := Summarize(certs, time.Now())
	if opts.asJSON {
		data, err := json.MarshalIndent(links, "", "  ")
		if err != nil {
			fmt.Fprintf(stderr, "chain: encode json: %v\n", err)
			return 1
		}
		fmt.Fprintln(stdout, string(data))
		return 0
	}
	fmt.Fprint(stdout, FormatText(links, time.Now()))
	return 0
}

func parseOptions(args []string, stderr io.Writer) (options, error) {
	var opts options
	fs := flag.NewFlagSet("chain", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprintln(stderr, "usage: chain [flags] host[:port]")
		fmt.Fprintln(stderr, "flags:")
		fs.PrintDefaults()
	}
	fs.BoolVar(&opts.asJSON, "json", false, "emit a JSON array")
	fs.DurationVar(&opts.timeout, "timeout", defaultTimeout, "dial and handshake deadline")
	if err := fs.Parse(args); err != nil {
		return options{}, err
	}
	if fs.NArg() != 1 {
		fs.Usage()
		return options{}, fmt.Errorf("exactly one target is required")
	}
	opts.target = fs.Arg(0)
	if opts.timeout <= 0 {
		return options{}, fmt.Errorf("timeout must be positive")
	}
	return opts, nil
}
