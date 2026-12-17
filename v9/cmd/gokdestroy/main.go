// Command gokdestroy removes Kerberos credential caches.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/signal"
	"syscall"

	"github.com/otuschhoff/gokrb5/v9/cmd/internal/krbcli"
	"github.com/otuschhoff/gokrb5/v9/credentials"
)

const usageLine = "usage: gokdestroy [-A] [-q] [-c cache_name]"

type destroyOptions struct {
	all       bool
	quiet     bool
	cacheName string
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := runContext(ctx, os.Args[1:], os.Stderr)
	stop()
	os.Exit(code)
}

func run(args []string, stderr io.Writer) int {
	return runContext(context.Background(), args, stderr)
}

func runContext(ctx context.Context, args []string, stderr io.Writer) int {
	opts, err := parseArgs(args, stderr)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		if _, werr := fmt.Fprintf(stderr, "gokdestroy: %v\n", err); werr != nil {
			return 1
		}
		return 1
	}
	name := opts.cacheName
	// -A also resolves the default FILE cache; parseArgs rejects -A with -c.
	if name == "" {
		cfg, lerr := krbcli.LoadConfig()
		if lerr != nil {
			return fail(stderr, lerr, opts.quiet)
		}
		name, err = credentials.DefaultCCacheName(cfg)
		if err != nil {
			return fail(stderr, err, opts.quiet)
		}
	}
	if err := credentials.DestroyCCacheContext(ctx, name); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fail(stderr, err, opts.quiet)
	}
	return 0
}

func parseArgs(args []string, stderr io.Writer) (destroyOptions, error) {
	var opts destroyOptions
	fs := flag.NewFlagSet("gokdestroy", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { _, _ = fmt.Fprintln(stderr, usageLine) }
	fs.BoolVar(&opts.all, "A", false, "destroy all caches")
	fs.BoolVar(&opts.quiet, "q", false, "quiet")
	fs.StringVar(&opts.cacheName, "c", "", "credential cache name")
	if err := fs.Parse(args); err != nil {
		return opts, fmt.Errorf("parse options: %w", err)
	}
	if fs.NArg() != 0 {
		return opts, errors.New("unexpected argument")
	}
	if opts.all && opts.cacheName != "" {
		return opts, errors.New("-A and -c are mutually exclusive")
	}
	return opts, nil
}

func fail(stderr io.Writer, err error, quiet bool) int {
	if !quiet {
		_, _ = fmt.Fprintf(stderr, "gokdestroy: %s while destroying cache\n", krbcli.ErrorText(err))
	}
	return 1
}
