//go:build linux

// Command otheym reports what a package installation does.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/ash-ftw/otheym/internal/monitor"
	"github.com/ash-ftw/otheym/internal/policy"
	"github.com/ash-ftw/otheym/internal/report"
)

var version = "dev"

const usage = `Otheym shows what a package installation does on your machine.

Usage:
  sudo otheym run [--policy FILE] [--json FILE] -- npm install <pkg>
  sudo otheym check        Verify kernel support
  otheym report FILE       Print a saved JSON report
  otheym diff OLD NEW      Show what only the second saved install did
  otheym version

Exit codes of run:
  0  the install succeeded and nothing was found
  1  the install command failed
  2  findings were reported
  3  Otheym could not monitor reliably

diff uses the same codes, with 2 for new behaviour.
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(report.ExitUnreliable)
	}
	var code int
	var err error
	switch args := os.Args[2:]; os.Args[1] {
	case "run":
		code, err = run(args)
	case "check":
		code = check()
	case "report":
		err = show(args)
	case "diff":
		code, err = diff(args)
	case "version", "--version":
		fmt.Println("otheym", version)
	case "help", "-h", "--help":
		fmt.Print(usage)
	default:
		err = fmt.Errorf("unknown command %q; see otheym help", os.Args[1])
	}
	if errors.Is(err, flag.ErrHelp) {
		fmt.Print(usage)
		return
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "otheym:", err)
		code = report.ExitUnreliable
	}
	os.Exit(code)
}

func run(args []string) (int, error) {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	policyFile := fs.String("policy", "", "")
	jsonFile := fs.String("json", "", "")
	block := fs.Bool("block", false, "")
	if err := fs.Parse(args); err != nil {
		return 0, err
	}
	if *block {
		return 0, errors.New("--block is not available in this version, so the install was not run")
	}
	if fs.NArg() == 0 {
		return 0, errors.New("no command given; try: sudo otheym run -- npm install <pkg>")
	}

	u, err := monitor.InvokingUser()
	if err != nil {
		return 0, err
	}
	pol := policy.Default()
	if *policyFile != "" {
		data, err := u.ReadFile(*policyFile, policy.MaxFileSize)
		if err != nil {
			return 0, err
		}
		if pol, err = policy.Parse(data); err != nil {
			return 0, fmt.Errorf("%s: %w", *policyFile, err)
		}
	}
	if *jsonFile != "" {
		if err := u.CheckWritable(*jsonFile); err != nil {
			return 0, err
		}
	}
	for _, c := range monitor.Requirements() {
		if !c.OK {
			return 0, fmt.Errorf("this system is not supported: %s: %s", c.Name, c.Detail)
		}
	}

	rep, err := monitor.Run(context.Background(), monitor.Options{
		Version: version, Command: fs.Args(), Policy: pol, User: u,
	})
	if err != nil {
		return 0, err
	}
	rep.Print(os.Stderr)
	if *jsonFile != "" {
		data, err := rep.JSON()
		if err == nil {
			err = u.WriteFile(*jsonFile, data)
		}
		if err != nil {
			return 0, fmt.Errorf("cannot write the JSON report: %w", err)
		}
		fmt.Fprintf(os.Stderr, "\nFull report: %q\n", *jsonFile)
	}
	return rep.ExitCode(), nil
}

func check() int {
	code := report.ExitOK
	for _, c := range monitor.Check() {
		mark := "ok  "
		if !c.OK {
			mark = "FAIL"
			if c.Optional {
				mark = "note"
			} else {
				code = report.ExitUnreliable
			}
		}
		fmt.Printf("%s  %s: %s\n", mark, c.Name, c.Detail)
	}
	return code
}

func show(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: otheym report FILE")
	}
	rep, err := load(args[0])
	if err != nil {
		return err
	}
	rep.Print(os.Stdout)
	return nil
}

func diff(args []string) (int, error) {
	if len(args) != 2 {
		return 0, errors.New("usage: otheym diff OLD NEW")
	}
	old, err := load(args[0])
	if err != nil {
		return 0, err
	}
	new, err := load(args[1])
	if err != nil {
		return 0, err
	}
	d := report.Compare(old, new)
	d.Print(os.Stdout)
	return d.ExitCode(), nil
}

func load(name string) (*report.Report, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	rep, err := report.Load(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return rep, nil
}
