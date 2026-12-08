// Copyright 2026 National Technology & Engineering Solutions of Sandia, LLC (NTESS).
// Under the terms of Contract DE-NA0003525 with NTESS, the U.S. Government retains certain
// rights in this software.

package main

import (
	"fmt"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/sandia-minimega/minimega/v2/pkg/minicli"
)

// ccTestCommandPrefixes returns the prefix of each posted command of ns, by
// the first word of the command.
func ccTestCommandPrefixes(ns *Namespace) map[string]string {
	res := map[string]string{}

	for _, cmd := range ns.ccServer.GetCommands() {
		res[cmd.Command[0]] = cmd.Prefix
	}

	return res
}

func TestCheckCCPrefix(t *testing.T) {
	for _, prefix := range []string{"", "foo", "iperf_version_linux", "a b", "7up", "all-vms", "1.5"} {
		if err := checkCCPrefix(prefix); err != nil {
			t.Errorf("checkCCPrefix(%q) = %v, want no error", prefix, err)
		}
	}

	// "cc responses" and "cc delete" read these as a command ID or as all
	// commands, so a prefix with one of these names could not be used.
	for _, prefix := range []string{"all", "0", "12", "-3", "+4"} {
		if err := checkCCPrefix(prefix); err == nil {
			t.Errorf("checkCCPrefix(%q) = nil, want an error", prefix)
		}
	}
}

// Programs read the help for cc to learn what a minimega can do: the Python
// binding looks for these words (has_cc_with_filter, has_cc_command_prefix).
func TestCCHelpShowsCapabilities(t *testing.T) {
	var help string

	for _, h := range ccCLIHandlers {
		if h.SharedPrefix == "cc" || len(h.Patterns) > 0 && h.Patterns[0] == "cc" {
			help = h.HelpLong + "\n" + strings.Join(h.Patterns, "\n")
		}
	}

	for _, want := range []string{"cc with-filter", "prefix="} {
		if !strings.Contains(help, want) {
			t.Errorf("the help for cc does not contain %q", want)
		}
	}
}

// The prefix= option gives one command its prefix. It does not use or change
// the prefix of the namespace, which every connection shares.
func TestCCPrefixOption(t *testing.T) {
	ns, _ := newCCTestNamespace(t, "cc-prefix", false)
	base := ccTestSocket(t)

	a := dialCCTestConn(t, base, ns.Name)
	b := dialCCTestConn(t, base, ns.Name)

	a.run("cc prefix shared")

	a.run("cc exec plain")
	b.run("cc exec prefix=mine exec")
	b.run("cc exec-once prefix=mine exec-once")
	b.run("cc background prefix=bg stdout=out background")
	b.run("cc background-once session=user prefix=bg-once background-once")
	b.run("cc exec prefix= none")
	b.run("cc exec prefix=first prefix=last twice")
	b.run("cc exec argument prefix=ignored")
	b.run(`cc exec "prefix=two words" quoted`)
	b.run("cc with-filter uuid=named exec prefix=with-filter named")
	b.run("ns run cc exec prefix=ns-run ns-run")
	b.run("cc recv prefix=file")

	a.run("cc filter uuid=a")
	a.run("cc exec prefix=filtered filtered")
	a.run("ns run cc exec prefix=filtered-ns-run filtered-ns-run")
	a.run("cc exec after")

	if got := a.run("cc prefix")[0].Response; got != "shared" {
		t.Errorf("cc prefix = %q, want shared", got)
	}

	wantPrefixes := map[string]string{
		"plain":           "shared",
		"exec":            "mine",
		"exec-once":       "mine",
		"background":      "bg",
		"background-once": "bg-once",
		"none":            "",
		"twice":           "last",
		"argument":        "shared",
		"quoted":          "two words",
		"named":           "with-filter",
		"ns-run":          "ns-run",
		"filtered":        "filtered",
		"filtered-ns-run": "filtered-ns-run",
		"after":           "shared",
	}

	got := map[string]string{}
	filters := map[string]string{}

	for _, cmd := range ns.ccServer.GetCommands() {
		if len(cmd.Command) == 0 {
			// cc recv: prefix= is not an option there, it is the file name
			if !reflect.DeepEqual(cmd.FilesRecv, []string{"prefix=file"}) || cmd.Prefix != "shared" {
				t.Errorf("cc recv prefix=file: files %v with prefix %q, want the file prefix=file with prefix shared", cmd.FilesRecv, cmd.Prefix)
			}

			continue
		}

		got[cmd.Command[0]] = cmd.Prefix
		filters[cmd.Command[0]] = ccTestFilterString(cmd.Filter)

		if cmd.Command[0] == "argument" && !reflect.DeepEqual(cmd.Command, []string{"argument", "prefix=ignored"}) {
			t.Errorf("command = %q, want prefix=ignored kept as an argument", cmd.Command)
		}
	}

	if !reflect.DeepEqual(got, wantPrefixes) {
		t.Errorf("prefixes:\n got %v\nwant %v", got, wantPrefixes)
	}

	// the option does not change the filter that a command uses
	for name, want := range map[string]string{
		"exec":            "",
		"named":           "uuid=named",
		"filtered":        "uuid=a",
		"filtered-ns-run": "uuid=a",
	} {
		if filters[name] != want {
			t.Errorf("filter of %v = %q, want %q", name, filters[name], want)
		}
	}

	for _, tt := range []struct {
		command, want string
	}{
		{"cc exec prefix=12 hostname", "invalid prefix `12`: a number names a command ID"},
		{"cc background prefix=all hostname", "invalid prefix `all`: all names every command"},
		{"cc with-filter uuid=a exec-once prefix=7 hostname", "invalid prefix `7`: a number names a command ID"},
		{"cc exec prefix=only", "missing command"},
		{"cc prefix 12", "invalid prefix `12`: a number names a command ID"},
		{"cc prefix all", "invalid prefix `all`: all names every command"},
	} {
		if _, err := b.try(tt.command); err == nil || err.Error() != tt.want {
			t.Errorf("%v: error = %v, want %q", tt.command, err, tt.want)
		}
	}

	if got := a.run("cc prefix")[0].Response; got != "shared" {
		t.Errorf("cc prefix after rejected prefixes = %q, want shared", got)
	}

	if n := len(ns.ccServer.GetCommands()); n != len(wantPrefixes)+1 {
		t.Errorf("%v commands are posted, want %v: a rejected command must not be posted", n, len(wantPrefixes)+1)
	}
}

// Commands are addressed by their prefix for responses and deletion.
func TestCCPrefixOptionAddressesCommands(t *testing.T) {
	ns, _ := newCCTestNamespace(t, "cc-prefix-address", false)
	base := ccTestSocket(t)

	a := dialCCTestConn(t, base, ns.Name)

	a.run("cc exec prefix=one first")
	a.run("cc exec prefix=two second")
	a.run("cc exec prefix=one third")
	a.run("cc exec fourth")

	// the prefix is found; no client has answered its commands, 1 and 3
	if _, err := a.try("cc responses one"); err == nil || !slices.Contains([]string{"no responses for 1", "no responses for 3"}, err.Error()) {
		t.Errorf("cc responses one: error = %v, want no responses for 1 or 3", err)
	}

	for _, command := range []string{"cc responses three", "cc delete command three", "cc delete response three"} {
		if _, err := a.try(command); err == nil || err.Error() != "no such prefix: `three`" {
			t.Errorf("%v: error = %v, want no such prefix: `three`", command, err)
		}
	}

	a.run("cc delete response one")
	a.run("cc delete command one")

	want := map[string]string{"second": "two", "fourth": ""}
	if got := ccTestCommandPrefixes(ns); !reflect.DeepEqual(got, want) {
		t.Errorf("commands after cc delete command one = %v, want %v", got, want)
	}
}

// The host that a command is entered at sends the filter of the connection to
// the other hosts in the command. The prefix= option must stay in the command.
func TestCCOriginKeepsPrefixOption(t *testing.T) {
	ns, _ := newCCTestNamespace(t, "cc-prefix-origin", false)
	ns.Hosts["peer"] = true

	run := func(text string) string {
		t.Helper()

		c, err := minicli.Compile(text)
		if err != nil {
			t.Fatalf("Compile(%q): %v", text, err)
		}

		c.SetNamespace(ns.Name)
		c.SetSession("a")

		out := make(chan minicli.Responses, 1)

		c2, done := ccOrigin(c, out)
		if done {
			t.Fatalf("%v: answered at the origin: %v", text, <-out)
		}

		return c2.Original
	}

	if got, want := run("cc exec prefix=mine hostname"), "cc exec prefix=mine hostname"; got != want {
		t.Errorf("without a filter of the connection: %q, want %q", got, want)
	}

	run("cc filter uuid=abc")

	if got, want := run("cc exec-once prefix=mine hostname"), "cc with-filter uuid=abc exec-once prefix=mine hostname"; got != want {
		t.Errorf("with a filter of the connection: %q, want %q", got, want)
	}
}

// Connections that name a prefix in each command get that prefix, while other
// connections change the prefix of the namespace. Run with -race.
func TestCCPrefixOptionConcurrentConnections(t *testing.T) {
	ns, _ := newCCTestNamespace(t, "cc-prefix-race", false)
	base := ccTestSocket(t)

	const (
		workers  = 6
		commands = 25
	)

	var wg sync.WaitGroup

	for i := 0; i < workers; i++ {
		conn := dialCCTestConn(t, base, ns.Name)

		wg.Add(1)
		go func(i int) {
			defer wg.Done()

			for j := 0; j < commands; j++ {
				// every worker also sets the shared prefix, as a program
				// that does not name a prefix in its commands does
				if _, err := conn.try(fmt.Sprintf("cc prefix shared-%d", i)); err != nil {
					t.Errorf("cc prefix: %v", err)
				}

				if _, err := conn.try(fmt.Sprintf("cc exec prefix=worker-%d worker-%d-%d", i, i, j)); err != nil {
					t.Errorf("cc exec: %v", err)
				}
			}
		}(i)
	}

	wg.Wait()

	cmds := ns.ccServer.GetCommands()
	if len(cmds) != workers*commands {
		t.Fatalf("%v commands are posted, want %v", len(cmds), workers*commands)
	}

	for _, cmd := range cmds {
		// worker-<i>-<j> must have the prefix worker-<i>
		want := cmd.Command[0][:strings.LastIndex(cmd.Command[0], "-")]

		if cmd.Prefix != want {
			t.Errorf("command %v has prefix %q, want %q", cmd.Command[0], cmd.Prefix, want)
		}
	}
}
