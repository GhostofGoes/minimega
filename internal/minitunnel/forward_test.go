// Copyright 2026 National Technology & Engineering Solutions of Sandia, LLC (NTESS).
// Under the terms of Contract DE-NA0003525 with NTESS, the U.S. Government retains certain
// rights in this software.

package minitunnel_test

import (
	"encoding/gob"
	"fmt"
	"net"
	"sync"
	"testing"
	"time"

	. "github.com/sandia-minimega/minimega/v2/internal/minitunnel"
	"github.com/sandia-minimega/minimega/v2/internal/polltest"
)

// Closing forwards while other forwards register and clients connect must not
// race on the forward table or a forward's connections.
func TestCloseForwardConcurrent(t *testing.T) {
	g, h := pipe(t)
	goListenAndServe(g)

	tun, err := Dial(h)
	if err != nil {
		t.Fatal(err)
	}

	const n = 20
	ports := make([]int, n)
	for i := range ports {
		ports[i] = freePort(t)
	}

	// forward 1 is the one we close while the rest register
	if err := tun.Forward(ports[0], "127.0.0.1", 1); err != nil {
		t.Fatal(err)
	}
	polltest.Until(t, "the first forward", func() bool { return len(tun.ListForwards()) >= 1 })

	var wg sync.WaitGroup
	wg.Add(3)
	go func() { // register more forwards
		defer wg.Done()
		for _, p := range ports[1:] {
			tun.Forward(p, "127.0.0.1", 1)
		}
	}()
	go func() { // connect clients to forward 1
		defer wg.Done()
		for i := 0; i < 50; i++ {
			if c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", ports[0])); err == nil {
				c.Close()
			}
		}
	}()
	go func() { // close forwards, ids start at 1
		defer wg.Done()
		for id := 1; id <= n; id++ {
			tun.CloseForward(id)
		}
	}()
	wg.Wait()
}

// Bug: a remote end that took no data, such as a paused VM, blocked the list
// and the close of the forwards.
func TestForwardsWithStalledRemote(t *testing.T) {
	g, h := pipe(t)

	// the remote end answers the handshake and then reads nothing
	go func() {
		var m wireMessage
		if err := gob.NewDecoder(g).Decode(&m); err != nil {
			return
		}
		gob.NewEncoder(g).Encode(&wireMessage{Type: HANDSHAKE, Ack: true})
	}()

	tun, err := Dial(h)
	if err != nil {
		t.Fatal(err)
	}

	src := freePort(t)
	if err := tun.Forward(src, "127.0.0.1", 1); err != nil {
		t.Fatal(err)
	}
	for len(tun.ListForwards()) < 1 {
		time.Sleep(time.Millisecond)
	}

	// the request for this connection waits for the remote end
	c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", src))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	time.Sleep(100 * time.Millisecond)

	done := make(chan error, 1)
	go func() {
		if n := len(tun.ListForwards()); n != 1 {
			done <- fmt.Errorf("%d forwards, want 1", n)
			return
		}
		done <- tun.CloseForward(1)
	}()

	select {
	case err := <-done:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the list or the close of the forwards waits for the remote end")
	}
}

// Bug: a forward was not in the list yet when Forward returned.
func TestForwardIsListedAtOnce(t *testing.T) {
	g, h := pipe(t)
	goListenAndServe(g)

	tun, err := Dial(h)
	if err != nil {
		t.Fatal(err)
	}

	for want := 1; want <= 20; want++ {
		if err := tun.Forward(freePort(t), "127.0.0.1", 1); err != nil {
			t.Fatal(err)
		}
		if got := len(tun.ListForwards()); got != want {
			t.Fatalf("%d forwards in the list after %d calls of Forward", got, want)
		}
	}
}
