// Copyright 2015-2023 National Technology & Engineering Solutions of Sandia, LLC (NTESS).
// Under the terms of Contract DE-NA0003525 with NTESS, the U.S. Government retains certain
// rights in this software.

package main

import (
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"

	"github.com/sandia-minimega/minimega/v2/pkg/minicli"
	log "github.com/sandia-minimega/minimega/v2/pkg/minilog"
)

func TestHasCommand(t *testing.T) {
	// Make some dummy commands with nested subcommands
	strs := []string{"foo", "bar", "baz"}
	cmds := []*minicli.Command{}
	for i, str := range strs {
		var sub *minicli.Command
		if i != 0 {
			sub = cmds[i-1]
		}

		cmds = append(cmds, &minicli.Command{Original: str, Subcommand: sub})
	}

	for i := range cmds {
		// Test where we know should have command
		for j := len(cmds) - 1; j >= i; j-- {
			if !hasCommand(cmds[j], strs[i]) {
				t.Errorf("expected cmd %d to have `%v`", j, strs[i])
			}
		}

		// Test where we know we should *not* have command
		for j := 0; j < i; j++ {
			if hasCommand(cmds[j], strs[i]) {
				t.Errorf("expected cmd %d not to have `%v`", j, strs[i])
			}
		}
	}
}

func testMesh(size int, pairwise bool, t *testing.T) {
	var vals []string
	for i := 0; i < size; i++ {
		vals = append(vals, strconv.Itoa(i))
	}

	res := mesh(vals, pairwise)
	if len(res) != len(vals) {
		t.Errorf("expected slice for each val, got %v", len(res))
	}

	want := len(vals) - 1
	if !pairwise {
		// should be ceil(log2(vals))
		want = int(math.Ceil(math.Log2(float64(len(vals)))))
	}

	for k, vals2 := range res {
		if len(vals2) != want {
			t.Errorf("expected %v values in slice for %v, got %v", want, k, len(vals2))
		}

		for _, v := range vals2 {
			if k == v {
				t.Errorf("contains self-loop: %v -> %v", k, v)
			}
		}
	}
}

func TestMesh2(t *testing.T)  { testMesh(2, false, t) }
func TestMesh3(t *testing.T)  { testMesh(3, false, t) }
func TestMesh4(t *testing.T)  { testMesh(4, false, t) }
func TestMesh5(t *testing.T)  { testMesh(5, false, t) }
func TestMesh6(t *testing.T)  { testMesh(6, false, t) }
func TestMesh7(t *testing.T)  { testMesh(7, false, t) }
func TestMesh8(t *testing.T)  { testMesh(8, false, t) }
func TestMesh9(t *testing.T)  { testMesh(9, false, t) }
func TestMesh20(t *testing.T) { testMesh(20, false, t) }
func TestMesh50(t *testing.T) { testMesh(50, false, t) }

func TestMeshPairwise2(t *testing.T)  { testMesh(2, true, t) }
func TestMeshPairwise3(t *testing.T)  { testMesh(3, true, t) }
func TestMeshPairwise4(t *testing.T)  { testMesh(4, true, t) }
func TestMeshPairwise5(t *testing.T)  { testMesh(5, true, t) }
func TestMeshPairwise6(t *testing.T)  { testMesh(6, true, t) }
func TestMeshPairwise7(t *testing.T)  { testMesh(7, true, t) }
func TestMeshPairwise8(t *testing.T)  { testMesh(8, true, t) }
func TestMeshPairwise9(t *testing.T)  { testMesh(9, true, t) }
func TestMeshPairwise20(t *testing.T) { testMesh(20, true, t) }
func TestMeshPairwise50(t *testing.T) { testMesh(50, true, t) }

func TestWget(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/truncated":
			w.Header().Set("Content-Length", "100")
			w.Write([]byte("partial"))
		case r.URL.Path == "/ok":
			w.Write([]byte("data"))
		default:
			http.Error(w, "<html>nope</html>", http.StatusNotFound)
		}
	}))
	defer srv.Close()

	dir := t.TempDir()

	dst := filepath.Join(dir, "sub", "ok")
	if err := wget(srv.URL+"/ok", dst); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(dst); string(b) != "data" {
		t.Errorf("got %q", b)
	}

	dst = filepath.Join(dir, "missing")
	if err := wget(srv.URL+"/missing", dst); err == nil {
		t.Error("expected error for 404")
	}

	dst2 := filepath.Join(dir, "trunc")
	if err := wget(srv.URL+"/truncated", dst2); err == nil {
		t.Error("expected error for truncated body")
	}

	// nothing but the good file may remain
	for _, p := range []string{dst, dst2} {
		if _, err := os.Stat(p); err == nil {
			t.Errorf("%v left behind", p)
		}
	}
	if m, _ := filepath.Glob(filepath.Join(dir, ".wget-*")); len(m) != 0 {
		t.Errorf("temp files left: %v", m)
	}
}

// wget must create downloads with the same permissions os.Create would
// (0666 filtered by the umask), not CreateTemp's 0600.
func TestWgetHonorsUmask(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("data"))
	}))
	defer srv.Close()

	old := syscall.Umask(0027)
	defer syscall.Umask(old)

	dst := filepath.Join(t.TempDir(), "file")
	if err := wget(srv.URL, dst); err != nil {
		t.Fatal(err)
	}

	fi, err := os.Stat(dst)
	if err != nil {
		t.Fatal(err)
	}
	if got := fi.Mode().Perm(); got != 0640 {
		t.Errorf("mode = %v, want 0640", got)
	}
}

// saveFileErrors calls saveFile and returns the errors that it logs.
func saveFileErrors(t *testing.T, path, data string) string {
	t.Helper()

	var logs syncBuffer
	log.AddLogger("save-file-test", &logs, log.ERROR, false)
	defer log.DelLogger("save-file-test")

	saveFile(path, data)

	return logs.String()
}

// checkOnlyFile fails when dir has another entry than the file name with the
// text want, such as a temporary file.
func checkOnlyFile(t *testing.T, dir, name, want string) {
	t.Helper()

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != name {
		t.Errorf("entries = %v, want only %v", entries, name)
	}

	if b, err := os.ReadFile(filepath.Join(dir, name)); err != nil || string(b) != want {
		t.Errorf("%v has %d bytes, error %v; want %q", name, len(b), err, want)
	}
}

func TestSaveFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state")

	for _, text := range []string{"longer", "new"} {
		if got := saveFileErrors(t, path, text); got != "" {
			t.Errorf("log = %q, want nothing", got)
		}
		checkOnlyFile(t, dir, "state", text)

		// the next write must keep this mode
		if err := os.Chmod(path, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	if fi, err := os.Stat(path); err != nil {
		t.Error(err)
	} else if fi.Mode() != 0o600 {
		t.Errorf("mode = %v, want the mode of the old file", fi.Mode())
	}

	// VMs and commands write the same file at the same time
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			saveFile(path, "same")
		}()
	}
	wg.Wait()
	checkOnlyFile(t, dir, "state", "same")
}

// TestSaveFileFails checks that a write that fails does not end minimega, which
// ends all of its VMs too.
func TestSaveFileFails(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gone", "state")
	if got := saveFileErrors(t, path, "new"); !strings.Contains(got, "write "+path+" failed: ") {
		t.Errorf("log = %q, want the failed write of %v", got, path)
	}

	// VMs write their state when they stop
	vm := &BaseVM{State: VM_RUNNING, instancePath: filepath.Dir(path)}
	vm.setState(VM_QUIT)
	if vm.State != VM_QUIT {
		t.Errorf("state = %v, want %v", vm.State, VM_QUIT)
	}
}

// TestSaveFileFullDisk fills a real file system; it needs root to mount.
func TestSaveFileFullDisk(t *testing.T) {
	const size = 1 << 20

	dir := t.TempDir()
	if err := syscall.Mount("tmpfs", dir, "tmpfs", 0, "size="+strconv.Itoa(size)); err != nil {
		t.Skipf("mount tmpfs: %v", err)
	}
	t.Cleanup(func() { syscall.Unmount(dir, 0) })

	path := filepath.Join(dir, "state")
	if err := os.WriteFile(path, []byte("old"), 0o664); err != nil {
		t.Fatal(err)
	}

	if got := saveFileErrors(t, path, strings.Repeat("x", 2*size)); !strings.Contains(got, "no space left on device") {
		t.Errorf("log = %q, want a full disk", got)
	}
	checkOnlyFile(t, dir, "state", "old")
}
