// author : devin_ai

package main

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/dayao307/probe/ctl/rulecomp"
)

func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == compileWorker {
		main()
		return
	}
	os.Exit(m.Run())
}

func cliFixtureFile(t *testing.T, path string, contents []byte, mode os.FileMode) string {
	t.Helper()
	if err := os.WriteFile(path, contents, mode); err != nil {
		t.Fatal(err)
	}
	return path
}

func cliPackage(t *testing.T, kind, version, payload string) (string, []string) {
	t.Helper()
	dir := t.TempDir()
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	arch := "any"
	if kind == "program" {
		arch = runtime.GOARCH
	}
	raw := []byte(fmt.Sprintf(`{"schema":1,"kind":%q,"version":%q,"arch":%q,"size":%d,"sha256":"%x"}`,
		kind, version, arch, len(payload), sha256.Sum256([]byte(payload))))
	pub := cliFixtureFile(t, filepath.Join(dir, "key"), key.Public().(ed25519.PublicKey), 0600)
	return pub, []string{
		"upgrade", kind,
		cliFixtureFile(t, filepath.Join(dir, "manifest"), raw, 0600),
		cliFixtureFile(t, filepath.Join(dir, "signature"), ed25519.Sign(key, raw), 0600),
		cliFixtureFile(t, filepath.Join(dir, "payload"), []byte(payload), 0600),
	}
}

func ruleSocket(t *testing.T, expected []string) (string, <-chan error) {
	t.Helper()
	socket := filepath.Join(t.TempDir(), "m.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	result := make(chan error, 1)
	go func() {
		for _, pattern := range expected {
			conn, err := listener.AcceptUnix()
			if err == nil {
				err = receiveRuleImage(conn, pattern)
				_ = conn.Close()
			}
			if err != nil {
				result <- err
				return
			}
		}
		result <- nil
	}()
	return socket, result
}

func receiveRuleImage(conn *net.UnixConn, pattern string) error {
	if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		return err
	}
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		return err
	}
	raw, ok := strings.CutPrefix(line, "library activate rules ")
	var path string
	if !ok || json.Unmarshal([]byte(raw), &path) != nil || !filepath.IsAbs(path) {
		return fmt.Errorf("bad library activation request %q", line)
	}
	image, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err := rulecomp.Verify(image); err != nil {
		return err
	}
	matches, n, err := rulecomp.Scan(image, rulecomp.BufferPayload, []byte(pattern), 1)
	if err != nil || n != 1 || matches[0].ID != 42 {
		return fmt.Errorf("unexpected compiled match %v, total %d, error %v", matches, n, err)
	}
	_, err = io.WriteString(conn, "{\"ok\":true}\n")
	return err
}

func TestRuleUpgradeCLI(t *testing.T) {
	socket, result := ruleSocket(t, []string{"alpha", "beta", "alpha", "alpha"})
	root := filepath.Join(t.TempDir(), "state")
	var logs strings.Builder
	log := slog.New(slog.NewJSONHandler(&logs, nil))
	for _, tc := range []struct{ version, text string }{
		{"v1", "alpha"}, {"bad", "empty"}, {"v2", "beta"},
	} {
		payload := fmt.Sprintf(`alert tcp any any -> any any (content:%q; sid:42;)`, tc.text) + "\n"
		if tc.version == "bad" {
			payload = "# no compileable rules\n"
		}
		key, args := cliPackage(t, "rules", tc.version, payload)
		flags := []string{"-upgrade-root", root, "-library-socket", socket, "-upgrade-key", key, "-timeout", "5s"}
		err := run(context.Background(), append(flags, args...), "invalid DSN", log)
		if tc.version == "bad" {
			if err == nil || !strings.Contains(err.Error(), "rule compiler") {
				t.Fatalf("invalid rule package should fail compilation, got %v", err)
			}
		} else if err != nil {
			t.Fatalf("upgrade %s: %v", tc.version, err)
		}
	}
	for _, action := range []string{"upgrade-rollback", "upgrade-reconcile", "upgrade-show"} {
		flags := []string{"-upgrade-root", root, "-library-socket", socket, "-timeout", "5s", action, "rules"}
		if err := run(context.Background(), flags, "invalid DSN", log); err != nil {
			t.Fatal(err)
		}
	}
	if !strings.Contains(logs.String(), `"current":{"version":"v1","slot":"A"`) ||
		!strings.Contains(logs.String(), `"operation":"rollback","version":"v1","result":"confirmed"`) {
		t.Fatalf("unreported rollback: %s", &logs)
	}
	select {
	case err := <-result:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("missing activation calls")
	}
}

func TestProgramUpgradeCLI(t *testing.T) {
	dir := t.TempDir()
	hook := cliFixtureFile(t, filepath.Join(dir, "hook"), []byte("#!/bin/sh\n[ -z \"$1\" ] || { [ -x \"$1\" ] && [ \"$(cat \"$1\")\" = healthy ]; }\n"), 0700)
	root := filepath.Join(dir, "state")
	var logs strings.Builder
	log := slog.New(slog.NewJSONHandler(&logs, nil))
	for _, tc := range []struct{ version, payload string }{{"v1", "healthy"}, {"v2", "unhealthy"}} {
		key, args := cliPackage(t, "program", tc.version, tc.payload)
		flags := []string{"-upgrade-root", root, "-program-hook", hook, "-upgrade-key", key}
		err := run(context.Background(), append(flags, args...), "invalid DSN", log)
		if tc.version == "v1" && err != nil || tc.version == "v2" && (err == nil || !strings.Contains(err.Error(), "restored")) {
			t.Fatalf("program upgrade %s: %v", tc.version, err)
		}
	}
	args := []string{"-upgrade-root", root, "upgrade-show", "program"}
	if err := run(context.Background(), args, "invalid DSN", log); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(logs.String(), `"operation":"upgrade","version":"v2","result":"restored"`) {
		t.Fatalf("unreported automatic rollback: %s", &logs)
	}
}

func TestUpgradeArgsAndWorkerValidation(t *testing.T) {
	for _, args := range [][]string{
		{"upgrade-show"},
		{"-upgrade-root", "/state", "upgrade-show", "unknown"},
		{"-upgrade-root", "state", "upgrade-show", "rules"},
		{"-upgrade-root", "/state", "upgrade-rollback", "program"},
		{"-upgrade-root", "/state", "-socket", "/run/probe.sock", "upgrade-rollback", "rules"},
		{"-upgrade-root", "/state", "-library-socket", "/run/library.sock", "upgrade", "intel", "m", "s", "p"},
	} {
		if _, err := parse(args, io.Discard); err == nil {
			t.Fatalf("accepted invalid args %v", args)
		}
	}
	if cmd, err := parse([]string{"-timeout", "10s", "-upgrade-root", "/state", "upgrade-show", "rules"}, io.Discard); err != nil || cmd.timeout != 10*time.Second {
		t.Fatalf("explicit timeout not preserved: %+v, err = %v", cmd, err)
	}
	if err := compileRules(nil); err == nil {
		t.Fatal("worker accepted empty args")
	}
	dir := t.TempDir()
	output := filepath.Join(dir, "image")
	source := cliFixtureFile(t, filepath.Join(dir, "rule"), []byte(`alert tcp any any -> any any (content:"ok";sid:42;)`+"\n"), 0600)
	if err := compileRules([]string{source, output}); err != nil {
		t.Fatal(err)
	}
	if err := compileRules([]string{source, output}); !errors.Is(err, os.ErrExist) {
		t.Fatalf("worker overwrote an existing output: %v", err)
	}
}
