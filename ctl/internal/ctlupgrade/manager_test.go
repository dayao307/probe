// author : devin_ai

package ctlupgrade

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func writeFile(t *testing.T, path string, data []byte) string {
	t.Helper()
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func packageFixture(t *testing.T, kind Kind, version, content string, alter func(*manifest)) (string, Sources) {
	t.Helper()
	dir := t.TempDir()
	private := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	key := writeFile(t, filepath.Join(dir, "key"), private.Public().(ed25519.PublicKey))
	m := manifest{Schema: 1, Kind: kind, Version: version, Arch: "any",
		Size: int64(len(content)), SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(content)))}
	if kind == Program {
		m.Arch = runtime.GOARCH
	}
	if alter != nil {
		alter(&m)
	}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return key, Sources{
		Manifest:  writeFile(t, filepath.Join(dir, "manifest"), raw),
		Signature: writeFile(t, filepath.Join(dir, "signature"), ed25519.Sign(private, raw)),
		Payload:   writeFile(t, filepath.Join(dir, "payload"), []byte(content)),
	}
}

func deadline(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func TestVersionSwitching(t *testing.T) {
	ctx := deadline(t)
	root := filepath.Join(t.TempDir(), "state")
	var active string
	m := Manager{Root: root, Kind: Feature, Activate: func(_ context.Context, k Kind, path string) error {
		if k != Feature {
			t.Fatalf("kind = %s", k)
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		atPointer, err := os.ReadFile(filepath.Join(root, string(k), "current", artifact))
		if err != nil || string(atPointer) != string(b) {
			t.Fatalf("activation pointer = %q, error = %v", atPointer, err)
		}
		if string(b) == "v3" {
			return errors.New("reject candidate")
		}
		active = string(b)
		return nil
	}}
	if _, err := m.Rollback(ctx); err == nil {
		t.Fatal("initial rollback succeeded")
	}
	for i, v := range []string{"v1", "v2", "v3"} {
		key, src := packageFixture(t, Feature, v, v, nil)
		m.KeyPath = key
		state, err := m.Upgrade(ctx, src)
		if i == 2 {
			if err == nil || state.Pending != nil || state.Current.Version != "v2" || state.Previous.Version != "v1" ||
				active != "v2" || state.History[len(state.History)-1].Result != "restored" {
				t.Fatalf("failed upgrade state = %+v, active = %q, err = %v", state, active, err)
			}
		} else if err != nil || state.Current.Version != v || state.Current.Slot != []string{"A", "B"}[i] ||
			state.Pending != nil || active != v {
			t.Fatalf("upgrade state = %+v, active = %q, err = %v", state, active, err)
		}
	}
	state, err := m.Rollback(ctx)
	if err != nil || state.Current.Version != "v1" || state.Previous.Version != "v2" || active != "v1" {
		t.Fatalf("rollback state = %+v, active = %q, err = %v", state, active, err)
	}
	state, err = (Manager{Root: root, Kind: Feature}).Show(ctx)
	if err != nil || state.Current.Version != "v1" || len(state.History) != 8 {
		t.Fatalf("persisted state = %+v, err = %v", state, err)
	}
	other, err := (Manager{Root: root, Kind: Intel}).Show(ctx)
	if err != nil || other.Current != nil || len(other.History) != 0 {
		t.Fatalf("other component state = %+v, err = %v", other, err)
	}
}

func TestFailureRequiresReconcile(t *testing.T) {
	ctx := deadline(t)
	attempts := 0
	m := Manager{Root: filepath.Join(t.TempDir(), "state"), Kind: Intel,
		Activate: func(_ context.Context, _ Kind, path string) error {
			attempts++
			if attempts == 1 && path != "" || attempts == 2 && path == "" {
				return errors.New("no acknowledgement")
			}
			if path != "" {
				t.Fatalf("reconcile must restore empty baseline, got %s", path)
			}
			return nil
		},
	}
	key, src := packageFixture(t, Intel, "v1", "intelligence snapshot", nil)
	m.KeyPath = key
	state, err := m.Upgrade(ctx, src)
	if err == nil || state.Pending == nil || state.Current != nil || attempts != 2 {
		t.Fatalf("state = %+v, attempts = %d, err = %v", state, attempts, err)
	}
	if _, err := m.Upgrade(ctx, src); err == nil || !strings.Contains(err.Error(), "unfinished") {
		t.Fatalf("next upgrade should refuse pending transition, got %v", err)
	}
	state, err = m.Reconcile(ctx)
	if err != nil || state.Pending != nil || state.Current != nil || attempts != 3 {
		t.Fatalf("reconcile state = %+v, attempts = %d, err = %v", state, attempts, err)
	}
	if _, err := os.Lstat(filepath.Join(m.Root, string(Intel), "current")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("baseline pointer should be absent: %v", err)
	}
}

func TestPackageVerification(t *testing.T) {
	for _, test := range []struct {
		name  string
		alter func(*manifest)
		file  string
		want  string
	}{
		{"wrong-signature", nil, "signature", "signature"},
		{"wrong-key", nil, "key", "key length"},
		{"wrong-payload", nil, "payload", "SHA-256 mismatch"},
		{"unsafe-version", func(m *manifest) { m.Version = "../other" }, "", "metadata"},
		{"wrong-component", func(m *manifest) { m.Kind = Intel }, "", "metadata"},
		{"wrong-architecture", func(m *manifest) { m.Arch = "other" }, "", "architecture"},
		{"oversize", func(m *manifest) { m.Size = maxPayload + 1 }, "", "metadata"},
		{"bad-digest", func(m *manifest) { m.SHA256 = "zz" }, "", "SHA-256"},
	} {
		t.Run(test.name, func(t *testing.T) {
			key, src := packageFixture(t, Program, "v1", "signed program", test.alter)
			if test.file != "" {
				path := map[string]string{"signature": src.Signature, "payload": src.Payload, "key": key}[test.file]
				writeFile(t, path, []byte("corrupt"))
			}
			m := Manager{Root: filepath.Join(t.TempDir(), "state"), Kind: Program, KeyPath: key,
				Activate: func(context.Context, Kind, string) error {
					t.Fatal("invalid package reached activation")
					return nil
				}}
			state, err := m.Upgrade(deadline(t), src)
			if err == nil || !strings.Contains(err.Error(), test.want) || state.Current != nil || state.Pending != nil {
				t.Fatalf("state = %+v, err = %v, want %q", state, err, test.want)
			}
		})
	}
}

func TestIntelManifestSize(t *testing.T) {
	for _, tc := range []struct {
		name string
		size int64
		ok   bool
	}{
		{"above-default-cap", 512 << 20, true},
		{"at-ioc-cap", 1 << 30, true},
		{"above-ioc-cap", (1 << 30) + 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key, src := packageFixture(t, Intel, "v1", "fixture", func(m *manifest) { m.Size = tc.size })
			got, err := verifyManifest(deadline(t), Intel, key, src)
			if tc.ok {
				if err != nil || got.Size != tc.size {
					t.Fatalf("manifest size = %d, err = %v, want %d", got.Size, err, tc.size)
				}
			} else if err == nil || !strings.Contains(err.Error(), "metadata") {
				t.Fatalf("oversize manifest error = %v", err)
			}
		})
	}
}

func TestHTTPSPackage(t *testing.T) {
	key, src := packageFixture(t, Intel, "v1", "pioc fixture", nil)
	files := map[string]string{"/manifest": src.Manifest, "/signature": src.Signature, "/payload": src.Payload}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "/payload", http.StatusFound)
			return
		}
		http.ServeFile(w, r, files[r.URL.Path])
	}))
	defer server.Close()
	oldClient := httpsClient
	httpsClient = server.Client()
	httpsClient.CheckRedirect = oldClient.CheckRedirect
	defer func() { httpsClient = oldClient }()
	ctx := deadline(t)
	m := Manager{Root: filepath.Join(t.TempDir(), "state"), Kind: Intel, KeyPath: key,
		Activate: func(_ context.Context, _ Kind, path string) error {
			got, err := os.ReadFile(path)
			if err != nil || string(got) != "pioc fixture" {
				return fmt.Errorf("unexpected artifact %q, err = %v", got, err)
			}
			return nil
		}}
	online := Sources{server.URL + "/manifest", server.URL + "/signature", server.URL + "/redirect"}
	if _, err := m.Upgrade(ctx, online); err == nil || !strings.Contains(err.Error(), "302") {
		t.Fatalf("redirect should be refused, got %v", err)
	}
	online.Payload = server.URL + "/payload"
	if _, err := m.Upgrade(ctx, online); err != nil {
		t.Fatal(err)
	}
	for _, src := range []string{"http://example.test/file", "https://user@example.test/file", "https://example.test/#fragment"} {
		if _, err := readSmall(ctx, src, 8); err == nil {
			t.Fatalf("accepted unsafe URL %q", src)
		}
	}
}

func TestActivationTimeoutRestores(t *testing.T) {
	ctx, cancel := context.WithCancel(deadline(t))
	defer cancel()
	restored := false
	key, src := packageFixture(t, Program, "v1", "probe", nil)
	m := Manager{Root: filepath.Join(t.TempDir(), "state"), Kind: Program, KeyPath: key,
		Activate: func(ctx context.Context, _ Kind, path string) error {
			if path == "" {
				restored = ctx.Err() == nil
				return nil
			}
			info, err := os.Stat(path)
			if err != nil || info.Mode().Perm() != 0500 {
				t.Fatalf("program mode = %v, error = %v", info, err)
			}
			cancel()
			return nil
		}}
	state, err := m.Upgrade(ctx, src)
	if !errors.Is(err, context.Canceled) || !restored || state.Current != nil || state.Pending != nil {
		t.Fatalf("state = %+v, restored = %v, err = %v", state, restored, err)
	}
}
