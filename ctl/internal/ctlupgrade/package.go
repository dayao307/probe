// author : devin_ai

package ctlupgrade

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"runtime"
	"strings"
	"syscall"
)

const (
	maxManifest = 8 << 10
	maxPayload  = 256 << 20
	// 与数据面 IOC_LOAD_MAX_FILE_BYTES 对齐 / Matches the data-plane IOC_LOAD_MAX_FILE_BYTES.
	maxIntelPayload = 1 << 30
	// MaxRuleSourceSize 限制签名规则输入 / Maximum signed rule source size in bytes.
	MaxRuleSourceSize = 32 << 20
)

// Kind 表示可独立升级的组件 / Independently upgradable component.
type Kind string

const (
	Rules   Kind = "rules"
	Feature Kind = "feature"
	Intel   Kind = "intel"
	Program Kind = "program"
)

// ParseKind 解析组件名称 / Parses a component name.
func ParseKind(name string) (Kind, error) {
	switch k := Kind(name); k {
	case Rules, Feature, Intel, Program:
		return k, nil
	default:
		return "", fmt.Errorf("unknown upgrade kind %q", name)
	}
}

// Sources 指定签名清单及载荷的位置 / Locations of a package manifest, signature and payload.
type Sources struct {
	Manifest, Signature, Payload string
}

type manifest struct {
	Schema  int    `json:"schema"`
	Kind    Kind   `json:"kind"`
	Version string `json:"version"`
	Arch    string `json:"arch"`
	Size    int64  `json:"size"`
	SHA256  string `json:"sha256"`
}

var (
	versionName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)
	httpsClient = &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
)

func openSource(ctx context.Context, source string) (io.ReadCloser, error) {
	if !strings.Contains(source, "://") {
		f, err := os.OpenFile(source, os.O_RDONLY|syscall.O_NONBLOCK, 0)
		if err != nil {
			return nil, err
		}
		st, err := f.Stat()
		if err != nil || !st.Mode().IsRegular() {
			_ = f.Close()
			return nil, errors.New("upgrade input must be a regular file")
		}
		return f, nil
	}
	u, err := url.Parse(source)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
		return nil, errors.New("remote upgrade input must be an HTTPS URL without credentials or fragment")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, source, nil)
	if err != nil {
		return nil, errors.New("invalid HTTPS package request")
	}
	res, err := httpsClient.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errors.New("HTTPS package request failed")
	}
	if res.StatusCode != http.StatusOK {
		_ = res.Body.Close()
		return nil, fmt.Errorf("HTTPS package request returned status %d", res.StatusCode)
	}
	return res.Body, nil
}

type contextReader struct {
	ctx context.Context
	io.Reader
}

func (r contextReader) Read(buf []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.Reader.Read(buf)
}

func readSmall(ctx context.Context, source string, max int64) ([]byte, error) {
	r, err := openSource(ctx, source)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	data, err := io.ReadAll(io.LimitReader(contextReader{ctx, r}, max+1))
	if int64(len(data)) > max {
		return nil, errors.New("upgrade input exceeds size limit")
	}
	return data, err
}

func verifyManifest(ctx context.Context, kind Kind, keyPath string, src Sources) (manifest, error) {
	var m manifest
	if keyPath == "" || strings.Contains(keyPath, "://") {
		return m, errors.New("upgrade trust key must be a local file")
	}
	public, err := readSmall(ctx, keyPath, ed25519.PublicKeySize)
	if err != nil {
		return m, fmt.Errorf("read upgrade trust key: %w", err)
	}
	if len(public) != ed25519.PublicKeySize {
		return m, errors.New("invalid Ed25519 trust key length")
	}
	raw, err := readSmall(ctx, src.Manifest, maxManifest)
	if err != nil {
		return m, fmt.Errorf("read upgrade manifest: %w", err)
	}
	sig, err := readSmall(ctx, src.Signature, ed25519.SignatureSize)
	if err != nil {
		return m, fmt.Errorf("read upgrade signature: %w", err)
	}
	if !ed25519.Verify(public, raw, sig) {
		return m, errors.New("invalid upgrade manifest signature")
	}
	if err := json.Unmarshal(raw, &m); err != nil {
		return m, fmt.Errorf("decode signed manifest: %w", err)
	}
	limit := int64(maxPayload)
	switch kind {
	case Rules:
		limit = MaxRuleSourceSize
	case Intel:
		limit = maxIntelPayload
	}
	arch := "any"
	if kind == Program {
		arch = runtime.GOARCH
	}
	if m.Schema != 1 || m.Kind != kind || !versionName.MatchString(m.Version) ||
		m.Arch != arch || m.Size <= 0 || m.Size > limit {
		return m, errors.New("invalid signed manifest metadata for this component or architecture")
	}
	digest, err := hex.DecodeString(m.SHA256)
	if err != nil || len(digest) != sha256.Size {
		return m, errors.New("invalid signed payload SHA-256")
	}
	return m, nil
}

func stagePayload(ctx context.Context, source string, m manifest, dst string) error {
	r, err := openSource(ctx, source)
	if err != nil {
		return fmt.Errorf("open signed payload: %w", err)
	}
	defer r.Close()
	f, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return fmt.Errorf("create staged payload: %w", err)
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(contextReader{ctx, r}, m.Size+1))
	if err == nil && (n != m.Size || !strings.EqualFold(hex.EncodeToString(h.Sum(nil)), m.SHA256)) {
		err = errors.New("signed payload size or SHA-256 mismatch")
	}
	if err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return fmt.Errorf("stage signed payload: %w", err)
	}
	return nil
}
