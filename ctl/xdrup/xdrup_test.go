package xdrup

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

func writeTestXDRFile(t *testing.T, dir, name string, data []byte, recCount uint64) string {
	t.Helper()
	dataPath := filepath.Join(dir, name)
	if err := os.WriteFile(dataPath, data, 0o640); err != nil {
		t.Fatalf("write data file: %v", err)
	}
	sum := sha256.Sum256(data)
	m := Manifest{
		File:          name,
		DeviceID:      "probe01",
		RecordType:    "session",
		Format:        "jsonl",
		Compression:   "none",
		SchemaVersion: "1.0.0",
		RecordCount:   recCount,
		FirstOutSeq:   1,
		LastOutSeq:    recCount,
		FileSize:      int64(len(data)),
		SHA256:        hex.EncodeToString(sum[:]),
		StartTsNs:     1700000000000000000,
		EndTsNs:       1700000001000000000,
	}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}
	okName := name + ".ok"
	if err := os.WriteFile(filepath.Join(dir, okName), raw, 0o640); err != nil {
		t.Fatalf("write ok file: %v", err)
	}
	return okName
}

func TestManifestLoadAndVerify(t *testing.T) {
	dir := t.TempDir()
	okName := writeTestXDRFile(t, dir, "probe01_session_20261128120000_000001.jsonl",
		[]byte("{\"out_seq\":1}\n"), 1)

	m, path, err := LoadAndVerifyManifest(dir, okName)
	if err != nil {
		t.Fatalf("expected valid manifest, got error: %v", err)
	}
	if m.RecordCount != 1 || filepath.Base(path) != m.File {
		t.Fatalf("unexpected manifest result: %+v, path=%s", m, path)
	}

	// 篡改数据文件后应触发 SHA-256 校验失败。
	if err := os.WriteFile(path, []byte("{\"out_seq\":9}\n"), 0o640); err != nil {
		t.Fatalf("tamper file: %v", err)
	}
	if _, _, err := LoadAndVerifyManifest(dir, okName); err == nil {
		t.Fatal("expected sha256 mismatch error")
	}

	// 非法路径穿越应被拒绝。
	if _, _, err := LoadAndVerifyManifest(dir, "../evil.ok"); err == nil {
		t.Fatal("expected path traversal rejection")
	}
}

type mockRedisServer struct {
	ln   net.Listener
	mu   sync.Mutex
	cmds [][]string
}

func startMockRedis(t *testing.T) *mockRedisServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock redis: %v", err)
	}
	s := &mockRedisServer{ln: ln}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go s.handle(conn)
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return s
}

func (s *mockRedisServer) handle(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	r := bufio.NewReader(conn)
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		if !strings.HasPrefix(line, "*") {
			return
		}
		n, err := strconv.Atoi(strings.TrimSpace(line[1:]))
		if err != nil || n <= 0 {
			return
		}
		args := make([]string, 0, n)
		for i := 0; i < n; i++ {
			hdr, err := r.ReadString('\n')
			if err != nil || !strings.HasPrefix(hdr, "$") {
				return
			}
			blen, err := strconv.Atoi(strings.TrimSpace(hdr[1:]))
			if err != nil || blen < 0 {
				return
			}
			buf := make([]byte, blen+2)
			if _, err := io.ReadFull(r, buf); err != nil {
				return
			}
			args = append(args, string(buf[:blen]))
		}
		s.mu.Lock()
		s.cmds = append(s.cmds, args)
		s.mu.Unlock()
		_, _ = conn.Write([]byte("+OK\r\n"))
	}
}

type flakyUploader struct {
	failRemaining int
	uploaded      []string
}

func (f *flakyUploader) Upload(_ context.Context, _ string, remoteName string) error {
	if f.failRemaining > 0 {
		f.failRemaining--
		return errors.New("simulated network error")
	}
	f.uploaded = append(f.uploaded, remoteName)
	return nil
}

func (f *flakyUploader) Close() error { return nil }

func TestServiceExponentialBackoffRedisAndRetention(t *testing.T) {
	dir := t.TempDir()
	name := "probe01_session_20261128120000_000001.jsonl"
	writeTestXDRFile(t, dir, name, []byte("{\"out_seq\":1}\n"), 1)

	redisSrv := startMockRedis(t)
	store := NewRedisStatusStore(redisSrv.ln.Addr().String(), "secret", 1, "probe:xdrup")
	defer func() { _ = store.Close() }()

	now := time.Unix(1700000000, 0)
	up := &flakyUploader{failRemaining: 2}
	svc, err := NewService(Config{
		WatchDir:       dir,
		InitialBackoff: 2 * time.Second,
		MaxBackoff:     5 * time.Second,
		Retention:      RetentionTTL,
		RetentionTTL:   10 * time.Second,
		NowFn:          func() time.Time { return now },
	}, up, store)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	if svc.BackoffDuration(1) != 2*time.Second ||
		svc.BackoffDuration(2) != 4*time.Second ||
		svc.BackoffDuration(3) != 5*time.Second {
		t.Fatalf("unexpected backoff sequence: %v %v %v",
			svc.BackoffDuration(1), svc.BackoffDuration(2), svc.BackoffDuration(3))
	}

	ctx := context.Background()
	// 第 1 次失败 -> 退避 2s。
	if err := svc.RunOnce(ctx); err != nil {
		t.Fatalf("RunOnce #1: %v", err)
	}
	if st := svc.Stats(); st.RetryingFiles != 1 || st.UploadedFiles != 0 {
		t.Fatalf("unexpected stats after failure 1: %+v", st)
	}

	// 仅过 1s 不应重试。
	now = now.Add(1 * time.Second)
	if err := svc.RunOnce(ctx); err != nil {
		t.Fatalf("RunOnce #2: %v", err)
	}
	if up.failRemaining != 1 {
		t.Fatalf("should have skipped due to backoff, failRemaining=%d", up.failRemaining)
	}

	// 再过 2s，第 2 次失败 -> 退避 4s。
	now = now.Add(2 * time.Second)
	if err := svc.RunOnce(ctx); err != nil {
		t.Fatalf("RunOnce #3: %v", err)
	}
	if up.failRemaining != 0 {
		t.Fatalf("expected second failure, failRemaining=%d", up.failRemaining)
	}

	// 推进 4s -> 第 3 次成功上传。
	now = now.Add(4 * time.Second)
	if err := svc.RunOnce(ctx); err != nil {
		t.Fatalf("RunOnce #4: %v", err)
	}
	if st := svc.Stats(); st.UploadedFiles != 1 || st.RetryingFiles != 0 || st.PendingFiles != 0 {
		t.Fatalf("unexpected stats after success: %+v", st)
	}
	if len(up.uploaded) != 2 {
		t.Fatalf("expected data + .ok uploaded, got %v", up.uploaded)
	}

	// RetentionTTL 未到期，本地文件仍存在。
	if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
		t.Fatalf("file should remain before TTL: %v", err)
	}

	// 超过 TTL 后自动删除本地文件与 .ok。
	now = now.Add(11 * time.Second)
	if err := svc.RunOnce(ctx); err != nil {
		t.Fatalf("RunOnce #5: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, name)); !os.IsNotExist(err) {
		t.Fatalf("expected local file deleted after TTL")
	}

	redisSrv.mu.Lock()
	cmdCount := len(redisSrv.cmds)
	redisSrv.mu.Unlock()
	if cmdCount < 4 {
		t.Fatalf("expected Redis AUTH/SELECT/HSET commands, got %d", cmdCount)
	}
}

type mockFTPServer struct {
	ln   net.Listener
	root string
}

func startMockFTP(t *testing.T, root string) *mockFTPServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock ftp: %v", err)
	}
	s := &mockFTPServer{ln: ln, root: root}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serve(conn)
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return s
}

func (s *mockFTPServer) serve(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	write := func(msg string) { _, _ = conn.Write([]byte(msg + "\r\n")) }
	write("220 mock-ftp ready")

	r := bufio.NewReader(conn)
	var dataLn net.Listener
	var restOffset int64
	var rnfr string

	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimSpace(line)
		parts := strings.SplitN(line, " ", 2)
		cmd := strings.ToUpper(parts[0])
		arg := ""
		if len(parts) > 1 {
			arg = parts[1]
		}
		switch cmd {
		case "USER":
			write("331 Password required")
		case "PASS":
			write("230 Logged in")
		case "TYPE":
			write("200 Type set")
		case "CWD":
			write("250 Directory changed")
		case "SIZE":
			st, err := os.Stat(filepath.Join(s.root, arg))
			if err != nil {
				write("550 Not found")
			} else {
				write(fmt.Sprintf("213 %d", st.Size()))
			}
		case "REST":
			off, _ := strconv.ParseInt(arg, 10, 64)
			restOffset = off
			write("350 Restarting")
		case "PASV":
			if dataLn != nil {
				_ = dataLn.Close()
			}
			dl, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				write("425 Can't open data connection")
				continue
			}
			dataLn = dl
			addr := dl.Addr().(*net.TCPAddr)
			p1, p2 := addr.Port/256, addr.Port%256
			write(fmt.Sprintf("227 Entering Passive Mode (127,0,0,1,%d,%d)", p1, p2))
		case "STOR":
			if dataLn == nil {
				write("425 No passive listener")
				continue
			}
			write("150 Opening data connection")
			dc, err := dataLn.Accept()
			_ = dataLn.Close()
			dataLn = nil
			if err != nil {
				write("426 Transfer failed")
				continue
			}
			flags := os.O_WRONLY | os.O_CREATE
			if restOffset == 0 {
				flags |= os.O_TRUNC
			}
			f, err := os.OpenFile(filepath.Join(s.root, arg), flags, 0o640)
			if err == nil && restOffset > 0 {
				_, err = f.Seek(restOffset, io.SeekStart)
			}
			restOffset = 0
			if err != nil {
				_ = dc.Close()
				write("550 Open failed")
				continue
			}
			_, _ = io.Copy(f, dc)
			_ = f.Close()
			_ = dc.Close()
			write("226 Transfer complete")
		case "RNFR":
			rnfr = arg
			write("350 Ready for RNTO")
		case "RNTO":
			if err := os.Rename(filepath.Join(s.root, rnfr), filepath.Join(s.root, arg)); err != nil {
				write("550 Rename failed")
			} else {
				write("250 Rename successful")
			}
		case "QUIT":
			write("221 Bye")
			return
		default:
			write("502 Not implemented")
		}
	}
}

func TestFTPUploadAndResume(t *testing.T) {
	localDir := t.TempDir()
	remoteDir := t.TempDir()
	ftpSrv := startMockFTP(t, remoteDir)

	name := "probe01_http_20261128120000_000001.jsonl"
	payload := bytes.Repeat([]byte("{\"out_seq\":1,\"http_host\":\"example.com\"}\n"), 100)
	writeTestXDRFile(t, localDir, name, payload, 100)

	// 预先放一半临时文件在远端，验证 FTP REST 续传。
	half := len(payload) / 2
	if err := os.WriteFile(filepath.Join(remoteDir, "."+name+".tmp"), payload[:half], 0o640); err != nil {
		t.Fatalf("seed partial remote file: %v", err)
	}

	up := NewFTPUploader(FTPConfig{
		Addr:      ftpSrv.ln.Addr().String(),
		User:      "probe",
		Password:  "secret",
		RemoteDir: ".",
	})
	defer func() { _ = up.Close() }()

	svc, err := NewService(Config{
		WatchDir:  localDir,
		Retention: RetentionDelete,
	}, up, nil)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	if err := svc.RunOnce(context.Background()); err != nil {
		t.Fatalf("RunOnce: %v", err)
	}

	got, err := os.ReadFile(filepath.Join(remoteDir, name))
	if err != nil {
		t.Fatalf("read remote ftp file: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("remote ftp content mismatch: got %d bytes want %d", len(got), len(payload))
	}
	if _, err := os.Stat(filepath.Join(remoteDir, name+".ok")); err != nil {
		t.Fatalf("missing remote .ok file: %v", err)
	}
	if _, err := os.Stat(filepath.Join(localDir, name)); !os.IsNotExist(err) {
		t.Fatal("expected local file deleted after upload")
	}
}

func startInProcessSFTP(t *testing.T, root string) string {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	hostSigner, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("signer: %v", err)
	}
	sshCfg := &ssh.ServerConfig{
		PasswordCallback: func(_ ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if string(pass) == "pass123" {
				return &ssh.Permissions{}, nil
			}
			return nil, errors.New("bad password")
		},
	}
	sshCfg.AddHostKey(hostSigner)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen sftp: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				_, chans, reqs, err := ssh.NewServerConn(c, sshCfg)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for nc := range chans {
					if nc.ChannelType() != "session" {
						_ = nc.Reject(ssh.UnknownChannelType, "unsupported")
						continue
					}
					ch, chReqs, err := nc.Accept()
					if err != nil {
						continue
					}
					go func(in <-chan *ssh.Request) {
						for req := range in {
							ok := req.Type == "subsystem" && len(req.Payload) >= 4 && string(req.Payload[4:]) == "sftp"
							_ = req.Reply(ok, nil)
						}
					}(chReqs)
					srv, err := sftp.NewServer(ch, sftp.WithServerWorkingDirectory(root))
					if err != nil {
						_ = ch.Close()
						continue
					}
					_ = srv.Serve()
					_ = srv.Close()
				}
			}(raw)
		}
	}()
	return ln.Addr().String()
}

// startDropOnceProxy 在第 1 条连接转发超过 cutAfter 字节后主动断开，模拟网络中断。
func startDropOnceProxy(t *testing.T, target string, cutAfter int64) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen proxy: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	var connNum atomic.Int32
	go func() {
		for {
			client, err := ln.Accept()
			if err != nil {
				return
			}
			n := connNum.Add(1)
			go func(c net.Conn, id int32) {
				defer func() { _ = c.Close() }()
				upstream, err := net.Dial("tcp", target)
				if err != nil {
					return
				}
				defer func() { _ = upstream.Close() }()

				go func() {
					_, _ = io.Copy(c, upstream)
					_ = c.Close()
				}()

				if id == 1 {
					_, _ = io.CopyN(upstream, c, cutAfter)
					_ = upstream.Close()
					_ = c.Close()
					return
				}
				_, _ = io.Copy(upstream, c)
			}(client, n)
		}
	}()
	return ln.Addr().String()
}

func TestSFTPUploadDisconnectAndResume(t *testing.T) {
	localDir := t.TempDir()
	remoteDir := t.TempDir()

	sftpAddr := startInProcessSFTP(t, remoteDir)
	proxyAddr := startDropOnceProxy(t, sftpAddr, 48*1024)

	name := "probe01_session_20261128120000_000002.jsonl"
	payload := bytes.Repeat([]byte("{\"out_seq\":2,\"src_ip\":\"10.0.0.1\",\"dst_ip\":\"198.51.100.2\"}\n"), 4000)
	writeTestXDRFile(t, localDir, name, payload, 4000)

	now := time.Unix(1700000000, 0)
	up := NewSFTPUploader(SFTPConfig{
		Addr:                  proxyAddr,
		User:                  "probe",
		Password:              "pass123",
		RemoteDir:             remoteDir,
		InsecureIgnoreHostKey: true,
	})
	defer func() { _ = up.Close() }()

	svc, err := NewService(Config{
		WatchDir:       localDir,
		InitialBackoff: 1 * time.Second,
		MaxBackoff:     10 * time.Second,
		Retention:      RetentionDelete,
		NowFn:          func() time.Time { return now },
	}, up, nil)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	// 第 1 轮在传输中途被代理断连，远端应留有部分临时文件，任务进入退避重试。
	if err := svc.RunOnce(context.Background()); err != nil {
		t.Fatalf("RunOnce #1: %v", err)
	}
	if st := svc.Stats(); st.UploadedFiles != 0 || st.RetryingFiles != 1 {
		t.Fatalf("expected retrying after disconnect, got %+v", st)
	}
	tmpInfo, err := os.Stat(filepath.Join(remoteDir, "."+name+".tmp"))
	if err != nil || tmpInfo.Size() == 0 || tmpInfo.Size() >= int64(len(payload)) {
		t.Fatalf("expected partial remote tmp file before resume, err=%v info=%v", err, tmpInfo)
	}

	// 退避到期后第 2 轮重连并从断点续传完成，原子改名并上传 .ok。
	now = now.Add(2 * time.Second)
	if err := svc.RunOnce(context.Background()); err != nil {
		t.Fatalf("RunOnce #2: %v", err)
	}
	if st := svc.Stats(); st.UploadedFiles != 1 || st.RetryingFiles != 0 {
		t.Fatalf("expected upload complete on retry, got %+v", st)
	}

	got, err := os.ReadFile(filepath.Join(remoteDir, name))
	if err != nil {
		t.Fatalf("read remote sftp file: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("sftp resumed file mismatch: got %d bytes want %d", len(got), len(payload))
	}
	if _, err := os.Stat(filepath.Join(remoteDir, name+".ok")); err != nil {
		t.Fatalf("missing remote .ok after sftp resume: %v", err)
	}
}
