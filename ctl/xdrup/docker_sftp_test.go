package xdrup

import (
	"bytes"
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDockerSFTPDisconnectAndResume(t *testing.T) {
	if os.Getenv("XDRUP_SKIP_DOCKER") == "1" {
		t.Skip("docker SFTP integration test disabled by XDRUP_SKIP_DOCKER=1")
	}
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker binary not found")
	}
	if err := exec.Command("docker", "info").Run(); err != nil {
		t.Skipf("docker daemon unavailable: %v", err)
	}

	localDir := t.TempDir()
	remoteDir := t.TempDir()
	if err := os.Chmod(remoteDir, 0o777); err != nil {
		t.Fatalf("chmod remoteDir: %v", err)
	}

	containerName := "probe-xdrup-sftp-test-" + time.Now().Format("150405.000000")
	containerName = strings.ReplaceAll(containerName, ".", "-")

	cmd := exec.Command("docker", "run", "-d", "--rm",
		"--name", containerName,
		"-p", "127.0.0.1::22",
		"-v", remoteDir+":/home/probe/upload",
		"atmoz/sftp:alpine",
		"probe:pass123:1001:100:upload",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Skipf("unable to start atmoz/sftp:alpine container: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	t.Cleanup(func() {
		_ = exec.Command("docker", "rm", "-f", containerName).Run()
	})

	portOut, err := exec.Command("docker", "port", containerName, "22/tcp").CombinedOutput()
	if err != nil {
		t.Fatalf("docker port failed: %v (%s)", err, string(portOut))
	}
	sftpAddr := strings.TrimSpace(strings.Split(string(portOut), "\n")[0])

	// 等待容器内 sshd 输出 SSH banner（docker-proxy 在 sshd 就绪前就会 accept TCP）。
	deadline := time.Now().Add(20 * time.Second)
	ready := false
	for time.Now().Before(deadline) {
		conn, derr := net.DialTimeout("tcp", sftpAddr, 500*time.Millisecond)
		if derr == nil {
			_ = conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
			banner := make([]byte, 4)
			n, _ := conn.Read(banner)
			_ = conn.Close()
			if n == 4 && string(banner) == "SSH-" {
				ready = true
				break
			}
		}
		time.Sleep(250 * time.Millisecond)
	}
	if !ready {
		t.Fatalf("docker sftp server %s did not become ready", sftpAddr)
	}

	proxyAddr := startDropOnceProxy(t, sftpAddr, 64*1024)

	name := "probe01_session_20261128120000_000099.jsonl"
	payload := bytes.Repeat([]byte("{\"out_seq\":99,\"src_ip\":\"10.0.0.1\",\"dst_ip\":\"203.0.113.5\"}\n"), 5000)
	writeTestXDRFile(t, localDir, name, payload, 5000)

	now := time.Unix(1700000000, 0)
	up := NewSFTPUploader(SFTPConfig{
		Addr:                  proxyAddr,
		User:                  "probe",
		Password:              "pass123",
		RemoteDir:             "upload",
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

	// 第 1 次经代理断连，应触发重试并留下远端临时文件。
	if err := svc.RunOnce(context.Background()); err != nil {
		t.Fatalf("RunOnce #1: %v", err)
	}
	if st := svc.Stats(); st.UploadedFiles != 0 || st.RetryingFiles != 1 {
		t.Fatalf("expected retrying after docker sftp disconnect, got %+v", st)
	}

	// 退避后第 2 次续传完成并原子改名。
	now = now.Add(2 * time.Second)
	if err := svc.RunOnce(context.Background()); err != nil {
		t.Fatalf("RunOnce #2: %v", err)
	}
	if st := svc.Stats(); st.UploadedFiles != 1 || st.RetryingFiles != 0 {
		t.Fatalf("expected upload complete after docker sftp resume, got %+v", st)
	}

	got, err := os.ReadFile(filepath.Join(remoteDir, name))
	if err != nil {
		t.Fatalf("read uploaded file from docker volume: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("docker sftp resumed file mismatch: got %d want %d", len(got), len(payload))
	}
	if _, err := os.Stat(filepath.Join(remoteDir, name+".ok")); err != nil {
		t.Fatalf("missing remote .ok in docker volume: %v", err)
	}
}
