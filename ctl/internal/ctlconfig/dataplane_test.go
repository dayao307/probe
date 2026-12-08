package ctlconfig

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func config(flags string) []byte {
	return []byte("runtime.flow_timeout_s=300\nruntime.max_parse_bytes=65536\n" +
		"runtime.max_event_tlvs=64\nruntime.flags=" + flags + "\n")
}

func largeConfig() []byte {
	return append(config("2"), bytes.Repeat([]byte("# 补充说明\n"), inlineLimit/8)...)
}

type exchange struct {
	payload []byte
	shm     bool
	reply   string
}

func socketMock(t *testing.T, dir string, exchanges ...exchange) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "dp.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		for i, x := range exchanges {
			conn, err := listener.AcceptUnix()
			if err != nil {
				done <- fmt.Errorf("请求 %d: %w", i, err)
				return
			}
			err = serveMock(conn, dir, x)
			_ = conn.Close()
			if err != nil {
				done <- fmt.Errorf("请求 %d: %w", i, err)
				return
			}
		}
		done <- nil
	}()
	t.Cleanup(func() {
		_ = listener.Close()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	return path
}

func serveMock(conn *net.UnixConn, dir string, x exchange) error {
	if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		return err
	}
	r := bufio.NewReader(conn)
	line, err := r.ReadString('\n')
	if err != nil {
		return err
	}
	var payload []byte
	if x.shm {
		fields := strings.Split(strings.TrimSuffix(line, "\n"), " ")
		if len(fields) != 5 || fields[0] != "config" || fields[1] != "load-shm" ||
			fields[2] != strconv.Itoa(len(x.payload)) || fields[3] != fmt.Sprintf("%x", sha256.Sum256(x.payload)) ||
			filepath.Dir(fields[4]) != dir {
			return fmt.Errorf("共享内存引用不匹配: %q", line)
		}
		info, statErr := os.Stat(fields[4])
		if statErr != nil {
			return statErr
		}
		if info.Mode().Perm() != 0o600 {
			return fmt.Errorf("共享内存对象的权限为 %v", info.Mode())
		}
		payload, err = os.ReadFile(fields[4])
	} else {
		if want := fmt.Sprintf("config load %d\n", len(x.payload)); line != want {
			return fmt.Errorf("请求行 %q，期望 %q", line, want)
		}
		payload = make([]byte, len(x.payload))
		_, err = io.ReadFull(r, payload)
	}
	if err != nil {
		return err
	}
	if !bytes.Equal(payload, x.payload) {
		return fmt.Errorf("请求的配置内容不匹配")
	}
	_, err = io.WriteString(conn, x.reply)
	return err
}

func tmpfs(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/dev/shm", "probe-ctl-test-")
	if err != nil {
		t.Skipf("无法使用 /dev/shm: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func TestDataPlaneReplies(t *testing.T) {
	payload := config("1")
	for _, tc := range []struct {
		name, reply, errorPart string
	}{
		{"published", "{\"ok\":true,\"status\":\"ok_pending\",\"version\":7}\n", ""},
		{"rejected", "{\"ok\":false,\"error\":\"invalid flags\",\"version\":7}\n", "invalid flags"},
		{"missing ok", "{\"version\":7}\n", "缺少 ok"},
		{"wrong version", "{\"ok\":true,\"version\":0}\n", "有效版本"},
		{"not JSON", "no\n", "解码"},
		{"oversize", strings.Repeat("a", responseLimit) + "\n", "读取"},
		{"early close", "", "读取"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := socketMock(t, "", exchange{payload: payload, reply: tc.reply})
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			version, err := (DataPlane{Socket: path}).Apply(ctx, payload)
			if tc.errorPart == "" {
				if err != nil || version != 7 {
					t.Fatalf("version=%d err=%v", version, err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.errorPart) {
				t.Fatalf("期望 %q，实际 %v", tc.errorPart, err)
			}
		})
	}
}

func TestDataPlaneSHM(t *testing.T) {
	dir := tmpfs(t)
	payload := largeConfig()
	path := socketMock(t, dir,
		exchange{payload, true, "{\"ok\":true,\"version\":2}\n"},
		exchange{payload, true, "{\"ok\":false,\"error\":\"busy\"}\n"})
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	dp := DataPlane{Socket: path, SHMDir: dir}
	if version, err := dp.Apply(ctx, payload); version != 2 || err != nil {
		t.Fatalf("version=%d err=%v", version, err)
	}
	if _, err := dp.Apply(ctx, payload); err == nil {
		t.Fatal("预期拒绝")
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Fatalf("共享内存对象未清理: %v, %v", entries, err)
	}
	dp.SHMDir = ""
	if _, err := dp.Apply(ctx, payload); err == nil || !strings.Contains(err.Error(), "未启用") {
		t.Fatalf("不应默认下发扩展命令: %v", err)
	}
}

func TestDataPlaneTimeout(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dp.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if _, err := (DataPlane{Socket: path}).Apply(ctx, config("1")); err == nil || ctx.Err() == nil && !strings.Contains(err.Error(), "timeout") {
		t.Fatalf("等待响应应超时: %v", err)
	}
}

func TestValidate(t *testing.T) {
	for _, input := range [][]byte{nil, make([]byte, MaxConfigSize+1), {0}, []byte("# only"),
		append(config("1"), []byte("runtime.flags=0")...), append(config("1"), []byte("version=8")...)} {
		if err := Validate(input); err == nil {
			t.Fatalf("接受了无效输入，长度 %d", len(input))
		}
	}
	if err := Validate(append([]byte(" # 注释\r\n\n"), config("1")...)); err != nil {
		t.Fatal(err)
	}
}
