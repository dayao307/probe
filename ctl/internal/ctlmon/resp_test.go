package ctlmon

import (
	"bufio"
	"context"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeRedis 为测试用 RESP2 服务器，记录命令并按 handler 应答。
type fakeRedis struct {
	ln      net.Listener
	mu      sync.Mutex
	cmds    [][]string
	handler func([]string) string
}

func newFakeRedis(t *testing.T, handler func([]string) string) *fakeRedis {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeRedis{ln: ln, handler: handler}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go f.serve(conn)
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return f
}

func (f *fakeRedis) serve(conn net.Conn) {
	defer conn.Close()
	r := bufio.NewReader(conn)
	for {
		req, err := readReply(r, 0)
		if err != nil {
			return
		}
		cmd := make([]string, 0, len(req.Array))
		for _, a := range req.Array {
			cmd = append(cmd, a.Str)
		}
		f.mu.Lock()
		f.cmds = append(f.cmds, cmd)
		h := f.handler
		f.mu.Unlock()
		resp := ":1\r\n"
		if h != nil {
			resp = h(cmd)
		}
		if resp == "" {
			return
		}
		if _, err := conn.Write([]byte(resp)); err != nil {
			return
		}
	}
}

func (f *fakeRedis) commands() [][]string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([][]string(nil), f.cmds...)
}

func (f *fakeRedis) has(name, key string) bool {
	for _, c := range f.commands() {
		if c[0] == name && len(c) > 1 && c[1] == key {
			return true
		}
	}
	return false
}

func TestReadReply(t *testing.T) {
	in := "+OK\r\n-ERR bad\r\n:42\r\n$3\r\nabc\r\n$-1\r\n*-1\r\n*2\r\n$1\r\nx\r\n:7\r\n"
	r := bufio.NewReader(strings.NewReader(in))
	var got []Reply
	for i := 0; i < 7; i++ {
		rep, err := readReply(r, 0)
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, rep)
	}
	if got[0].Str != "OK" || got[1].Err != "ERR bad" || got[2].Int != 42 || got[3].Str != "abc" ||
		!got[4].Nil || !got[5].Nil || got[6].Array[0].Str != "x" || got[6].Array[1].Int != 7 {
		t.Fatalf("解析错误: %+v", got)
	}
	for _, bad := range []string{"", "\r\n", "?x\r\n", "$99999999\r\n", "*99999\r\n", "*1\r\n*1\r\n*1\r\n*1\r\n*1\r\n:1\r\n",
		"$5\r\nab", ":x\r\n", "*2\r\n:1\r\n"} {
		if _, err := readReply(bufio.NewReader(strings.NewReader(bad)), 0); err == nil {
			t.Fatalf("未拒绝 %q", bad)
		}
	}
}

func TestRedisPipeline(t *testing.T) {
	f := newFakeRedis(t, func(c []string) string {
		switch c[0] {
		case "AUTH", "SELECT":
			return "+OK\r\n"
		case "GET":
			return "$5\r\nhello\r\n"
		case "HANG":
			time.Sleep(300 * time.Millisecond)
			return ":1\r\n"
		}
		return ":1\r\n"
	})
	c := NewRedis(f.ln.Addr().String(), "secret", 2, false, 100*time.Millisecond)
	defer c.Close()
	rep, err := c.Pipeline(context.Background(), [][]string{{"SET", "k", "v"}, {"GET", "k"}})
	if err != nil || rep[1].Str != "hello" {
		t.Fatalf("流水线失败: %+v %v", rep, err)
	}
	cmds := f.commands()
	if cmds[0][0] != "AUTH" || cmds[0][1] != "secret" || cmds[1][0] != "SELECT" || cmds[1][1] != "2" {
		t.Fatalf("AUTH/SELECT 缺失: %v", cmds)
	}
	if _, err := c.Pipeline(context.Background(), [][]string{{"HANG"}}); err == nil {
		t.Fatal("超时未报错")
	}
	if _, err := c.Pipeline(context.Background(), [][]string{{"GET", "k"}}); err != nil {
		t.Fatalf("超时后未重连: %v", err)
	}
	f.mu.Lock()
	f.handler = func([]string) string { return "-WRONGPASS\r\n" }
	f.mu.Unlock()
	bad := NewRedis(f.ln.Addr().String(), "x", 0, false, time.Second)
	if _, err := bad.Pipeline(context.Background(), [][]string{{"PING"}}); err == nil {
		t.Fatal("AUTH 失败未报错")
	}
	if _, err := NewRedis("127.0.0.1:1", "", 0, false, time.Second).Pipeline(context.Background(), nil); err == nil {
		t.Fatal("连接失败未报错")
	}
	tlsc := NewRedis(f.ln.Addr().String(), "", 0, true, 200*time.Millisecond)
	if _, err := tlsc.Pipeline(context.Background(), [][]string{{"PING"}}); err == nil {
		t.Fatal("TLS 握手失败未报错")
	}
}
