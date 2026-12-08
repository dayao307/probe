// author : devin_ai

package ctlmon

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	maxBulk     = 1 << 20
	maxArray    = 4096
	maxDepth    = 4
	redisDialTO = 3 * time.Second
)

// Reply 为一条 RESP2 应答。
// Reply is one RESP2 reply.
type Reply struct {
	Str   string
	Int   int64
	Nil   bool
	Err   string
	Array []Reply
}

// Redis 为最小 RESP2 客户端，支持流水线、AUTH/SELECT 与可选 TLS，单连接串行使用。
// Redis is a minimal RESP2 client with pipelining, AUTH/SELECT and optional TLS over one connection.
type Redis struct {
	addr     string
	password string
	db       int
	useTLS   bool
	timeout  time.Duration

	mu   sync.Mutex
	conn net.Conn
	r    *bufio.Reader
	w    *bufio.Writer
}

// NewRedis 创建客户端；连接在首次调用时建立，失败后下次调用重连。
// NewRedis creates a client; it connects lazily and reconnects after a failure.
func NewRedis(addr, password string, db int, useTLS bool, timeout time.Duration) *Redis {
	return &Redis{addr: addr, password: password, db: db, useTLS: useTLS, timeout: timeout}
}

// Pipeline 一次发送多条命令并按序返回应答；网络或协议错误会断开连接。
// Pipeline sends several commands at once and returns replies in order; I/O or protocol errors
// drop the connection.
func (c *Redis) Pipeline(ctx context.Context, cmds [][]string) ([]Reply, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.connect(ctx); err != nil {
		return nil, err
	}
	replies, err := c.roundTrip(ctx, cmds)
	if err != nil {
		c.reset()
		return nil, err
	}
	return replies, nil
}

// Close 关闭连接。
// Close closes the connection.
func (c *Redis) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.reset()
	return nil
}

func (c *Redis) reset() {
	if c.conn != nil {
		_ = c.conn.Close()
	}
	c.conn, c.r, c.w = nil, nil, nil
}

func (c *Redis) connect(ctx context.Context) error {
	if c.conn != nil {
		return nil
	}
	dialer := &net.Dialer{Timeout: redisDialTO}
	var conn net.Conn
	var err error
	if c.useTLS {
		host, _, _ := net.SplitHostPort(c.addr)
		td := &tls.Dialer{NetDialer: dialer, Config: &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host}}
		conn, err = td.DialContext(ctx, "tcp", c.addr)
	} else {
		conn, err = dialer.DialContext(ctx, "tcp", c.addr)
	}
	if err != nil {
		return fmt.Errorf("redis dial %s: %w", c.addr, err)
	}
	c.conn, c.r, c.w = conn, bufio.NewReader(conn), bufio.NewWriter(conn)
	var setup [][]string
	if c.password != "" {
		setup = append(setup, []string{"AUTH", c.password})
	}
	if c.db > 0 {
		setup = append(setup, []string{"SELECT", strconv.Itoa(c.db)})
	}
	if len(setup) == 0 {
		return nil
	}
	replies, err := c.roundTrip(ctx, setup)
	if err == nil {
		for _, r := range replies {
			if r.Err != "" {
				err = errors.New("redis setup: " + r.Err)
			}
		}
	}
	if err != nil {
		c.reset()
		return fmt.Errorf("redis auth/select: %w", err)
	}
	return nil
}

func (c *Redis) roundTrip(ctx context.Context, cmds [][]string) ([]Reply, error) {
	deadline := time.Now().Add(c.timeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	if err := c.conn.SetDeadline(deadline); err != nil {
		return nil, err
	}
	for _, args := range cmds {
		fmt.Fprintf(c.w, "*%d\r\n", len(args))
		for _, a := range args {
			fmt.Fprintf(c.w, "$%d\r\n%s\r\n", len(a), a)
		}
	}
	if err := c.w.Flush(); err != nil {
		return nil, fmt.Errorf("redis write: %w", err)
	}
	replies := make([]Reply, 0, len(cmds))
	for range cmds {
		r, err := readReply(c.r, 0)
		if err != nil {
			return nil, fmt.Errorf("redis read: %w", err)
		}
		replies = append(replies, r)
	}
	return replies, nil
}

func readReply(r *bufio.Reader, depth int) (Reply, error) {
	line, err := r.ReadString('\n')
	if err != nil {
		return Reply{}, err
	}
	line = strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r")
	if line == "" {
		return Reply{}, io.ErrUnexpectedEOF
	}
	body := line[1:]
	switch line[0] {
	case '+':
		return Reply{Str: body}, nil
	case '-':
		return Reply{Err: body}, nil
	case ':':
		n, err := strconv.ParseInt(body, 10, 64)
		return Reply{Int: n}, err
	case '$':
		n, err := strconv.Atoi(body)
		if err != nil || n > maxBulk {
			return Reply{}, fmt.Errorf("invalid bulk length %q", body)
		}
		if n < 0 {
			return Reply{Nil: true}, nil
		}
		buf := make([]byte, n+2)
		if _, err := io.ReadFull(r, buf); err != nil {
			return Reply{}, err
		}
		return Reply{Str: string(buf[:n])}, nil
	case '*':
		n, err := strconv.Atoi(body)
		if err != nil || n > maxArray || depth >= maxDepth {
			return Reply{}, fmt.Errorf("invalid array header %q", body)
		}
		if n < 0 {
			return Reply{Nil: true}, nil
		}
		out := Reply{Array: make([]Reply, 0, n)}
		for i := 0; i < n; i++ {
			item, err := readReply(r, depth+1)
			if err != nil {
				return Reply{}, err
			}
			out.Array = append(out.Array, item)
		}
		return out, nil
	}
	return Reply{}, fmt.Errorf("unexpected redis reply %q", line)
}
