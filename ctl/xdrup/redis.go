package xdrup

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

const maxRESPBulkBytes = 1 << 20 // 1 MiB cap on Redis bulk replies

// UploadStats 表示上传服务汇总指标，写入 Redis 供监控展示。
// UploadStats holds aggregate upload counters persisted to Redis for monitoring.
type UploadStats struct {
	PendingFiles  int64  `json:"pending_files"`
	UploadedFiles int64  `json:"uploaded_files"`
	UploadedBytes int64  `json:"uploaded_bytes"`
	UploadedRecs  int64  `json:"uploaded_records"`
	FailedFiles   int64  `json:"failed_files"`
	RetryingFiles int64  `json:"retrying_files"`
	LastSuccessAt int64  `json:"last_success_at"`
	LastErrorAt   int64  `json:"last_error_at"`
	LastError     string `json:"last_error"`
}

// FileState 表示单个话单文件的上传状态与重试进度。
// FileState tracks upload status and retry progress for a single xDR file.
type FileState struct {
	File        string `json:"file"`
	Status      string `json:"status"`
	Attempts    int    `json:"attempts"`
	NextRetryAt int64  `json:"next_retry_at"`
	LastError   string `json:"last_error,omitempty"`
	UpdatedAt   int64  `json:"updated_at"`
}

// StatusStore 抽象上传状态持久化后端（默认 Redis）。
// StatusStore abstracts upload status persistence (Redis by default).
type StatusStore interface {
	SaveSummary(ctx context.Context, stats UploadStats) error
	SaveFileState(ctx context.Context, state FileState) error
	DeleteFileState(ctx context.Context, fileName string) error
	Close() error
}

// RedisStatusStore 使用标准 RESP2 协议将状态写入 Redis（零外部依赖，支持可选 TLS）。
// RedisStatusStore writes upload status to Redis via standard RESP2 over TCP/TLS.
type RedisStatusStore struct {
	addr      string
	password  string
	db        int
	keyPrefix string
	timeout   time.Duration
	useTLS    bool
	tlsConfig *tls.Config

	mu   sync.Mutex
	conn net.Conn
	r    *bufio.Reader
	w    *bufio.Writer
}

// SetTLS 启用 Redis TLS 加密连接（cfg 为 nil 时使用系统默认证书校验）。
// SetTLS enables TLS for Redis connections (uses default system verification when cfg is nil).
func (s *RedisStatusStore) SetTLS(cfg *tls.Config) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.useTLS = true
	s.tlsConfig = cfg
}

// NewRedisStatusStore 创建 Redis 状态存储客户端。
// NewRedisStatusStore creates a Redis RESP2 status store client.
func NewRedisStatusStore(addr, password string, db int, keyPrefix string) *RedisStatusStore {
	if keyPrefix == "" {
		keyPrefix = "probe:xdrup"
	}
	return &RedisStatusStore{
		addr:      addr,
		password:  password,
		db:        db,
		keyPrefix: keyPrefix,
		timeout:   5 * time.Second,
	}
}

// SaveSummary 将汇总统计写入 <prefix>:summary 哈希键。
// SaveSummary stores aggregate counters in the <prefix>:summary Redis hash.
func (s *RedisStatusStore) SaveSummary(ctx context.Context, st UploadStats) error {
	key := s.keyPrefix + ":summary"
	return s.exec(ctx,
		"HSET", key,
		"pending_files", strconv.FormatInt(st.PendingFiles, 10),
		"uploaded_files", strconv.FormatInt(st.UploadedFiles, 10),
		"uploaded_bytes", strconv.FormatInt(st.UploadedBytes, 10),
		"uploaded_records", strconv.FormatInt(st.UploadedRecs, 10),
		"failed_files", strconv.FormatInt(st.FailedFiles, 10),
		"retrying_files", strconv.FormatInt(st.RetryingFiles, 10),
		"last_success_at", strconv.FormatInt(st.LastSuccessAt, 10),
		"last_error_at", strconv.FormatInt(st.LastErrorAt, 10),
		"last_error", st.LastError,
	)
}

// SaveFileState 将单文件状态写入 <prefix>:files 哈希键。
// SaveFileState stores per-file JSON state in the <prefix>:files Redis hash.
func (s *RedisStatusStore) SaveFileState(ctx context.Context, state FileState) error {
	payload, err := json.Marshal(state)
	if err != nil {
		return err
	}
	key := s.keyPrefix + ":files"
	return s.exec(ctx, "HSET", key, state.File, string(payload))
}

// DeleteFileState 从 <prefix>:files 哈希键移除已清理文件的状态，避免 Redis 历史无限增长。
// DeleteFileState removes a cleaned-up file's entry from the <prefix>:files Redis hash.
func (s *RedisStatusStore) DeleteFileState(ctx context.Context, fileName string) error {
	key := s.keyPrefix + ":files"
	return s.exec(ctx, "HDEL", key, fileName)
}

// Close 关闭底层 TCP 连接。
// Close closes the underlying Redis TCP connection.
func (s *RedisStatusStore) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conn != nil {
		err := s.conn.Close()
		s.conn = nil
		s.r = nil
		s.w = nil
		return err
	}
	return nil
}

func (s *RedisStatusStore) exec(ctx context.Context, args ...string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := s.ensureConnected(ctx); err != nil {
		return err
	}
	if err := s.sendAndRead(ctx, args...); err != nil {
		s.resetLocked()
		return err
	}
	return nil
}

func (s *RedisStatusStore) ensureConnected(ctx context.Context) error {
	if s.conn != nil {
		return nil
	}
	dialer := &net.Dialer{Timeout: s.timeout}
	var conn net.Conn
	var err error
	if s.useTLS {
		tlsCfg := s.tlsConfig
		if tlsCfg == nil {
			host, _, splitErr := net.SplitHostPort(s.addr)
			if splitErr == nil {
				tlsCfg = &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host}
			} else {
				tlsCfg = &tls.Config{MinVersion: tls.VersionTLS12}
			}
		}
		tlsDialer := &tls.Dialer{NetDialer: dialer, Config: tlsCfg}
		conn, err = tlsDialer.DialContext(ctx, "tcp", s.addr)
	} else {
		conn, err = dialer.DialContext(ctx, "tcp", s.addr)
	}
	if err != nil {
		return fmt.Errorf("redis dial %s: %w", s.addr, err)
	}
	s.conn = conn
	s.r = bufio.NewReader(conn)
	s.w = bufio.NewWriter(conn)

	if s.password != "" {
		if err := s.sendAndRead(ctx, "AUTH", s.password); err != nil {
			s.resetLocked()
			return fmt.Errorf("redis auth: %w", err)
		}
	}
	if s.db > 0 {
		if err := s.sendAndRead(ctx, "SELECT", strconv.Itoa(s.db)); err != nil {
			s.resetLocked()
			return fmt.Errorf("redis select %d: %w", s.db, err)
		}
	}
	return nil
}

func (s *RedisStatusStore) resetLocked() {
	if s.conn != nil {
		_ = s.conn.Close()
		s.conn = nil
		s.r = nil
		s.w = nil
	}
}

func (s *RedisStatusStore) sendAndRead(ctx context.Context, args ...string) error {
	deadline := time.Now().Add(s.timeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	if err := s.conn.SetDeadline(deadline); err != nil {
		return err
	}

	if _, err := fmt.Fprintf(s.w, "*%d\r\n", len(args)); err != nil {
		return err
	}
	for _, a := range args {
		if _, err := fmt.Fprintf(s.w, "$%d\r\n%s\r\n", len(a), a); err != nil {
			return err
		}
	}
	if err := s.w.Flush(); err != nil {
		return err
	}
	return readRESPReply(s.r)
}

func readRESPReply(r *bufio.Reader) error {
	line, err := r.ReadString('\n')
	if err != nil {
		return err
	}
	if len(line) == 0 {
		return io.ErrUnexpectedEOF
	}
	switch line[0] {
	case '+', ':':
		return nil
	case '-':
		return errors.New("redis error: " + strings.TrimSpace(line[1:]))
	case '$':
		n, err := strconv.Atoi(strings.TrimSpace(line[1:]))
		if err != nil {
			return fmt.Errorf("invalid bulk length: %w", err)
		}
		if n < 0 {
			return nil
		}
		if n > maxRESPBulkBytes {
			return fmt.Errorf("redis bulk reply too large: %d > %d", n, maxRESPBulkBytes)
		}
		buf := make([]byte, n+2)
		_, err = io.ReadFull(r, buf)
		return err
	default:
		return fmt.Errorf("unexpected redis reply: %q", strings.TrimSpace(line))
	}
}
