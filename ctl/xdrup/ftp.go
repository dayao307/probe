package xdrup

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/textproto"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// FTPConfig 定义 RFC 959 被动模式 FTP 上传参数。
// FTPConfig holds passive-mode RFC 959 FTP upload parameters.
type FTPConfig struct {
	Addr        string
	User        string
	Password    string
	RemoteDir   string
	DialTimeout time.Duration
	IOTimeout   time.Duration
}

// FTPUploader 实现基于标准库的被动模式 FTP 上传（支持 REST 续传与 RNFR/RNTO 原子改名）。
// FTPUploader implements stdlib passive-mode FTP upload with REST resume and RNFR/RNTO rename.
type FTPUploader struct {
	cfg FTPConfig

	mu   sync.Mutex
	conn *textproto.Conn
	raw  net.Conn
}

// NewFTPUploader 创建 FTP 上传客户端。
// NewFTPUploader creates an FTP uploader.
func NewFTPUploader(cfg FTPConfig) *FTPUploader {
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = 10 * time.Second
	}
	if cfg.IOTimeout <= 0 {
		cfg.IOTimeout = 30 * time.Second
	}
	return &FTPUploader{cfg: cfg}
}

func setConnDeadline(ctx context.Context, conn net.Conn, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	return conn.SetDeadline(deadline)
}

func (u *FTPUploader) connectLocked(ctx context.Context) error {
	if u.conn != nil {
		return nil
	}
	dialer := &net.Dialer{Timeout: u.cfg.DialTimeout}
	raw, err := dialer.DialContext(ctx, "tcp", u.cfg.Addr)
	if err != nil {
		return fmt.Errorf("ftp dial %s: %w", u.cfg.Addr, err)
	}
	_ = setConnDeadline(ctx, raw, u.cfg.DialTimeout)
	stopCancel := context.AfterFunc(ctx, func() { _ = raw.SetDeadline(time.Now()) })
	defer func() {
		stopCancel()
		_ = raw.SetDeadline(time.Time{})
	}()

	tp := textproto.NewConn(raw)
	if _, _, err := tp.ReadResponse(220); err != nil {
		_ = tp.Close()
		return fmt.Errorf("ftp greeting: %w", err)
	}
	user := u.cfg.User
	if user == "" {
		user = "anonymous"
	}
	userCode, err := ftpCmdOneOf(tp, []int{230, 331}, "USER %s", user)
	if err != nil {
		_ = tp.Close()
		return fmt.Errorf("ftp user: %w", err)
	}
	if userCode == 331 {
		if err := ftpCmd(tp, 230, "PASS %s", u.cfg.Password); err != nil {
			_ = tp.Close()
			return fmt.Errorf("ftp pass: %w", err)
		}
	}
	if err := ftpCmd(tp, 200, "TYPE I"); err != nil {
		_ = tp.Close()
		return fmt.Errorf("ftp type: %w", err)
	}
	if u.cfg.RemoteDir != "" && u.cfg.RemoteDir != "." {
		if err := ftpCmd(tp, 250, "CWD %s", u.cfg.RemoteDir); err != nil {
			_ = ftpCmd(tp, 257, "MKD %s", u.cfg.RemoteDir)
			if err := ftpCmd(tp, 250, "CWD %s", u.cfg.RemoteDir); err != nil {
				_ = tp.Close()
				return fmt.Errorf("ftp cwd %s: %w", u.cfg.RemoteDir, err)
			}
		}
	}
	u.conn = tp
	u.raw = raw
	return nil
}

func (u *FTPUploader) resetLocked() {
	if u.conn != nil {
		_ = u.conn.Close()
		u.conn = nil
		u.raw = nil
	}
}

// Upload 经被动模式 FTP 上传临时文件并在完成后原子改名。
// Upload transfers a file over passive FTP to a temporary name and renames it atomically.
func (u *FTPUploader) Upload(ctx context.Context, localPath, remoteName string) error {
	u.mu.Lock()
	defer u.mu.Unlock()

	if err := u.connectLocked(ctx); err != nil {
		return err
	}
	if u.raw != nil {
		_ = setConnDeadline(ctx, u.raw, u.cfg.IOTimeout)
		ctrl := u.raw
		stopCtrl := context.AfterFunc(ctx, func() { _ = ctrl.SetDeadline(time.Now()) })
		defer func() {
			stopCtrl()
			_ = ctrl.SetDeadline(time.Time{})
		}()
	}

	localFile, err := os.Open(localPath)
	if err != nil {
		return fmt.Errorf("open local file %s: %w", localPath, err)
	}
	defer func() { _ = localFile.Close() }()

	st, err := localFile.Stat()
	if err != nil {
		return err
	}
	localSize := st.Size()

	tmpName := "." + remoteName + ".tmp"
	var offset int64
	if sz, err := u.remoteSizeLocked(tmpName); err == nil && sz > 0 && sz <= localSize {
		offset = sz
	}

	dataAddr, err := u.enterPassiveLocked()
	if err != nil {
		u.resetLocked()
		return err
	}

	if offset > 0 {
		if err := ftpCmd(u.conn, 350, "REST %d", offset); err == nil {
			if _, err := localFile.Seek(offset, io.SeekStart); err != nil {
				return err
			}
		}
	}

	dialer := &net.Dialer{Timeout: u.cfg.DialTimeout}
	dataConn, err := dialer.DialContext(ctx, "tcp", dataAddr)
	if err != nil {
		u.resetLocked()
		return fmt.Errorf("ftp data dial %s: %w", dataAddr, err)
	}
	_ = setConnDeadline(ctx, dataConn, u.cfg.IOTimeout)
	stopData := context.AfterFunc(ctx, func() { _ = dataConn.SetDeadline(time.Now()) })
	defer stopData()

	id, err := u.conn.Cmd("STOR %s", tmpName)
	if err != nil {
		_ = dataConn.Close()
		u.resetLocked()
		return err
	}
	u.conn.StartResponse(id)
	code, msg, err := u.conn.ReadResponse(1)
	u.conn.EndResponse(id)
	if err != nil || (code != 125 && code != 150) {
		_ = dataConn.Close()
		u.resetLocked()
		return fmt.Errorf("ftp stor %s failed (%d %s): %w", tmpName, code, msg, err)
	}

	copyErr := copyWithContext(ctx, dataConn, localFile)
	closeErr := dataConn.Close()
	if copyErr != nil || closeErr != nil {
		u.resetLocked()
		if copyErr != nil {
			return fmt.Errorf("ftp copy %s: %w", remoteName, copyErr)
		}
		return closeErr
	}

	code, msg, err = u.conn.ReadResponse(2)
	if err != nil || (code != 226 && code != 250) {
		u.resetLocked()
		return fmt.Errorf("ftp transfer complete %s (%d %s): %w", remoteName, code, msg, err)
	}

	if err := ftpCmd(u.conn, 350, "RNFR %s", tmpName); err != nil {
		u.resetLocked()
		return fmt.Errorf("ftp rnfr %s: %w", tmpName, err)
	}
	if err := ftpCmd(u.conn, 250, "RNTO %s", remoteName); err != nil {
		u.resetLocked()
		return fmt.Errorf("ftp rnto %s: %w", remoteName, err)
	}
	return nil
}

// Close 关闭 FTP 控制连接。
// Close closes the FTP control connection.
func (u *FTPUploader) Close() error {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.conn != nil {
		_, _ = u.conn.Cmd("QUIT")
	}
	u.resetLocked()
	return nil
}

func (u *FTPUploader) remoteSizeLocked(name string) (int64, error) {
	id, err := u.conn.Cmd("SIZE %s", name)
	if err != nil {
		return 0, err
	}
	u.conn.StartResponse(id)
	_, msg, err := u.conn.ReadResponse(213)
	u.conn.EndResponse(id)
	if err != nil {
		return 0, err
	}
	return strconv.ParseInt(strings.TrimSpace(msg), 10, 64)
}

func (u *FTPUploader) enterPassiveLocked() (string, error) {
	id, err := u.conn.Cmd("PASV")
	if err != nil {
		return "", err
	}
	u.conn.StartResponse(id)
	_, msg, err := u.conn.ReadResponse(227)
	u.conn.EndResponse(id)
	if err != nil {
		return "", fmt.Errorf("ftp pasv: %w", err)
	}
	start := strings.IndexByte(msg, '(')
	end := strings.IndexByte(msg, ')')
	if start < 0 || end <= start {
		return "", fmt.Errorf("invalid pasv response: %q", msg)
	}
	parts := strings.Split(msg[start+1:end], ",")
	if len(parts) != 6 {
		return "", fmt.Errorf("invalid pasv tuple: %q", msg)
	}
	p1, err1 := strconv.Atoi(strings.TrimSpace(parts[4]))
	p2, err2 := strconv.Atoi(strings.TrimSpace(parts[5]))
	if err1 != nil || err2 != nil {
		return "", fmt.Errorf("invalid pasv port: %q", msg)
	}
	peerAddr := u.cfg.Addr
	if u.raw != nil && u.raw.RemoteAddr() != nil {
		peerAddr = u.raw.RemoteAddr().String()
	}
	host, _, err := net.SplitHostPort(peerAddr)
	if err != nil {
		return "", fmt.Errorf("invalid ftp control peer addr %q: %w", peerAddr, err)
	}
	return net.JoinHostPort(host, strconv.Itoa(p1*256+p2)), nil
}

func ftpCmd(tp *textproto.Conn, expect int, format string, args ...any) error {
	id, err := tp.Cmd(format, args...)
	if err != nil {
		return err
	}
	tp.StartResponse(id)
	_, _, err = tp.ReadResponse(expect)
	tp.EndResponse(id)
	return err
}

func ftpCmdOneOf(tp *textproto.Conn, allowed []int, format string, args ...any) (int, error) {
	id, err := tp.Cmd(format, args...)
	if err != nil {
		return 0, err
	}
	tp.StartResponse(id)
	code, msg, err := tp.ReadResponse(0)
	tp.EndResponse(id)
	if err != nil {
		return code, err
	}
	for _, want := range allowed {
		if code == want {
			return code, nil
		}
	}
	return code, fmt.Errorf("unexpected ftp code %d: %s", code, msg)
}
