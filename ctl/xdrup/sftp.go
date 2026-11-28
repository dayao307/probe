package xdrup

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"path"
	"sync"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// Uploader 抽象远端文件传输协议（SFTP / FTP）。
// Uploader abstracts remote file transfer backends (SFTP / FTP).
type Uploader interface {
	Upload(ctx context.Context, localPath, remoteName string) error
	Close() error
}

// SFTPConfig 定义 SFTP 上传连接参数。
// SFTPConfig holds SFTP client connection parameters.
type SFTPConfig struct {
	Addr                  string
	User                  string
	Password              string
	PrivateKeyPath        string
	RemoteDir             string
	DialTimeout           time.Duration
	IOTimeout             time.Duration
	KnownHostsPath        string
	InsecureIgnoreHostKey bool
	HostKeyCallback       ssh.HostKeyCallback
}

// SFTPUploader 基于 golang.org/x/crypto/ssh 与 pkg/sftp 实现断连重连、断点续传与原子改名。
// SFTPUploader implements SFTP upload with reconnect, partial-file resume, and atomic rename.
type SFTPUploader struct {
	cfg SFTPConfig

	mu      sync.Mutex
	rawConn net.Conn
	sshConn *ssh.Client
	client  *sftp.Client
}

// NewSFTPUploader 创建 SFTP 上传客户端。
// NewSFTPUploader creates an SFTP uploader.
func NewSFTPUploader(cfg SFTPConfig) *SFTPUploader {
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = 10 * time.Second
	}
	if cfg.IOTimeout <= 0 {
		cfg.IOTimeout = 30 * time.Second
	}
	if cfg.RemoteDir == "" {
		cfg.RemoteDir = "."
	}
	return &SFTPUploader{cfg: cfg}
}

func (u *SFTPUploader) connectLocked(ctx context.Context) error {
	if u.client != nil {
		return nil
	}
	var auths []ssh.AuthMethod
	if u.cfg.PrivateKeyPath != "" {
		keyBytes, err := os.ReadFile(u.cfg.PrivateKeyPath)
		if err != nil {
			return fmt.Errorf("read private key: %w", err)
		}
		signer, err := ssh.ParsePrivateKey(keyBytes)
		if err != nil {
			return fmt.Errorf("parse private key: %w", err)
		}
		auths = append(auths, ssh.PublicKeys(signer))
	}
	if u.cfg.Password != "" {
		auths = append(auths, ssh.Password(u.cfg.Password))
	}
	hostKeyCb := u.cfg.HostKeyCallback
	if hostKeyCb == nil {
		if u.cfg.KnownHostsPath != "" {
			var err error
			hostKeyCb, err = knownhosts.New(u.cfg.KnownHostsPath)
			if err != nil {
				return fmt.Errorf("load known_hosts %s: %w", u.cfg.KnownHostsPath, err)
			}
		} else if u.cfg.InsecureIgnoreHostKey {
			hostKeyCb = ssh.InsecureIgnoreHostKey()
		} else {
			return fmt.Errorf("sftp host key verification required: configure HostKeyCallback or KnownHostsPath")
		}
	}

	sshCfg := &ssh.ClientConfig{
		User:            u.cfg.User,
		Auth:            auths,
		HostKeyCallback: hostKeyCb,
		Timeout:         u.cfg.DialTimeout,
	}

	dialer := &net.Dialer{Timeout: u.cfg.DialTimeout}
	rawConn, err := dialer.DialContext(ctx, "tcp", u.cfg.Addr)
	if err != nil {
		return fmt.Errorf("sftp dial %s: %w", u.cfg.Addr, err)
	}

	_ = setConnDeadline(ctx, rawConn, u.cfg.DialTimeout)
	stopCancel := context.AfterFunc(ctx, func() { _ = rawConn.SetDeadline(time.Now()) })
	cc, chans, reqs, err := ssh.NewClientConn(rawConn, u.cfg.Addr, sshCfg)
	if err != nil {
		stopCancel()
		_ = rawConn.Close()
		return fmt.Errorf("ssh handshake %s: %w", u.cfg.Addr, err)
	}
	sshClient := ssh.NewClient(cc, chans, reqs)
	sftpClient, err := sftp.NewClient(sshClient)
	stopCancel()
	if err != nil {
		_ = sshClient.Close()
		return fmt.Errorf("sftp subsystem %s: %w", u.cfg.Addr, err)
	}
	_ = rawConn.SetDeadline(time.Time{})

	u.rawConn = rawConn
	u.sshConn = sshClient
	u.client = sftpClient
	return nil
}

func (u *SFTPUploader) resetLocked() {
	if u.client != nil {
		_ = u.client.Close()
		u.client = nil
	}
	if u.sshConn != nil {
		_ = u.sshConn.Close()
		u.sshConn = nil
	}
	u.rawConn = nil
}

// Upload 将本地文件先写远端临时名（支持断点续传），校验大小后原子改名为目标文件名。
// Upload transfers a file to a remote temporary name (resuming if present) then atomically renames.
func (u *SFTPUploader) Upload(ctx context.Context, localPath, remoteName string) error {
	u.mu.Lock()
	defer u.mu.Unlock()

	if err := u.connectLocked(ctx); err != nil {
		return err
	}
	if u.rawConn != nil {
		_ = setConnDeadline(ctx, u.rawConn, u.cfg.IOTimeout)
		raw := u.rawConn
		stopCancel := context.AfterFunc(ctx, func() { _ = raw.SetDeadline(time.Now()) })
		defer func() {
			stopCancel()
			_ = raw.SetDeadline(time.Time{})
		}()
	}

	localFile, err := os.Open(localPath)
	if err != nil {
		return fmt.Errorf("open local file %s: %w", localPath, err)
	}
	defer func() { _ = localFile.Close() }()

	localStat, err := localFile.Stat()
	if err != nil {
		return fmt.Errorf("stat local file %s: %w", localPath, err)
	}
	localSize := localStat.Size()

	if u.cfg.RemoteDir != "" && u.cfg.RemoteDir != "." {
		if err := u.client.MkdirAll(u.cfg.RemoteDir); err != nil {
			u.resetLocked()
			return fmt.Errorf("sftp mkdir %s: %w", u.cfg.RemoteDir, err)
		}
	}

	tmpPath := path.Join(u.cfg.RemoteDir, "."+remoteName+".tmp")
	finalPath := path.Join(u.cfg.RemoteDir, remoteName)

	var offset int64
	flags := os.O_WRONLY | os.O_CREATE
	if st, err := u.client.Stat(tmpPath); err == nil {
		if st.Size() > 0 && st.Size() <= localSize {
			offset = st.Size()
		} else {
			flags |= os.O_TRUNC
		}
	} else {
		flags |= os.O_TRUNC
	}

	rf, err := u.client.OpenFile(tmpPath, flags)
	if err != nil {
		u.resetLocked()
		return fmt.Errorf("sftp open %s: %w", tmpPath, err)
	}

	if offset > 0 {
		if _, err := localFile.Seek(offset, io.SeekStart); err != nil {
			_ = rf.Close()
			return fmt.Errorf("seek local %s: %w", localPath, err)
		}
		if _, err := rf.Seek(offset, io.SeekStart); err != nil {
			_ = rf.Close()
			u.resetLocked()
			return fmt.Errorf("seek remote %s: %w", tmpPath, err)
		}
	}

	if err := copyWithContext(ctx, rf, localFile); err != nil {
		_ = rf.Close()
		u.resetLocked()
		return fmt.Errorf("sftp copy %s: %w", remoteName, err)
	}
	if err := rf.Close(); err != nil {
		u.resetLocked()
		return fmt.Errorf("sftp close %s: %w", tmpPath, err)
	}

	rst, err := u.client.Stat(tmpPath)
	if err != nil {
		u.resetLocked()
		return fmt.Errorf("sftp stat %s: %w", tmpPath, err)
	}
	if rst.Size() != localSize {
		u.resetLocked()
		return fmt.Errorf("sftp size mismatch for %s: remote=%d local=%d", remoteName, rst.Size(), localSize)
	}

	if err := u.client.PosixRename(tmpPath, finalPath); err != nil {
		if rerr := u.client.Rename(tmpPath, finalPath); rerr != nil {
			backupPath := path.Join(u.cfg.RemoteDir, "."+remoteName+".bak")
			_ = u.client.Remove(backupPath)
			if berr := u.client.Rename(finalPath, backupPath); berr != nil {
				u.resetLocked()
				return fmt.Errorf("sftp rename %s -> %s: %w", tmpPath, finalPath, rerr)
			}
			if rerr2 := u.client.Rename(tmpPath, finalPath); rerr2 != nil {
				_ = u.client.Rename(backupPath, finalPath)
				u.resetLocked()
				return fmt.Errorf("sftp rename %s -> %s: %w", tmpPath, finalPath, rerr2)
			}
			_ = u.client.Remove(backupPath)
		}
	}
	return nil
}

// Close 关闭 SFTP 与 SSH 连接。
// Close terminates SFTP and SSH connections.
func (u *SFTPUploader) Close() error {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.resetLocked()
	return nil
}

func copyWithContext(ctx context.Context, dst io.Writer, src io.Reader) error {
	buf := make([]byte, 32*1024)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		n, rerr := src.Read(buf)
		if n > 0 {
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return werr
			}
		}
		if rerr == io.EOF {
			return nil
		}
		if rerr != nil {
			return rerr
		}
	}
}
