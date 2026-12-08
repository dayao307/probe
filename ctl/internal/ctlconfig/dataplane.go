package ctlconfig

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

const (
	inlineLimit   = 64 << 10
	responseLimit = 32 << 10
	MaxConfigSize = 8 << 20
)

type DataPlane struct {
	Socket string
	SHMDir string
}

func Validate(payload []byte) error {
	if len(payload) == 0 || len(payload) > MaxConfigSize || bytes.IndexByte(payload, 0) >= 0 {
		return fmt.Errorf("配置须非空、无 NUL，且不超过 %d 字节", MaxConfigSize)
	}
	missing := map[string]bool{
		"runtime.flow_timeout_s":  true,
		"runtime.max_parse_bytes": true,
		"runtime.max_event_tlvs":  true,
		"runtime.flags":           true,
	}
	for len(payload) != 0 {
		var raw []byte
		raw, payload, _ = bytes.Cut(payload, []byte{'\n'})
		line := bytes.Trim(raw, " \t\r")
		if len(line) == 0 || line[0] == '#' {
			continue
		}
		key, _, ok := bytes.Cut(line, []byte{'='})
		name := string(bytes.Trim(key, " \t"))
		if !ok || !missing[name] {
			return fmt.Errorf("只允许配置快照中的四个 runtime 键，且每个须恰好出现一次")
		}
		delete(missing, name)
	}
	if len(missing) != 0 {
		return fmt.Errorf("配置快照缺少 %d 个 runtime 键", len(missing))
	}
	return nil
}

func (d DataPlane) Apply(ctx context.Context, payload []byte) (uint32, error) {
	if err := Validate(payload); err != nil {
		return 0, err
	}
	deadline, ok := ctx.Deadline()
	if !ok {
		return 0, fmt.Errorf("数据面操作必须设置截止时间")
	}
	request := fmt.Appendf(nil, "config load %d\n", len(payload))
	if len(payload) <= inlineLimit {
		request = append(request, payload...)
	} else {
		if d.SHMDir == "" {
			return 0, fmt.Errorf("T20 v2 不支持超过 %d 字节的配置；未启用共享内存适配器", inlineLimit)
		}
		path, err := stageObject(d.SHMDir, payload)
		if err != nil {
			return 0, err
		}
		defer removeObject(path)
		request = fmt.Appendf(nil, "config load-shm %d %x %s\n", len(payload), sha256.Sum256(payload), path)
		if len(request) > 256 {
			return 0, fmt.Errorf("共享内存引用超过控制协议行上限")
		}
	}
	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", d.Socket)
	if err != nil {
		return 0, fmt.Errorf("连接数据面套接字: %w", err)
	}
	defer conn.Close()
	cancelIO := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer cancelIO()
	if err := conn.SetDeadline(deadline); err != nil {
		return 0, fmt.Errorf("设置数据面 I/O 截止时间: %w", err)
	}
	if _, err := conn.Write(request); err != nil {
		return 0, fmt.Errorf("发送数据面配置: %w", err)
	}
	line, err := bufio.NewReaderSize(conn, responseLimit).ReadSlice('\n')
	if err != nil {
		return 0, fmt.Errorf("读取数据面响应: %w", err)
	}
	var reply struct {
		OK      *bool  `json:"ok"`
		Error   string `json:"error"`
		Version uint32 `json:"version"`
	}
	if err := json.Unmarshal(line, &reply); err != nil {
		return 0, fmt.Errorf("解码数据面响应: %w", err)
	}
	if reply.OK == nil {
		return 0, fmt.Errorf("数据面响应缺少 ok 字段")
	}
	if !*reply.OK {
		return 0, fmt.Errorf("数据面拒绝配置: %s", reply.Error)
	}
	if reply.Version == 0 {
		return 0, fmt.Errorf("数据面成功响应缺少有效版本")
	}
	return reply.Version, nil
}

func stageObject(dir string, payload []byte) (string, error) {
	if !filepath.IsAbs(dir) || strings.ContainsAny(dir, " \t\r\n") {
		return "", fmt.Errorf("共享内存目录必须是无空白的绝对路径")
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return "", fmt.Errorf("检查共享内存目录: %w", err)
	}
	if !info.IsDir() || info.Mode().Perm() != 0o700 {
		return "", fmt.Errorf("共享内存目录必须是权限 0700 的真实目录")
	}
	var fs unix.Statfs_t
	if err := unix.Statfs(dir, &fs); err != nil {
		return "", fmt.Errorf("检查共享内存文件系统: %w", err)
	}
	if fs.Type != unix.TMPFS_MAGIC {
		return "", fmt.Errorf("共享内存目录必须位于 tmpfs")
	}
	f, err := os.CreateTemp(dir, "probe-ctl-*")
	if err != nil {
		return "", fmt.Errorf("创建共享内存对象: %w", err)
	}
	_, writeErr := f.Write(payload)
	closeErr := f.Close()
	if writeErr != nil || closeErr != nil {
		removeObject(f.Name())
		if writeErr != nil {
			return "", fmt.Errorf("写入共享内存对象: %w", writeErr)
		}
		return "", fmt.Errorf("关闭共享内存对象: %w", closeErr)
	}
	return f.Name(), nil
}

func removeObject(path string) {
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		slog.Warn("清理共享内存对象失败", "path", path, "error", err)
	}
}
