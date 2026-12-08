// author : devin_ai

package ctlupgrade

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"syscall"
)

const (
	requestLimit = 256
	replyLimit   = 32 << 10
)

// LibraryAdapter 使用待评审协议；只能连接显式指定的联调套接字。
// LibraryAdapter uses the proposed protocol on an explicitly configured integration socket.
func LibraryAdapter(socket string) func(context.Context, Kind, string) error {
	return func(ctx context.Context, kind Kind, path string) error {
		if kind != Rules && kind != Feature && kind != Intel {
			return errors.New("invalid library activation kind")
		}
		deadline, ok := ctx.Deadline()
		if !ok {
			return errors.New("library activation requires a deadline")
		}
		raw, err := json.Marshal(path)
		if err != nil {
			return fmt.Errorf("encode upgrade artifact path: %w", err)
		}
		request := fmt.Sprintf("library activate %s %s\n", kind, raw)
		if len(request) > requestLimit {
			return errors.New("library activation request exceeds protocol line limit")
		}
		conn, err := (&net.Dialer{}).DialContext(ctx, "unix", socket)
		if err != nil {
			return fmt.Errorf("connect library adapter: %w", err)
		}
		defer conn.Close()
		cancelIO := context.AfterFunc(ctx, func() { _ = conn.Close() })
		defer cancelIO()
		if err := conn.SetDeadline(deadline); err != nil {
			return fmt.Errorf("set library adapter deadline: %w", err)
		}
		if _, err := conn.Write([]byte(request)); err != nil {
			return fmt.Errorf("send library activation: %w", err)
		}
		line, err := bufio.NewReaderSize(conn, replyLimit).ReadSlice('\n')
		if err != nil {
			return fmt.Errorf("read library activation reply: %w", err)
		}
		var reply struct {
			OK *bool `json:"ok"`
		}
		if err := json.Unmarshal(line, &reply); err != nil {
			return fmt.Errorf("decode library activation reply: %w", err)
		}
		if reply.OK == nil {
			return errors.New("library activation reply is missing ok")
		}
		if !*reply.OK {
			return errors.New("library activation rejected by adapter")
		}
		return nil
	}
}

// ProgramAdapter 运行可信部署钩子，钩子成功表示重启且健康检查通过。
// ProgramAdapter runs a trusted deployment hook whose success acknowledges restart and health.
func ProgramAdapter(hook string) func(context.Context, Kind, string) error {
	return func(ctx context.Context, kind Kind, path string) error {
		if kind != Program {
			return errors.New("invalid program activation kind")
		}
		if _, ok := ctx.Deadline(); !ok {
			return errors.New("program activation requires a deadline")
		}
		cmd := exec.CommandContext(ctx, hook, path)
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		cmd.Cancel = func() error {
			if err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL); errors.Is(err, syscall.ESRCH) {
				return os.ErrProcessDone
			} else {
				return err
			}
		}
		if err := cmd.Run(); err != nil {
			return errors.Join(fmt.Errorf("program activation hook: %w", err), ctx.Err())
		}
		return nil
	}
}
