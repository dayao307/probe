// author : devin_ai

package ctlmon

import (
	"net"
	"os"
)

// sdNotify 向 systemd 发送通知（Type=notify 与 WatchdogSec）；未设置 NOTIFY_SOCKET 时不做任何事。
// sdNotify sends a systemd notification (Type=notify, WatchdogSec); a no-op without NOTIFY_SOCKET.
func sdNotify(state string) error {
	addr := os.Getenv("NOTIFY_SOCKET")
	if addr == "" {
		return nil
	}
	if addr[0] == '@' {
		addr = "\x00" + addr[1:]
	}
	conn, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: addr, Net: "unixgram"})
	if err != nil {
		return err
	}
	defer conn.Close()
	_, err = conn.Write([]byte(state))
	return err
}
