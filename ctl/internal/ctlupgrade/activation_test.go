// author : devin_ai

package ctlupgrade

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLibraryAdapter(t *testing.T) {
	for _, tc := range []struct {
		kind Kind
		path string
		line string
		out  string
		err  string
	}{
		{Feature, "/a b", "library activate feature \"/a b\"\n", "{\"ok\":true}\n", ""},
		{Intel, "", "library activate intel \"\"\n", "{\"ok\":false,\"error\":\"mock rejected\"}\n", "rejected"},
		{Rules, "/a", "library activate rules \"/a\"\n", "{}\n", "missing ok"},
		{Intel, "/a", "library activate intel \"/a\"\n", "bad\n", "decode"},
	} {
		t.Run(tc.err, func(t *testing.T) {
			socket := filepath.Join(t.TempDir(), "mock")
			ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			server := make(chan error, 1)
			go func() {
				conn, err := ln.AcceptUnix()
				if err != nil {
					server <- err
					return
				}
				defer conn.Close()
				if err := conn.SetDeadline(time.Now().Add(time.Second)); err != nil {
					server <- err
					return
				}
				line, err := bufio.NewReader(conn).ReadString('\n')
				if err != nil || line != tc.line {
					server <- fmt.Errorf("request = %q, want %q, err = %v", line, tc.line, err)
					return
				}
				_, err = io.WriteString(conn, tc.out)
				server <- err
			}()
			err = LibraryAdapter(socket)(deadline(t), tc.kind, tc.path)
			if tc.err == "" && err != nil || tc.err != "" && (err == nil || !strings.Contains(err.Error(), tc.err)) {
				t.Fatalf("activation error = %v, want %q", err, tc.err)
			}
			if err := <-server; err != nil {
				t.Fatal(err)
			}
		})
	}
}
