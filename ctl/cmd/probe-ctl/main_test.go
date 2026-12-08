package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"github.com/dayao307/probe/ctl/internal/ctlconfig"
)

type fakeStore struct {
	called string
	err    error
}

func (f *fakeStore) Init(context.Context) error {
	f.called = "init"
	return f.err
}

func (f *fakeStore) Save(_ context.Context, _ string, data []byte) (int64, error) {
	f.called = "save:" + string(data)
	return 11, f.err
}

func (f *fakeStore) Current(context.Context, string) (ctlconfig.Active, error) {
	f.called = "show"
	return ctlconfig.Active{Version: 11}, f.err
}

func (f *fakeStore) Apply(_ context.Context, _ string, id int64, _ ctlconfig.Transport) (ctlconfig.Active, error) {
	f.called = "apply"
	return ctlconfig.Active{Version: id}, f.err
}

func (f *fakeStore) Rollback(context.Context, string, ctlconfig.Transport) (ctlconfig.Active, error) {
	f.called = "rollback"
	return ctlconfig.Active{Version: 11}, f.err
}

func (f *fakeStore) Reconcile(context.Context, string, ctlconfig.Transport) (ctlconfig.Active, error) {
	f.called = "reconcile"
	return ctlconfig.Active{Version: 11}, f.err
}

func TestCommandDispatch(t *testing.T) {
	file := filepath.Join(t.TempDir(), "runtime.conf")
	if err := os.WriteFile(file, []byte("payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewJSONHandler(io.Discard, nil))
	for _, tc := range []struct {
		args []string
		call string
	}{
		{[]string{"init"}, "init"}, {[]string{"save", file}, "save:payload"},
		{[]string{"show"}, "show"}, {[]string{"apply", "11"}, "apply"},
		{[]string{"rollback"}, "rollback"}, {[]string{"reconcile"}, "reconcile"},
	} {
		t.Run(tc.args[0], func(t *testing.T) {
			cmd, err := parse(append([]string{"-socket", "/run/probe/dp.sock"}, tc.args...), io.Discard)
			if err != nil {
				t.Fatal(err)
			}
			f := &fakeStore{}
			if err := cmd.execute(context.Background(), f, log); err != nil || f.called != tc.call {
				t.Fatalf("调用 %q，期望 %q，错误 %v", f.called, tc.call, err)
			}
		})
	}
	f := &fakeStore{err: errors.New("database failed")}
	if err := (command{name: "rollback"}).execute(context.Background(), f, log); !errors.Is(err, f.err) {
		t.Fatalf("未返回存储错误: %v", err)
	}
	if _, err := readConfig(filepath.Dir(file)); err == nil {
		t.Fatal("未拒绝目录")
	}
	if _, err := readConfig(file + ".missing"); err == nil {
		t.Fatal("未拒绝不存在的文件")
	}
	if err := run(context.Background(), []string{"init"}, "invalid", log); err == nil {
		t.Fatal("未拒绝无效连接地址")
	}
}

func TestInvalidCommandArgs(t *testing.T) {
	for _, args := range [][]string{
		nil, {"-help"}, {"-timeout", "0s", "init"}, {"bad"}, {"save"},
		{"apply"}, {"apply", "-1"}, {"init", "extra"}, {"show"},
		{"-socket", "/run/../dp.sock", "show"},
	} {
		if cmd, err := parse(args, io.Discard); err == nil {
			t.Fatalf("无效参数被接受: %+v", cmd)
		}
	}
}
