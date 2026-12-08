package ctlconfig

import (
	"context"
	"errors"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func docker(t *testing.T, timeout time.Duration, args ...string) (string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	output, err := exec.CommandContext(ctx, "docker", args...).Output()
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return strings.TrimSpace(string(exitErr.Stderr)), err
	}
	return strings.TrimSpace(string(output)), err
}

func TestDockerOutputExcludesPullProgress(t *testing.T) {
	bin := t.TempDir()
	t.Setenv("PATH", bin)
	const script = "#!/bin/sh\nprintf '拉取镜像\\n' >&2\nprintf 'container-id\\n'\n"
	if err := os.WriteFile(filepath.Join(bin, "docker"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	if out, err := docker(t, time.Second, "run"); err != nil || out != "container-id" {
		t.Fatalf("容器 ID 包含其他输出: %q, %v", out, err)
	}
}

func testPostgres(t *testing.T, isolation string) *Store {
	t.Helper()
	switch os.Getenv("PROBE_CTL_TEST_POSTGRES") {
	case "0":
		t.Skip("已禁用 PostgreSQL Docker 集成测试")
	}
	required := os.Getenv("PROBE_CTL_TEST_POSTGRES") == "1"
	if output, err := docker(t, 5*time.Second, "info", "--format", "{{.ServerVersion}}"); err != nil {
		if required {
			t.Fatalf("Docker 不可用: %v: %s", err, output)
		}
		t.Skipf("Docker 不可用: %v", err)
	}
	id, err := docker(t, 90*time.Second, "run", "-d", "--rm",
		"-p", "127.0.0.1::5432", "-e", "POSTGRES_PASSWORD=probe_test", "postgres:16-alpine")
	if err != nil {
		if required {
			t.Fatalf("启动 PostgreSQL 容器失败: %v: %s", err, id)
		}
		t.Skipf("无法启动 PostgreSQL 容器: %v: %s", err, id)
	}
	t.Cleanup(func() { _, _ = docker(t, 10*time.Second, "rm", "-f", id) })
	addr, err := docker(t, 5*time.Second, "port", id, "5432/tcp")
	if err != nil {
		t.Fatalf("获取容器端口失败: %v: %s", err, addr)
	}
	dsn := "postgres://postgres:probe_test@" + addr + "/postgres?sslmode=disable"
	if isolation != "" {
		dsn += "&default_transaction_isolation=" + url.QueryEscape(isolation)
	}
	store, err := OpenStore(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	for {
		attempt, stop := context.WithTimeout(ctx, time.Second)
		err := store.db.PingContext(attempt)
		stop()
		if err == nil {
			return store
		}
		select {
		case <-ctx.Done():
			t.Fatalf("PostgreSQL 未就绪: %v", err)
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func TestDockerPostgresPublishRollback(t *testing.T) {
	store := testPostgres(t, "")
	dir := tmpfs(t)
	first, second, rejected := config("1"), largeConfig(), config("65536")
	path := socketMock(t, dir,
		exchange{first, false, "{\"ok\":true,\"version\":2}\n"},
		exchange{second, true, "{\"ok\":true,\"version\":3}\n"},
		exchange{rejected, false, "{\"ok\":false,\"error\":\"invalid flags\",\"version\":3}\n"},
		exchange{first, false, "{\"ok\":true,\"version\":4}\n"},
		exchange{first, false, "{\"ok\":true,\"version\":5}\n"})
	dp := DataPlane{Socket: path, SHMDir: dir}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := store.Init(ctx); err != nil {
		t.Fatal(err)
	}
	if err := store.Init(ctx); err != nil {
		t.Fatalf("重复初始化: %v", err)
	}
	if got, err := store.Current(ctx, path); got != (Active{}) || err != nil {
		t.Fatalf("未下发状态: %+v, %v", got, err)
	}
	if _, err := store.Reconcile(ctx, path, dp); err == nil {
		t.Fatal("没有当前版本仍重新下发")
	}
	if _, err := store.Rollback(ctx, path, dp); err == nil {
		t.Fatal("没有上一版本仍尝试回滚")
	}
	save := func(payload []byte) int64 {
		t.Helper()
		id, err := store.Save(ctx, path, payload)
		if err != nil || id <= 0 {
			t.Fatalf("保存: %d, %v", id, err)
		}
		return id
	}
	v1, v2, bad := save(first), save(second), save(rejected)
	if v1 >= v2 || v2 >= bad {
		t.Fatalf("版本号未递增: %d, %d, %d", v1, v2, bad)
	}
	if _, err := store.Save(ctx, path, nil); err == nil {
		t.Fatal("保存时未拒绝不完整配置")
	}
	if _, err := store.Apply(ctx, path, -1, dp); err == nil {
		t.Fatal("未拒绝无效版本号")
	}
	if _, err := store.Apply(ctx, path+"-other", v2, dp); err == nil {
		t.Fatal("跨实例版本未被隔离")
	}
	if got, err := store.Apply(ctx, path, v1, dp); err != nil || got != (Active{Version: v1, DPVersion: 2}) {
		t.Fatalf("首次发布: %+v, %v", got, err)
	}
	if got, err := store.Apply(ctx, path, v2, dp); err != nil || got != (Active{Version: v2, Previous: v1, DPVersion: 3}) {
		t.Fatalf("大配置发布: %+v, %v", got, err)
	}
	if _, err := store.Apply(ctx, path, bad, dp); err == nil {
		t.Fatal("数据面拒绝后仍认为下发成功")
	}
	if got, err := store.Current(ctx, path); err != nil || got != (Active{Version: v2, Previous: v1, DPVersion: 3}) {
		t.Fatalf("拒绝后生效记录改变: %+v, %v", got, err)
	}
	if got, err := store.Rollback(ctx, path, dp); err != nil || got != (Active{Version: v1, Previous: v2, DPVersion: 4}) {
		t.Fatalf("回滚: %+v, %v", got, err)
	}
	if got, err := store.Reconcile(ctx, path, dp); err != nil || got != (Active{Version: v1, Previous: v2, DPVersion: 5}) {
		t.Fatalf("重新下发: %+v, %v", got, err)
	}
}

type transportFunc func(context.Context, []byte) (uint32, error)

func (f transportFunc) Apply(ctx context.Context, payload []byte) (uint32, error) {
	return f(ctx, payload)
}

func TestDockerPostgresConcurrentApply(t *testing.T) {
	s := testPostgres(t, "repeatable read")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	const instance = "concurrent"
	if err := s.Init(ctx); err != nil {
		t.Fatal(err)
	}
	var isolation string
	if err := s.db.QueryRowContext(ctx, "SHOW default_transaction_isolation").Scan(&isolation); err != nil || isolation != "repeatable read" {
		t.Fatalf("会话默认隔离级别 = %q, %v", isolation, err)
	}
	v1, err := s.Save(ctx, instance, config("1"))
	if err != nil {
		t.Fatal(err)
	}
	v2, err := s.Save(ctx, instance, config("2"))
	if err != nil {
		t.Fatal(err)
	}

	firstEntered, releaseFirst := make(chan struct{}), make(chan struct{})
	firstDone, secondDone := make(chan error, 1), make(chan error, 1)
	go func() {
		_, err := s.Apply(ctx, instance, v1, transportFunc(func(ctx context.Context, _ []byte) (uint32, error) {
			close(firstEntered)
			select {
			case <-releaseFirst:
				return 2, nil
			case <-ctx.Done():
				return 0, ctx.Err()
			}
		}))
		firstDone <- err
	}()
	select {
	case <-firstEntered:
	case err := <-firstDone:
		t.Fatalf("第一次下发未到达数据面: %v", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}

	go func() {
		_, err := s.Apply(ctx, instance, v2, transportFunc(func(context.Context, []byte) (uint32, error) {
			return 3, nil
		}))
		secondDone <- err
	}()
	// 确认第二笔事务已在 PostgreSQL 等锁，而非等到第一笔提交后才开始。
	for {
		var waiting bool
		err := s.db.QueryRowContext(ctx,
			"SELECT EXISTS (SELECT 1 FROM pg_locks WHERE locktype = 'advisory' AND NOT granted)").Scan(&waiting)
		if err != nil {
			t.Fatalf("查询等待锁的事务: %v", err)
		}
		if waiting {
			break
		}
		select {
		case err := <-secondDone:
			t.Fatalf("第二次下发在第一笔提交前结束: %v", err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(20 * time.Millisecond):
		}
	}
	close(releaseFirst)
	if err := <-firstDone; err != nil {
		t.Fatalf("第一次下发: %v", err)
	}
	if err := <-secondDone; err != nil {
		t.Fatalf("第二次下发: %v", err)
	}
	if got, err := s.Current(ctx, instance); err != nil || got != (Active{Version: v2, Previous: v1, DPVersion: 3}) {
		t.Fatalf("生效记录与按序下发结果不一致: %+v, %v", got, err)
	}
}

func TestOpenStoreInvalidURI(t *testing.T) {
	for _, dsn := range []string{"", "postgres://%z", "postgres://db?bad=%z"} {
		if _, err := OpenStore(dsn); err == nil {
			t.Fatal("接受了无效 URI")
		}
	}
}
