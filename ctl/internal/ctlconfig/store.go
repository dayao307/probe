package ctlconfig

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"

	"github.com/lib/pq"
)

const schema = `
CREATE TABLE IF NOT EXISTS probe_ctl_config_version (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    instance text NOT NULL,
    payload bytea NOT NULL,
    UNIQUE (instance, id)
);
CREATE TABLE IF NOT EXISTS probe_ctl_config_active (
    instance text PRIMARY KEY,
    current_id bigint NOT NULL,
    previous_id bigint,
    dp_version bigint NOT NULL CHECK (dp_version > 0),
    FOREIGN KEY (instance, current_id) REFERENCES probe_ctl_config_version (instance, id),
    FOREIGN KEY (instance, previous_id) REFERENCES probe_ctl_config_version (instance, id)
);`

type Store struct {
	db *sql.DB
}

type Active struct {
	Version   int64
	Previous  int64
	DPVersion uint32
}

type Transport interface {
	Apply(context.Context, []byte) (uint32, error)
}

func OpenStore(dsn string) (*Store, error) {
	u, err := url.Parse(dsn)
	if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") {
		return nil, errors.New("PostgreSQL 连接配置必须是 postgres:// 或 postgresql:// URI")
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return nil, errors.New("PostgreSQL URI 查询参数无效")
	}
	q.Set("connect_timeout", "3")
	u.RawQuery = q.Encode()
	connector, err := pq.NewConnector(u.String())
	if err != nil {
		return nil, errors.New("无法初始化 PostgreSQL 连接配置")
	}
	return &Store{db: sql.OpenDB(connector)}, nil
}

func (s *Store) Close() error { return s.db.Close() }

func (s *Store) Init(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx, schema); err != nil {
		return fmt.Errorf("初始化 PostgreSQL 配置表: %w", err)
	}
	return nil
}

func (s *Store) Save(ctx context.Context, instance string, payload []byte) (int64, error) {
	if err := Validate(payload); err != nil {
		return 0, err
	}
	var id int64
	err := s.db.QueryRowContext(ctx, `
INSERT INTO probe_ctl_config_version (instance, payload) VALUES ($1, $2) RETURNING id`,
		instance, payload).Scan(&id)
	if err != nil {
		return 0, fmt.Errorf("保存配置版本: %w", err)
	}
	return id, nil
}

type querier interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func current(ctx context.Context, db querier, instance string) (Active, error) {
	var a Active
	err := db.QueryRowContext(ctx, `
SELECT current_id, COALESCE(previous_id, 0), dp_version
FROM probe_ctl_config_active WHERE instance = $1`, instance).Scan(&a.Version, &a.Previous, &a.DPVersion)
	if errors.Is(err, sql.ErrNoRows) {
		return Active{}, nil
	}
	if err != nil {
		return Active{}, fmt.Errorf("查询当前配置版本: %w", err)
	}
	return a, nil
}

func (s *Store) Current(ctx context.Context, instance string) (Active, error) {
	return current(ctx, s.db, instance)
}

func (s *Store) Apply(ctx context.Context, instance string, id int64, dp Transport) (Active, error) {
	if id <= 0 {
		return Active{}, errors.New("配置版本必须为正数")
	}
	return s.activate(ctx, instance, id, false, dp)
}

func (s *Store) Rollback(ctx context.Context, instance string, dp Transport) (Active, error) {
	return s.activate(ctx, instance, 0, true, dp)
}

func (s *Store) Reconcile(ctx context.Context, instance string, dp Transport) (Active, error) {
	return s.activate(ctx, instance, 0, false, dp)
}

func (s *Store) activate(ctx context.Context, instance string, id int64, rollback bool, dp Transport) (Active, error) {
	if _, ok := ctx.Deadline(); !ok {
		return Active{}, errors.New("下发事务必须设置截止时间")
	}
	// 等锁后的查询必须取得新快照，才能读到上一笔事务提交的生效版本。
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return Active{}, fmt.Errorf("启动配置下发事务: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", instance); err != nil {
		return Active{}, fmt.Errorf("锁定实例配置下发事务: %w", err)
	}
	active, err := current(ctx, tx, instance)
	if err != nil {
		return Active{}, err
	}
	if rollback {
		id = active.Previous
		if id == 0 {
			return Active{}, errors.New("没有可回滚的上一版本")
		}
	} else if id == 0 {
		id = active.Version
		if id == 0 {
			return Active{}, errors.New("没有可重新下发的当前版本")
		}
	}
	var payload []byte
	if err := tx.QueryRowContext(ctx, `
SELECT payload FROM probe_ctl_config_version WHERE instance = $1 AND id = $2`, instance, id).Scan(&payload); err != nil {
		return Active{}, fmt.Errorf("读取实例的配置版本 %d: %w", id, err)
	}
	dpVersion, err := dp.Apply(ctx, payload)
	if err != nil {
		return Active{}, fmt.Errorf("下发配置版本 %d（数据库未切换）: %w", id, err)
	}
	if id != active.Version {
		active.Previous = active.Version
	}
	active.Version, active.DPVersion = id, dpVersion
	if _, err := tx.ExecContext(ctx, `
INSERT INTO probe_ctl_config_active (instance, current_id, previous_id, dp_version)
VALUES ($1, $2, NULLIF($3::bigint, 0), $4)
ON CONFLICT (instance) DO UPDATE SET
  current_id = EXCLUDED.current_id, previous_id = EXCLUDED.previous_id, dp_version = EXCLUDED.dp_version`,
		instance, active.Version, active.Previous, active.DPVersion); err != nil {
		return Active{}, fmt.Errorf("数据面已确认版本 %d，但保存生效记录失败: %w", id, err)
	}
	if err := tx.Commit(); err != nil {
		return Active{}, fmt.Errorf("数据面已确认版本 %d，但提交生效记录结果未知: %w", id, err)
	}
	return active, nil
}
