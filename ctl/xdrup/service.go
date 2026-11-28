package xdrup

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// RetentionPolicy 定义上传成功后本地话单文件的保留策略。
// RetentionPolicy controls how local xDR files are handled after upload succeeds.
type RetentionPolicy string

const (
	RetentionDelete RetentionPolicy = "delete"
	RetentionKeep   RetentionPolicy = "keep"
	RetentionTTL    RetentionPolicy = "ttl"
)

// Config 定义 probe-xdr-up 服务运行参数。
// Config configures the probe-xdr-up uploader service.
type Config struct {
	WatchDir       string
	ScanInterval   time.Duration
	InitialBackoff time.Duration
	MaxBackoff     time.Duration
	MaxRetries     int
	Retention      RetentionPolicy
	RetentionTTL   time.Duration
	NowFn          func() time.Time
}

type trackedFile struct {
	attempts    int
	nextRetryAt time.Time
	uploadedAt  time.Time
	uploaded    bool
	failed      bool
	lastError   string
}

// Service 负责扫描 .ok 清单、校验文件、指数退避重试上传、清理本地与上报 Redis 状态。
// Service watches .ok manifests, verifies files, uploads with backoff, enforces retention, and persists status.
type Service struct {
	cfg      Config
	uploader Uploader
	store    StatusStore

	mu    sync.Mutex
	files map[string]*trackedFile
	stats UploadStats
}

// NewService 创建话单上传服务实例。
// NewService creates an xDR upload service instance.
func NewService(cfg Config, uploader Uploader, store StatusStore) (*Service, error) {
	if cfg.WatchDir == "" {
		cfg.WatchDir = "/data/xdr"
	}
	if cfg.ScanInterval <= 0 {
		cfg.ScanInterval = 2 * time.Second
	}
	if cfg.InitialBackoff <= 0 {
		cfg.InitialBackoff = 1 * time.Second
	}
	if cfg.MaxBackoff <= 0 {
		cfg.MaxBackoff = 60 * time.Second
	}
	if cfg.MaxBackoff < cfg.InitialBackoff {
		cfg.MaxBackoff = cfg.InitialBackoff
	}
	if cfg.Retention == "" {
		cfg.Retention = RetentionDelete
	}
	if cfg.Retention != RetentionDelete && cfg.Retention != RetentionKeep && cfg.Retention != RetentionTTL {
		return nil, fmt.Errorf("invalid retention policy: %q", cfg.Retention)
	}
	if cfg.NowFn == nil {
		cfg.NowFn = time.Now
	}
	if uploader == nil {
		return nil, fmt.Errorf("uploader is required")
	}
	return &Service{
		cfg:      cfg,
		uploader: uploader,
		store:    store,
		files:    make(map[string]*trackedFile),
	}, nil
}

// BackoffDuration 计算第 attempt 次失败后的指数退避时长（attempt >= 1）。
// BackoffDuration computes exponential backoff for the given 1-based failure attempt.
func (s *Service) BackoffDuration(attempt int) time.Duration {
	if attempt <= 1 {
		return s.cfg.InitialBackoff
	}
	d := s.cfg.InitialBackoff
	for i := 1; i < attempt; i++ {
		if d >= s.cfg.MaxBackoff/2 {
			return s.cfg.MaxBackoff
		}
		d *= 2
	}
	if d > s.cfg.MaxBackoff {
		return s.cfg.MaxBackoff
	}
	return d
}

// Stats 返回当前上传统计快照。
// Stats returns a snapshot of current upload statistics.
func (s *Service) Stats() UploadStats {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stats
}

// Run 周期扫描目录直到上下文取消。
// Run continuously scans WatchDir until ctx is canceled.
func (s *Service) Run(ctx context.Context) error {
	if err := s.RunOnce(ctx); err != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	ticker := time.NewTicker(s.cfg.ScanInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			_ = s.RunOnce(ctx)
		}
	}
}

// RunOnce 执行单轮目录扫描、上传、重试、保留策略清理与状态上报。
// RunOnce executes a single scan, upload, retry, retention cleanup, and status sync cycle.
func (s *Service) RunOnce(ctx context.Context) error {
	entries, err := os.ReadDir(s.cfg.WatchDir)
	if err != nil {
		return fmt.Errorf("read watch dir %s: %w", s.cfg.WatchDir, err)
	}

	var okNames []string
	present := make(map[string]struct{})
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || strings.HasPrefix(name, ".") || !strings.HasSuffix(name, ".ok") {
			continue
		}
		okNames = append(okNames, name)
		present[strings.TrimSuffix(name, ".ok")] = struct{}{}
	}
	sort.Strings(okNames)

	now := s.cfg.NowFn()
	s.cleanupExpired(ctx, now, present)

	for _, okName := range okNames {
		if err := ctx.Err(); err != nil {
			return err
		}
		dataName := strings.TrimSuffix(okName, ".ok")
		tf := s.getOrCreateTracked(dataName)
		if tf.uploaded || tf.failed {
			continue
		}
		if !tf.nextRetryAt.IsZero() && now.Before(tf.nextRetryAt) {
			continue
		}
		s.processOne(ctx, okName, dataName, tf)
	}

	s.refreshPendingCounters(okNames)
	if s.store != nil {
		_ = s.store.SaveSummary(ctx, s.Stats())
	}
	return nil
}

func (s *Service) processOne(ctx context.Context, okName, dataName string, tf *trackedFile) {
	now := s.cfg.NowFn()
	manifest, dataPath, err := LoadAndVerifyManifest(s.cfg.WatchDir, okName)
	if err != nil {
		s.recordFailure(ctx, dataName, tf, now, err)
		return
	}

	s.saveFileState(ctx, FileState{
		File:      dataName,
		Status:    "uploading",
		Attempts:  tf.attempts + 1,
		UpdatedAt: now.Unix(),
	})

	if err := s.uploader.Upload(ctx, dataPath, manifest.File); err != nil {
		s.recordFailure(ctx, dataName, tf, s.cfg.NowFn(), err)
		return
	}

	okPath := filepath.Join(s.cfg.WatchDir, okName)
	if err := s.uploader.Upload(ctx, okPath, okName); err != nil {
		s.recordFailure(ctx, dataName, tf, s.cfg.NowFn(), err)
		return
	}

	doneAt := s.cfg.NowFn()
	s.mu.Lock()
	tf.uploaded = true
	tf.uploadedAt = doneAt
	tf.lastError = ""
	tf.nextRetryAt = time.Time{}
	s.stats.UploadedFiles++
	s.stats.UploadedBytes += manifest.FileSize
	s.stats.UploadedRecs += int64(manifest.RecordCount)
	s.stats.LastSuccessAt = doneAt.Unix()
	s.mu.Unlock()

	s.saveFileState(ctx, FileState{
		File:      dataName,
		Status:    "uploaded",
		Attempts:  tf.attempts + 1,
		UpdatedAt: doneAt.Unix(),
	})

	if s.cfg.Retention == RetentionDelete {
		_ = os.Remove(okPath)
		_ = os.Remove(dataPath)
		_ = os.Remove(s.uploadedMarkerPath(dataName))
		s.deleteFileState(ctx, dataName)
		s.mu.Lock()
		delete(s.files, dataName)
		s.mu.Unlock()
	} else {
		marker := fmt.Sprintf("%d %s\n", doneAt.UnixNano(), manifest.SHA256)
		_ = os.WriteFile(s.uploadedMarkerPath(dataName), []byte(marker), 0o600)
	}
}

func (s *Service) recordFailure(ctx context.Context, dataName string, tf *trackedFile, now time.Time, err error) {
	s.mu.Lock()
	tf.attempts++
	tf.lastError = err.Error()
	s.stats.LastErrorAt = now.Unix()
	s.stats.LastError = err.Error()

	status := "retrying"
	if s.cfg.MaxRetries > 0 && tf.attempts >= s.cfg.MaxRetries {
		tf.failed = true
		tf.nextRetryAt = time.Time{}
		s.stats.FailedFiles++
		status = "failed"
	} else {
		tf.nextRetryAt = now.Add(s.BackoffDuration(tf.attempts))
	}
	nextUnix := int64(0)
	if !tf.nextRetryAt.IsZero() {
		nextUnix = tf.nextRetryAt.Unix()
	}
	attempts := tf.attempts
	s.mu.Unlock()

	s.saveFileState(ctx, FileState{
		File:        dataName,
		Status:      status,
		Attempts:    attempts,
		NextRetryAt: nextUnix,
		LastError:   err.Error(),
		UpdatedAt:   now.Unix(),
	})
}

func (s *Service) cleanupExpired(ctx context.Context, now time.Time, present map[string]struct{}) {
	var expired []string

	s.mu.Lock()
	for name, tf := range s.files {
		if _, ok := present[name]; !ok {
			delete(s.files, name)
			expired = append(expired, name)
			continue
		}
		if s.cfg.Retention == RetentionTTL && tf.uploaded && s.cfg.RetentionTTL > 0 &&
			now.Sub(tf.uploadedAt) >= s.cfg.RetentionTTL {
			_ = os.Remove(filepath.Join(s.cfg.WatchDir, name+".ok"))
			_ = os.Remove(filepath.Join(s.cfg.WatchDir, name))
			_ = os.Remove(s.uploadedMarkerPath(name))
			delete(s.files, name)
			expired = append(expired, name)
		}
	}
	s.mu.Unlock()

	for _, name := range expired {
		s.deleteFileState(ctx, name)
	}
}

func (s *Service) refreshPendingCounters(okNames []string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	var pending, retrying int64
	for _, okName := range okNames {
		dataName := strings.TrimSuffix(okName, ".ok")
		tf, exists := s.files[dataName]
		if !exists {
			pending++
			continue
		}
		if tf.uploaded || tf.failed {
			continue
		}
		pending++
		if tf.attempts > 0 {
			retrying++
		}
	}
	s.stats.PendingFiles = pending
	s.stats.RetryingFiles = retrying
}

func (s *Service) uploadedMarkerPath(dataName string) string {
	return filepath.Join(s.cfg.WatchDir, "."+dataName+".uploaded")
}

func (s *Service) getOrCreateTracked(dataName string) *trackedFile {
	s.mu.Lock()
	defer s.mu.Unlock()
	tf, ok := s.files[dataName]
	if !ok {
		tf = &trackedFile{}
		if raw, err := os.ReadFile(s.uploadedMarkerPath(dataName)); err == nil {
			fields := strings.Fields(string(raw))
			if len(fields) >= 2 {
				if ns, perr := strconv.ParseInt(fields[0], 10, 64); perr == nil && ns > 0 {
					if m, _, merr := LoadAndVerifyManifest(s.cfg.WatchDir, dataName+".ok"); merr == nil &&
						strings.EqualFold(m.SHA256, fields[1]) {
						tf.uploaded = true
						tf.uploadedAt = time.Unix(0, ns)
					}
				}
			}
		}
		s.files[dataName] = tf
	}
	return tf
}

func (s *Service) saveFileState(ctx context.Context, st FileState) {
	if s.store != nil {
		_ = s.store.SaveFileState(ctx, st)
	}
}

func (s *Service) deleteFileState(ctx context.Context, dataName string) {
	if s.store != nil {
		_ = s.store.DeleteFileState(ctx, dataName)
	}
}
