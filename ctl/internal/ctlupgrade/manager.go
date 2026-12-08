// author : devin_ai

package ctlupgrade

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const artifact = "artifact"

// Revision 标识已验证的组件版本及其 A/B 目录 / Verified version and A/B directory.
type Revision struct {
	Version string `json:"version"`
	Slot    string `json:"slot"`
	Dir     string `json:"dir"`
	SHA256  string `json:"source_sha256"`
}

// Event 记录一次切换及其结果 / Records an activation attempt and its outcome.
type Event struct {
	At        time.Time `json:"at"`
	Operation string    `json:"operation"`
	Version   string    `json:"version"`
	Result    string    `json:"result"`
}

// State 保存已确认版本、未完成切换与历史 / Confirmed versions, pending switch and history.
type State struct {
	Current  *Revision `json:"current"`
	Previous *Revision `json:"previous"`
	Pending  *Revision `json:"pending"`
	History  []Event   `json:"history"`
}

// Manager 管理一个组件的本地升级 / Manages local upgrades for one component.
type Manager struct {
	Root    string
	Kind    Kind
	KeyPath string
	// Compile 读取已验证规则并写入指定文件 / Compiles verified rules to the given file.
	Compile func(ctx context.Context, source, output string) error
	// Activate 在返回前等待消费者确认；空路径表示恢复基线 / Waits for consumer ACK; empty path restores baseline.
	Activate func(ctx context.Context, kind Kind, path string) error
}

// Show 读取版本与历史 / Reads versions and history.
func (m Manager) Show(ctx context.Context) (State, error) {
	return m.locked(ctx, func(_ string, state State) (State, error) { return state, nil })
}

// Upgrade 验证、准备并激活新版本 / Verifies, stages and activates a new version.
func (m Manager) Upgrade(ctx context.Context, src Sources) (State, error) {
	return m.locked(ctx, func(dir string, state State) (State, error) {
		if err := m.ready(state); err != nil {
			return state, err
		}
		manifest, err := verifyManifest(ctx, m.Kind, m.KeyPath, src)
		if err != nil {
			return state, err
		}
		for _, rev := range []*Revision{state.Current, state.Previous} {
			if rev != nil && rev.Version == manifest.Version {
				return state, errors.New("version already installed; use rollback to switch to the previous version")
			}
		}
		next, err := m.stage(ctx, dir, state, manifest, src.Payload)
		if err != nil {
			return state, err
		}
		return m.transition(ctx, dir, state, next, "upgrade")
	})
}

// Rollback 切换回上一确认版本 / Switches to the previously confirmed version.
func (m Manager) Rollback(ctx context.Context) (State, error) {
	return m.locked(ctx, func(dir string, state State) (State, error) {
		if err := m.ready(state); err != nil {
			return state, err
		}
		if state.Previous == nil {
			return state, errors.New("no previous confirmed version")
		}
		return m.transition(ctx, dir, state, state.Previous, "rollback")
	})
}

// Reconcile 重放已确认版本并清除中断的切换 / Reapplies the confirmed version after an interrupted switch.
func (m Manager) Reconcile(ctx context.Context) (State, error) {
	return m.locked(ctx, func(dir string, state State) (State, error) {
		if m.Activate == nil {
			return state, errors.New("activation adapter is required")
		}
		if err := m.selectAndActivate(ctx, dir, state.Current); err != nil {
			return state, fmt.Errorf("reconcile confirmed version: %w", err)
		}
		if state.Pending != nil {
			state.History = append(state.History, event("reconcile", state.Pending, "restored"))
			state.Pending = nil
			return state, saveState(dir, state)
		}
		return state, nil
	})
}

func (m Manager) ready(state State) error {
	if state.Pending != nil {
		return errors.New("unfinished activation; reconcile the confirmed version before switching")
	}
	if m.Activate == nil {
		return errors.New("activation adapter is required")
	}
	return nil
}

func (m Manager) stage(ctx context.Context, dir string, state State, manifest manifest, source string) (*Revision, error) {
	slot := "A"
	if state.Current != nil && state.Current.Slot == slot {
		slot = "B"
	}
	slotDir := filepath.Join(dir, slot)
	if err := os.MkdirAll(slotDir, 0700); err != nil {
		return nil, fmt.Errorf("create upgrade slot: %w", err)
	}
	target, err := os.MkdirTemp(slotDir, "revision-")
	if err != nil {
		return nil, fmt.Errorf("create upgrade revision: %w", err)
	}
	staged := false
	defer func() {
		if !staged {
			_ = os.RemoveAll(target)
		}
	}()
	path := filepath.Join(target, artifact)
	input := path
	if m.Kind == Rules {
		if m.Compile == nil {
			return nil, errors.New("rule compiler is required")
		}
		input = filepath.Join(target, "source")
	}
	if err := stagePayload(ctx, source, manifest, input); err != nil {
		return nil, err
	}
	if m.Kind == Rules {
		if err := m.Compile(ctx, input, path); err != nil {
			return nil, fmt.Errorf("compile signed rules: %w", err)
		}
		if err := os.Remove(input); err != nil {
			return nil, fmt.Errorf("remove staged rule source: %w", err)
		}
	}
	if m.Kind == Program {
		if err := os.Chmod(path, 0500); err != nil {
			return nil, fmt.Errorf("set signed program executable: %w", err)
		}
	}
	for _, p := range []string{path, target, slotDir, dir} {
		if err := syncPath(p); err != nil {
			return nil, fmt.Errorf("sync upgrade revision: %w", err)
		}
	}
	staged = true
	return &Revision{Version: manifest.Version, Slot: slot, Dir: filepath.Base(target), SHA256: manifest.SHA256}, nil
}

func event(operation string, target *Revision, result string) Event {
	return Event{At: time.Now().UTC(), Operation: operation, Version: target.Version, Result: result}
}

func (m Manager) transition(ctx context.Context, dir string, state State, next *Revision, operation string) (State, error) {
	if err := ctx.Err(); err != nil {
		return state, err
	}
	state.Pending = next
	state.History = append(state.History, event(operation, next, "pending"))
	if err := saveState(dir, state); err != nil {
		return state, fmt.Errorf("journal activation: %w", err)
	}
	err := m.selectAndActivate(ctx, dir, next)
	if err == nil {
		old := state
		state.Current, state.Previous, state.Pending = next, state.Current, nil
		state.History = append(state.History, event(operation, next, "confirmed"))
		if err := saveState(dir, state); err != nil {
			return old, fmt.Errorf("commit activation; inspect state and reconcile: %w", err)
		}
		return state, nil
	}
	// 即使命令超时也独立恢复旧版本 / Restore independently even if the command timed out.
	restoreCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	if restoreErr := m.selectAndActivate(restoreCtx, dir, state.Current); restoreErr != nil {
		state.History = append(state.History, event(operation, next, "restore-failed"))
		journalErr := saveState(dir, state)
		return state, errors.Join(fmt.Errorf("activate candidate: %w", err),
			fmt.Errorf("restore confirmed version; reconcile required: %w", restoreErr), journalErr)
	}
	state.Pending = nil
	state.History = append(state.History, event(operation, next, "restored"))
	return state, errors.Join(fmt.Errorf("activation failed; confirmed version restored: %w", err), saveState(dir, state))
}

func (m Manager) selectAndActivate(ctx context.Context, dir string, rev *Revision) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	link := filepath.Join(dir, "current")
	path := ""
	if rev == nil {
		if err := os.Remove(link); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("clear upgrade pointer: %w", err)
		}
	} else {
		target := filepath.Join(rev.Slot, rev.Dir)
		path = filepath.Join(dir, target, artifact)
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() {
			return errors.New("activation artifact is missing or not a regular file")
		}
		tmp := filepath.Join(dir, "current.next")
		if err := os.Remove(tmp); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("clear temporary upgrade pointer: %w", err)
		}
		if err := os.Symlink(target, tmp); err != nil {
			return fmt.Errorf("prepare upgrade pointer: %w", err)
		}
		if err := os.Rename(tmp, link); err != nil {
			return fmt.Errorf("switch upgrade pointer: %w", err)
		}
	}
	if err := syncPath(dir); err != nil {
		return fmt.Errorf("sync upgrade pointer: %w", err)
	}
	if err := m.Activate(ctx, m.Kind, path); err != nil {
		return err
	}
	return ctx.Err()
}

func lock(ctx context.Context, f *os.File) error {
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		if !errors.Is(err, unix.EWOULDBLOCK) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

func (m Manager) locked(ctx context.Context, fn func(string, State) (State, error)) (State, error) {
	if _, ok := ctx.Deadline(); !ok {
		return State{}, errors.New("upgrade operation requires a deadline")
	}
	if _, err := ParseKind(string(m.Kind)); err != nil {
		return State{}, err
	}
	if !filepath.IsAbs(m.Root) || filepath.Clean(m.Root) != m.Root {
		return State{}, errors.New("upgrade root must be a clean absolute path")
	}
	if err := os.Mkdir(m.Root, 0700); err == nil {
		if err := syncPath(filepath.Dir(m.Root)); err != nil {
			return State{}, fmt.Errorf("sync new upgrade root: %w", err)
		}
	} else if !errors.Is(err, os.ErrExist) {
		return State{}, fmt.Errorf("create upgrade root: %w", err)
	}
	var stat unix.Stat_t
	if err := unix.Lstat(m.Root, &stat); err != nil || stat.Mode&unix.S_IFMT != unix.S_IFDIR ||
		stat.Mode&077 != 0 || int(stat.Uid) != os.Geteuid() {
		return State{}, errors.New("upgrade root must be a private directory owned by the current user")
	}
	dir := filepath.Join(m.Root, string(m.Kind))
	if err := os.MkdirAll(dir, 0700); err != nil {
		return State{}, fmt.Errorf("create component upgrade directory: %w", err)
	}
	if err := syncPath(m.Root); err != nil {
		return State{}, fmt.Errorf("sync component upgrade directory: %w", err)
	}
	f, err := os.OpenFile(filepath.Join(dir, "lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return State{}, fmt.Errorf("open component lock: %w", err)
	}
	defer f.Close()
	if err := lock(ctx, f); err != nil {
		return State{}, fmt.Errorf("lock component: %w", err)
	}
	state, err := loadState(dir)
	if err != nil {
		return State{}, err
	}
	return fn(dir, state)
}

func loadState(dir string) (State, error) {
	var state State
	raw, err := os.ReadFile(filepath.Join(dir, "state.json"))
	if errors.Is(err, os.ErrNotExist) {
		return state, nil
	}
	if err == nil {
		err = json.Unmarshal(raw, &state)
	}
	if err != nil {
		return State{}, fmt.Errorf("read upgrade state: %w", err)
	}
	for _, rev := range []*Revision{state.Current, state.Previous, state.Pending} {
		if rev != nil && (!versionName.MatchString(rev.Version) || (rev.Slot != "A" && rev.Slot != "B") ||
			!strings.HasPrefix(rev.Dir, "revision-") || filepath.Base(rev.Dir) != rev.Dir) {
			return State{}, errors.New("invalid revision in upgrade state")
		}
	}
	return state, nil
}

func saveState(dir string, state State) error {
	f, err := os.CreateTemp(dir, ".state-")
	if err != nil {
		return fmt.Errorf("create upgrade state: %w", err)
	}
	defer func() { _ = os.Remove(f.Name()) }()
	err = json.NewEncoder(f).Encode(state)
	if err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return fmt.Errorf("write upgrade state: %w", err)
	}
	if err := os.Rename(f.Name(), filepath.Join(dir, "state.json")); err != nil {
		return fmt.Errorf("publish upgrade state: %w", err)
	}
	return syncPath(dir)
}

func syncPath(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	return errors.Join(f.Sync(), f.Close())
}
