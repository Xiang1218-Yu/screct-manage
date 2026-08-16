package session

import (
	"sync"
	"time"

	"screct-manage/internal/storage"
)

type Manager struct {
	store       *storage.Manager
	timeoutSecs int
	lastActive  time.Time
	timer       *time.Timer
	mu          sync.Mutex
	running     bool
	onLock      func()
}

func NewManager(store *storage.Manager) *Manager {
	return &Manager{
		store:      store,
		lastActive: time.Now(),
	}
}

func (sm *Manager) SetOnLockCallback(fn func()) {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	sm.onLock = fn
}

func (sm *Manager) Start() {
	sm.mu.Lock()
	defer sm.mu.Unlock()

	cfg := sm.store.GetConfig()
	if cfg != nil && cfg.SessionTimeout > 0 {
		sm.timeoutSecs = cfg.SessionTimeout
	} else {
		sm.timeoutSecs = 300
	}

	sm.lastActive = time.Now()
	sm.running = true

	if sm.timer != nil {
		sm.timer.Stop()
	}

	sm.scheduleLocked()
}

func (sm *Manager) Stop() {
	sm.mu.Lock()
	defer sm.mu.Unlock()

	sm.running = false
	if sm.timer != nil {
		sm.timer.Stop()
		sm.timer = nil
	}
}

func (sm *Manager) ResetTimeout() {
	sm.mu.Lock()
	defer sm.mu.Unlock()

	sm.lastActive = time.Now()

	if sm.timer != nil {
		sm.timer.Stop()
	}

	if sm.running {
		sm.scheduleLocked()
	}
}

func (sm *Manager) IsExpired() bool {
	sm.mu.Lock()
	defer sm.mu.Unlock()

	timeout := sm.timeoutSecs
	if timeout <= 0 {
		timeout = 300
	}
	return time.Since(sm.lastActive) > time.Duration(timeout)*time.Second
}

func (sm *Manager) SetTimeout(seconds int) {
	sm.mu.Lock()
	defer sm.mu.Unlock()

	sm.timeoutSecs = seconds
	sm.store.SetSessionTimeout(seconds)

	if sm.timer != nil {
		sm.timer.Stop()
	}

	if sm.running {
		sm.scheduleLocked()
	}
}

func (sm *Manager) GetTimeout() int {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	return sm.timeoutSecs
}

func (sm *Manager) GetRemainingSeconds() int {
	sm.mu.Lock()
	defer sm.mu.Unlock()

	timeout := sm.timeoutSecs
	if timeout <= 0 {
		timeout = 300
	}

	elapsed := int(time.Since(sm.lastActive).Seconds())
	remaining := timeout - elapsed
	if remaining < 0 {
		return 0
	}
	return remaining
}

func (sm *Manager) scheduleLocked() {
	timeout := sm.timeoutSecs
	if timeout <= 0 {
		timeout = 300
	}

	sm.timer = time.AfterFunc(time.Duration(timeout)*time.Second, func() {
		sm.mu.Lock()
		if !sm.running {
			sm.mu.Unlock()
			return
		}

		elapsed := time.Since(sm.lastActive)
		if elapsed < time.Duration(timeout)*time.Second {
			remaining := time.Duration(timeout)*time.Second - elapsed
			sm.timer = time.AfterFunc(remaining, func() { sm.triggerLock() })
			sm.mu.Unlock()
			return
		}

		fn := sm.onLock
		sm.mu.Unlock()

		sm.store.LockVault()

		sm.mu.Lock()
		sm.running = false
		sm.mu.Unlock()

		if fn != nil {
			fn()
		}
	})
}

func (sm *Manager) triggerLock() {
	sm.store.LockVault()

	sm.mu.Lock()
	sm.running = false
	fn := sm.onLock
	sm.mu.Unlock()

	if fn != nil {
		fn()
	}
}
