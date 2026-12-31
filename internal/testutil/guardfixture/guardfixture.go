// Package guardfixture provides real in-memory guard persistence for tests.
package guardfixture

import (
	"context"
	"sync"
	"testing"

	"github.com/robogg133/gonion/pkg/path"
)

// Manager returns a caller-owned in-memory persistence implementation. The
// snapshot survives every Save for the manager's lifetime.
func Manager(t testing.TB) *path.GuardManager {
	t.Helper()
	var mu sync.Mutex
	var snapshot *path.GuardSnapshot
	m, err := path.NewGuardManager(context.Background(), path.GuardPersistence{
		Load: func(context.Context) (*path.GuardSnapshot, error) {
			mu.Lock()
			defer mu.Unlock()
			if snapshot == nil {
				return nil, nil
			}
			c := *snapshot
			c.Guards = append([]path.GuardRecord(nil), snapshot.Guards...)
			return &c, nil
		},
		Save: func(_ context.Context, s *path.GuardSnapshot) error {
			mu.Lock()
			c := *s
			c.Guards = append([]path.GuardRecord(nil), s.Guards...)
			snapshot = &c
			mu.Unlock()
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return m
}
