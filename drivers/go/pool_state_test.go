package imagedb

import (
	"context"
	"database/sql/driver"
	"testing"

	"imagedb.dev/imagedb/wire"
)

func TestPoolRequiresIdleReady(t *testing.T) {
	s := &sqlConn{c: &Conn{}}
	for _, state := range []int{wire.Idle, wire.InTxn, wire.Doomed} {
		s.c.state.Store(uint32(state))
		idle := state == wire.Idle
		if s.IsValid() != idle {
			t.Errorf("READY %d: IsValid() = %t", state, !idle)
		}
		if err := s.ResetSession(context.Background()); (idle && err != nil) || (!idle && err != driver.ErrBadConn) {
			t.Errorf("READY %d: ResetSession() = %v", state, err)
		}
	}
}
