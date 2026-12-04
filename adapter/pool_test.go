package adapter_test

import (
	"sync"
	"testing"

	"github.com/encodeous/amide-io/mem"
	"github.com/encodeous/nylon/polyamide"
	"github.com/encodeous/nylon/polyamide/pooltest"
)

var testPools sync.Map // *testing.T -> *mem.Pool

// testPool returns the test's packet pool, made on first use. Transports must
// be made after it, so that it is closed, and checked for leaked buffers, after
// they are.
func testPool(t *testing.T) *mem.Pool {
	t.Helper()
	if pool, ok := testPools.Load(t); ok {
		return pool.(*mem.Pool)
	}
	pool := pooltest.New(t)
	testPools.Store(t, pool)
	t.Cleanup(func() { testPools.Delete(t) })
	return pool
}

// testHooks returns hooks with the test's pool.
func testHooks(t *testing.T, hooks polyamide.Hooks) polyamide.Hooks {
	t.Helper()
	if hooks.Pool == nil {
		hooks.Pool = testPool(t)
	}
	return hooks
}
