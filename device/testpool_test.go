package device

import (
	"runtime"
	"testing"
	"time"

	"github.com/encodeous/amide-io/mem"
)

// newTestPool returns a pool for a test's devices. Register it before the
// devices' cleanups, so that it is closed after them: closing it then fails the
// test if a device leaked a buffer. The queues of removed peers are drained by
// finalizers, so closing waits for the garbage collector to run them.
func newTestPool(tb testing.TB) *mem.Pool {
	tb.Helper()
	pool, err := mem.NewPool(mem.PoolConfig{
		Headroom: MessageTransportHeaderSize,
		Tailroom: 32,
		Classes: []mem.Class{
			{Size: 2048, Count: 8192},
			{Size: (MessageTransportHeaderSize + MaxMessageSize + 32 + 63) &^ 63, Count: 512},
		},
	})
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() {
		err := pool.Close()
		for i := 0; err != nil && i < 20; i++ {
			runtime.GC()
			time.Sleep(10 * time.Millisecond)
			err = pool.Close()
		}
		if err != nil {
			for _, a := range pool.Arenas() {
				for _, leak := range a.Leaks() {
					tb.Errorf("leaked %d-byte buffer: %v", a.BlockSize(), leak)
				}
			}
			tb.Errorf("close pool: %v", err)
		}
	})
	return pool
}
