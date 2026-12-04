package device

import (
	"testing"

	"github.com/encodeous/amide-io/mem"
	"github.com/encodeous/amide-io/tun/tuntest"
	"github.com/encodeous/amide-io/udp/udptest"
)

// newSessionlessPeer returns an up device with one running peer that has no
// endpoint, so it never completes a handshake.
func newSessionlessPeer(t *testing.T, pool *mem.Pool) (*Device, *Peer) {
	t.Helper()
	sockets := udptest.NewChannelSockets()
	dev := NewDevice(tuntest.NewChannelTUN().TUN(), sockets[0], pool, NewLogger(LogLevelError, ""))
	t.Cleanup(dev.Close)
	var sk, peerKey NoisePrivateKey
	sk[0], peerKey[0] = 1, 2
	sk.clamp()
	peerKey.clamp()
	if err := dev.SetPrivateKey(sk); err != nil {
		t.Fatal(err)
	}
	peer, err := dev.NewPeer(peerKey.publicKey())
	if err != nil {
		t.Fatal(err)
	}
	if err := dev.Up(); err != nil {
		t.Fatal(err)
	}
	// The TUN reports itself up when made, which may bring the device up before
	// the peer is added, and then nothing starts the peer.
	peer.Start()
	return dev, peer
}

// Without a session, staged packets are capped, newest dropped, so that
// staging cannot hold the pool.
func TestStagingWithoutSessionIsBounded(t *testing.T) {
	pool := newTestPool(t)
	dev, peer := newSessionlessPeer(t, pool)
	for range 4 * MaxStagedPackets / 128 {
		c := dev.GetOutboundElementsContainer()
		for range 128 {
			buf, ok := pool.Copy(make([]byte, 100))
			if !ok {
				t.Fatal("no buffer")
			}
			elem := dev.GetOutboundElement()
			elem.buffer = buf
			c.elems = append(c.elems, elem)
		}
		peer.StagePackets(c)
		peer.SendStagedPackets()
	}
	if n := peer.queue.stagedPackets.Load(); n <= 0 || n > MaxStagedPackets {
		t.Fatalf("%d packets staged, want 1 to %d", n, MaxStagedPackets)
	}
	// newTestPool fails the test if a dropped or flushed buffer is still held.
}
