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

// splitPackets returns n small packets split from large blocks, as a UDP
// receive with GRO hands them out.
func splitPackets(t *testing.T, pool *mem.Pool, n int) []OutboundPacket {
	t.Helper()
	const size = 100
	var packets []OutboundPacket
	for len(packets) < n {
		block, ok := pool.GetLarge()
		if !ok {
			t.Fatal("no large buffer")
		}
		for off := 0; off+size <= block.Cap() && len(packets) < n; off += size {
			packets = append(packets, OutboundPacket{Buffer: block.Split(off, size)})
		}
		block.Release()
	}
	return packets
}

// Packets sent without a session are moved out of the blocks they shared, so
// that staging does not hold the pool's large blocks.
func TestSendPacketsWithoutSessionHoldNoLargeBlocks(t *testing.T) {
	pool := newTestPool(t)
	_, peer := newSessionlessPeer(t, pool)
	large := pool.Arenas()[len(pool.Arenas())-1]
	for range 4 * MaxStagedPackets / 128 {
		peer.SendPackets(splitPackets(t, pool, 128))
	}
	if n := peer.queue.stagedPackets.Load(); n <= 0 || n > MaxStagedPackets {
		t.Fatalf("%d packets staged, want 1 to %d", n, MaxStagedPackets)
	}
	if free := large.Available(); free != large.Blocks() {
		t.Fatalf("staging holds %d large blocks", large.Blocks()-free)
	}
}

// Packets queued for a peer after its removal, by a goroutine that raced with
// it, are released when the device closes.
func TestRemovedPeerStragglersAreReleased(t *testing.T) {
	pool := newTestPool(t)
	dev, peer := newSessionlessPeer(t, pool)
	dev.RemovePeer(peer.handshake.remoteStatic)

	buf, ok := pool.Copy([]byte("straggler"))
	if !ok {
		t.Fatal("no buffer")
	}
	elem := dev.GetInboundElement()
	elem.buffer = buf
	container := dev.GetInboundElementsContainer()
	container.elems = append(container.elems, elem)
	peer.queue.inbound.c <- container
	// newTestPool fails the test if the buffer is still held once dev is closed.
}
