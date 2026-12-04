package device

import (
	"github.com/encodeous/amide-io/mem"
	"github.com/encodeous/amide-io/udp"
)

// InboundPacket is a decrypted packet in Buffer.Packet(). Hooks.Receive owns
// Buffer. A packet may share its buffer's block with others received with it.
type InboundPacket struct {
	Buffer   mem.Buf
	Endpoint udp.Endpoint
}

// Hooks let the owner of a device handle its packets and endpoints.
type Hooks struct {
	// Receive handles decrypted packets from peer. Without it, the device writes
	// packets from allowed source addresses to its TUN, like upstream WireGuard.
	Receive func(peer *Peer, packets []InboundPacket)
	// EndpointLearned reports an authenticated packet from an endpoint that is not
	// in the peer's endpoint list. It runs on the receive path and must not block.
	EndpointLearned func(peer *Peer, endpoint udp.Endpoint)
}

// OutboundPacket is a plaintext packet in Buffer.Packet(). The device encrypts it
// in place when Buffer has MessageTransportHeaderSize bytes of headroom and
// MessageTailroom of tailroom, and otherwise moves it to a buffer that does.
type OutboundPacket struct {
	Buffer   mem.Buf
	Endpoint udp.Endpoint // nil uses the peer's endpoints
}

// SendPackets encrypts and sends packets to peer. It takes ownership of every buffer.
func (peer *Peer) SendPackets(packets []OutboundPacket) {
	device := peer.device
	if !peer.isRunning.Load() {
		for _, packet := range packets {
			releaseBuffer(packet.Buffer)
		}
		return
	}
	// Without a session, packets wait staged for a handshake, possibly for long:
	// keep each in a buffer of its own size, rather than in a larger block or one
	// shared with the rest of a UDP read.
	staging := peer.usableKeypair() == nil
	elems := device.GetOutboundElementsContainer()
	for _, packet := range packets {
		buffer := packet.Buffer
		if staging {
			var ok bool
			if buffer, ok = device.pool.buffers.Fit(buffer); !ok {
				continue
			}
		}
		elem := device.GetOutboundElement()
		elem.nonce = 0
		elem.endpoint = packet.Endpoint
		elem.buffer = buffer
		elems.elems = append(elems.elems, elem)
	}
	peer.StagePackets(elems)
	peer.SendStagedPackets()
}
