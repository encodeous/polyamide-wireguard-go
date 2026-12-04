package adapter

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/encodeous/amide-io/mem"
	"github.com/encodeous/amide-io/tun"
	"github.com/encodeous/amide-io/udp"
	"github.com/encodeous/nylon/polyamide"
	"github.com/encodeous/polyamide-wireguard-go/device"
)

// Control messages use IP version 8, followed by a big-endian payload length.
const (
	controlVersion    = 8
	controlHeaderSize = 3
	maxControlPayload = maxPacketSize - controlHeaderSize
)

// maxPacketSize is the largest packet the device sends: it fits a large buffer
// with room to encrypt in place.
const maxPacketSize = min(device.MaxContentSize, polyamide.MaxPacketSize)

// controlPayload returns the payload of a control message.
func controlPayload(packet []byte) ([]byte, bool) {
	if len(packet) < controlHeaderSize || packet[0]>>4 != controlVersion {
		return nil, false
	}
	end := controlHeaderSize + int(binary.BigEndian.Uint16(packet[1:controlHeaderSize]))
	if end > len(packet) {
		return nil, false
	}
	return packet[controlHeaderSize:end:end], true
}

// receive handles decrypted packets from raw. It owns every packet's buffer: L2M packets are handed to the peer's L2MHandler
// and the rest are released.
func (t *Transport) receive(raw *device.Peer, packets []device.InboundPacket) {
	if t.closed.Load() || !t.started.Load() {
		releaseInbound(packets)
		return
	}
	t.mu.RLock()
	from := t.byRaw[raw]
	t.mu.RUnlock()
	if from == nil || from.retired.Load() {
		releaseInbound(packets)
		return
	}
	hooks := t.hooks.Load()
	// Only raw's receive goroutine uses from.inbound and from.l2mHandler.
	in := from.inbound[:0]
	for _, packet := range packets {
		buffer := packet.Buffer
		if packet.Endpoint == nil {
			buffer.Release()
			continue
		}
		source := t.wrapEndpoint(packet.Endpoint)
		if payload, ok := controlPayload(buffer.Packet()); ok {
			if hooks.Control != nil {
				hooks.Control(polyamide.ControlMessage{Payload: payload, From: from, Endpoint: source})
			}
			buffer.Release()
			continue
		}
		if !polyamide.TrimIP(&buffer) || hooks.NewL2MHandler == nil {
			buffer.Release()
			continue
		}
		in = append(in, polyamide.Packet{Buffer: buffer, From: from, Endpoint: source})
	}
	if len(in) != 0 {
		if from.l2mHandler == nil {
			from.l2mHandler = hooks.NewL2MHandler()
		}
		from.l2mHandler.Handle(in)
	}
	clear(in)
	from.inbound = in
}

func releaseInbound(packets []device.InboundPacket) {
	for _, packet := range packets {
		packet.Buffer.Release()
	}
}

func releaseM2L(packets []polyamide.M2LPacket) {
	for _, packet := range packets {
		if packet.Buffer.Valid() {
			packet.Buffer.Release()
		}
	}
}

func (t *Transport) SendControl(ctx context.Context, value polyamide.Peer, selected polyamide.Endpoint, payload []byte) error {
	if err := t.beginSubmission(); err != nil {
		return err
	}
	defer t.submissions.Done()
	p, err := t.checkPeer(value)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !t.started.Load() {
		return polyamide.ErrNotStarted
	}
	path, err := t.resolveEndpoint(selected)
	if err != nil {
		return err
	}
	if len(payload) > maxControlPayload {
		return polyamide.ErrMessageTooLarge
	}
	if err := t.ensureEndpoint(p, path); err != nil {
		return err
	}
	buffer, ok := t.hooks.Load().Pool.Get(controlHeaderSize + len(payload))
	if !ok {
		return mem.ErrNoBuffer
	}
	packet := buffer.Bytes()[buffer.Headroom():]
	packet[0] = controlVersion << 4
	binary.BigEndian.PutUint16(packet[1:controlHeaderSize], uint16(len(payload)))
	copy(packet[controlHeaderSize:], payload)
	buffer.SetLen(controlHeaderSize + len(payload))
	p.raw.SendPackets([]device.OutboundPacket{{Buffer: buffer, Endpoint: path}})
	return nil
}

// NewM2LSubmitter returns an M2LSubmitter that keeps its storage between batches.
func (t *Transport) NewM2LSubmitter() polyamide.M2LSubmitter { return &m2lSubmitter{t: t} }

// m2lSubmitter hands M2L packets to the device for one goroutine. The device
// encrypts and sends them later.
type m2lSubmitter struct {
	t           *Transport
	submissions []submission
	groups      []sendGroup
	n           int // groups in use
}

type sendGroup struct {
	peer    *peer
	packets []device.OutboundPacket
}

func (s *m2lSubmitter) Submit(ctx context.Context, packets []polyamide.M2LPacket) error {
	t := s.t
	if err := t.beginSubmission(); err != nil {
		releaseM2L(packets)
		return err
	}
	defer t.submissions.Done()
	var err error
	switch {
	case t.closed.Load():
		err = polyamide.ErrClosed
	case ctx.Err() != nil:
		err = ctx.Err()
	case !t.started.Load():
		err = polyamide.ErrNotStarted
	}
	if err != nil {
		releaseM2L(packets)
		return err
	}
	defer s.reset()
	// Invalid packets are released and skipped so they cannot drop the rest of the batch.
	var result error
	for _, packet := range packets {
		sub, err := t.prepareSubmission(packet)
		if err != nil {
			releaseM2L([]polyamide.M2LPacket{packet})
			result = errors.Join(result, err)
			continue
		}
		s.submissions = append(s.submissions, sub)
	}
	// Group by peer in batches the bind can send.
	for _, sub := range s.submissions {
		// A batch almost always targets one peer, so a linear scan beats a map.
		j := slices.IndexFunc(s.groups[:s.n], func(g sendGroup) bool { return g.peer == sub.peer })
		if j < 0 {
			if s.n == len(s.groups) {
				s.groups = append(s.groups, sendGroup{})
			}
			j = s.n
			s.groups[j].peer = sub.peer
			s.n++
		}
		// The device encrypts each packet in place in its buffer.
		s.groups[j].packets = append(s.groups[j].packets, device.OutboundPacket{Buffer: sub.buffer, Endpoint: sub.endpoint})
	}
	for _, g := range s.groups[:s.n] {
		for batch := range slices.Chunk(g.packets, t.dev.BatchSize()) {
			g.peer.raw.SendPackets(batch)
		}
	}
	return result
}

func (s *m2lSubmitter) reset() {
	clear(s.submissions)
	s.submissions = s.submissions[:0]
	for i := range s.groups[:s.n] {
		clear(s.groups[i].packets)
		s.groups[i].packets = s.groups[i].packets[:0]
		s.groups[i].peer = nil
	}
	s.n = 0
}

type submission struct {
	buffer   mem.Buf
	peer     *peer
	endpoint udp.Endpoint
}

// prepareSubmission validates packet and resolves its peer and endpoint.
// On error, the caller still owns packet's buffer.
func (t *Transport) prepareSubmission(packet polyamide.M2LPacket) (submission, error) {
	buffer := packet.Buffer
	if !buffer.Valid() || !polyamide.TrimIP(&buffer) {
		return submission{}, fmt.Errorf("malformed outgoing IP packet")
	}
	size := len(buffer.Packet())
	if size > maxPacketSize {
		return submission{}, polyamide.ErrMessageTooLarge
	}
	p, err := t.checkPeer(packet.To)
	if err != nil {
		return submission{}, err
	}
	endpoint, err := t.resolveEndpoint(packet.Endpoint)
	if err != nil {
		return submission{}, err
	}
	if err := t.ensureEndpoint(p, endpoint); err != nil {
		return submission{}, err
	}
	return submission{buffer: buffer, peer: p, endpoint: endpoint}, nil
}

func (t *Transport) beginSubmission() error {
	t.submitMu.Lock()
	defer t.submitMu.Unlock()
	if t.closed.Load() {
		return polyamide.ErrClosed
	}
	t.submissions.Add(1)
	return nil
}

// endpointLearned reports a new endpoint for raw once per address change.
func (t *Transport) endpointLearned(raw *device.Peer, native udp.Endpoint) {
	hooks := t.hooks.Load()
	if t.closed.Load() || hooks == nil || hooks.EndpointLearned == nil {
		return
	}
	t.mu.RLock()
	p := t.byRaw[raw]
	t.mu.RUnlock()
	if p == nil || p.retired.Load() {
		return
	}
	destination := native.DstIPPort()
	if last := p.learned.Swap(&destination); last != nil && *last == destination {
		return
	}
	hooks.EndpointLearned(p, t.wrapEndpoint(native))
}

// SetTUNMTU passes the TUN MTU to the engine through its TUN event reader.
func (t *Transport) SetTUNMTU(mtu int) { t.tunSink.setMTU(mtu) }

// tunSink stands in for the engine's TUN. The transport hands received packets
// to its L2M handlers, so the engine never reads or writes it. It only
// reports the TUN MTU, and never reports the interface going down.
type tunSink struct {
	batchSize int
	mtu       atomic.Int32
	closed    chan struct{}
	events    chan tun.Event
	mu        sync.Mutex // protects events against Close
	done      bool
}

func newTUNSink(batchSize int) *tunSink {
	h := &tunSink{batchSize: batchSize, closed: make(chan struct{}), events: make(chan tun.Event, 1)}
	h.mtu.Store(device.DefaultMTU)
	return h
}

func (h *tunSink) setMTU(mtu int) {
	if h.mtu.Swap(int32(mtu)) == int32(mtu) {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.done {
		return
	}
	select {
	case h.events <- tun.EventMTUUpdate:
	default: // an update is already pending, and the reader loads the latest MTU
	}
}
func (*tunSink) File() *os.File             { return nil }
func (*tunSink) Name() (string, error)      { return "polyamide-wireguard", nil }
func (h *tunSink) MTU() (int, error)        { return int(h.mtu.Load()), nil }
func (h *tunSink) BatchSize() int           { return h.batchSize }
func (h *tunSink) Events() <-chan tun.Event { return h.events }
func (h *tunSink) Read(*mem.PoolCache, []mem.Buf) (int, error) {
	<-h.closed
	return 0, os.ErrClosed
}
func (*tunSink) Write(bufs []mem.Buf) (int, error) { return len(bufs), nil }
func (h *tunSink) Close() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.done {
		h.done = true
		close(h.closed)
		close(h.events)
	}
	return nil
}
