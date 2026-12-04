/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package device

import (
	"encoding/binary"
	"errors"
	"net"
	"os"
	"sync"
	"time"

	"github.com/encodeous/amide-io/mem"
	"github.com/encodeous/amide-io/tun"
	"github.com/encodeous/amide-io/udp"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

/* Outbound flow
 *
 * 1. TUN queue
 * 2. Routing (sequential)
 * 3. Nonce assignment (sequential)
 * 4. Encryption (parallel)
 * 5. Transmission (sequential)
 *
 * The functions in this file occur (roughly) in the order in
 * which the packets are processed.
 *
 * Locking, Producers and Consumers
 *
 * The order of packets (per peer) must be maintained,
 * but encryption of packets happen out-of-order:
 *
 * The sequential consumers will attempt to take the lock,
 * workers release lock when they have completed work (encryption) on the packet.
 *
 * If the element is inserted into the "encryption queue",
 * the content is preceded by enough "junk" to contain the transport header
 * (to allow the construction of transport messages in-place)
 */

type QueueOutboundElement struct {
	buffer   mem.Buf      // holds the packet data
	packet   []byte       // slice of "buffer" (always!)
	nonce    uint64       // nonce for encryption
	keypair  *Keypair     // keypair for encryption
	peer     *Peer        // related peer
	endpoint udp.Endpoint // if the element is bound for a specific endpoint
}

type QueueOutboundElementsContainer struct {
	sync.Mutex
	elems []*QueueOutboundElement
}

// NewOutboundElement returns an element with an empty packet, or nil if the
// pool has no buffer for it.
func (device *Device) NewOutboundElement() *QueueOutboundElement {
	buffer, ok := device.pool.buffers.Get(0)
	if !ok {
		return nil
	}
	elem := device.GetOutboundElement()
	elem.buffer = buffer
	elem.nonce = 0
	// keypair and peer were cleared (if necessary) by clearPointers.
	return elem
}

// clearPointers clears elem fields that contain pointers.
// This makes the garbage collector's life easier and
// avoids accidentally keeping other objects around unnecessarily.
// It also reduces the possible collateral damage from use-after-free bugs.
func (elem *QueueOutboundElement) clearPointers() {
	elem.buffer = mem.Buf{}
	elem.packet = nil
	elem.keypair = nil
	elem.peer = nil
	elem.endpoint = nil
}

/* Queues a keepalive if no packets are queued for peer
 */
func (peer *Peer) SendKeepalive() {
	if len(peer.queue.staged) == 0 && peer.isRunning.Load() {
		elem := peer.device.NewOutboundElement()
		if elem == nil {
			peer.SendStagedPackets()
			return
		}
		elemsContainer := peer.device.GetOutboundElementsContainer()
		elemsContainer.elems = append(elemsContainer.elems, elem)
		if peer.pushStaged(elemsContainer) {
			peer.device.log.Verbosef("%v - Sending keepalive packet", peer)
		} else {
			releaseBuffer(elem.buffer)
			peer.device.PutOutboundElement(elem)
			peer.device.PutOutboundElementsContainer(elemsContainer)
		}
	}
	peer.SendStagedPackets()
}

func (peer *Peer) SendHandshakeInitiation(isRetry bool) error {
	if !isRetry {
		peer.timers.handshakeAttempts.Store(0)
	}

	peer.handshake.mutex.RLock()
	if time.Since(peer.handshake.lastSentHandshake) < RekeyTimeout {
		peer.handshake.mutex.RUnlock()
		return nil
	}
	peer.handshake.mutex.RUnlock()

	peer.handshake.mutex.Lock()
	if time.Since(peer.handshake.lastSentHandshake) < RekeyTimeout {
		peer.handshake.mutex.Unlock()
		return nil
	}
	peer.handshake.lastSentHandshake = time.Now()
	peer.handshake.mutex.Unlock()

	peer.device.log.Verbosef("%v - Sending handshake initiation", peer)

	msg, err := peer.device.CreateMessageInitiation(peer)
	if err != nil {
		peer.device.log.Errorf("%v - Failed to create initiation message: %v", peer, err)
		return err
	}

	packet := make([]byte, MessageInitiationSize)
	_ = msg.marshal(packet)
	peer.cookieGenerator.AddMacs(packet)

	peer.timersAnyAuthenticatedPacketTraversal(false)
	peer.timersAnyAuthenticatedPacketSent()

	// try a different endpoint every time
	peer.endpoint.Lock()
	if len(peer.endpoint.val) == 0 {
		peer.endpoint.Unlock()
		peer.device.log.Verbosef("%v - Cannot send handshake initiation, no endpoints available", peer)
		return nil
	}
	peer.endpoint.lastInitIndex = (peer.endpoint.lastInitIndex + 1) % len(peer.endpoint.val)
	endpoint := peer.endpoint.val[peer.endpoint.lastInitIndex]
	peer.endpoint.Unlock()

	err = peer.sendMessage(packet, endpoint)
	if err != nil {
		peer.device.log.Errorf("%v - Failed to send handshake initiation: %v", peer, err)
	}
	peer.timersHandshakeInitiated()

	return err
}

func (peer *Peer) SendHandshakeResponse(srcEndpoint udp.Endpoint) error {
	peer.handshake.mutex.Lock()
	peer.handshake.lastSentHandshake = time.Now()
	peer.handshake.mutex.Unlock()

	peer.device.log.Verbosef("%v - Sending handshake response", peer)

	response, err := peer.device.CreateMessageResponse(peer)
	if err != nil {
		peer.device.log.Errorf("%v - Failed to create response message: %v", peer, err)
		return err
	}

	packet := make([]byte, MessageResponseSize)
	_ = response.marshal(packet)
	peer.cookieGenerator.AddMacs(packet)

	err = peer.BeginSymmetricSession()
	if err != nil {
		peer.device.log.Errorf("%v - Failed to derive keypair: %v", peer, err)
		return err
	}

	peer.timersSessionDerived()
	peer.timersAnyAuthenticatedPacketTraversal(false)
	peer.timersAnyAuthenticatedPacketSent()

	// TODO: allocation could be avoided
	err = peer.sendMessage(packet, srcEndpoint)
	if err != nil {
		peer.device.log.Errorf("%v - Failed to send handshake response: %v", peer, err)
	}
	return err
}

// sendMessage sends a copy of msg, a handshake message, to the peer at endpoint.
func (peer *Peer) sendMessage(msg []byte, endpoint udp.Endpoint) error {
	buf, ok := peer.device.copyMessage(msg)
	if !ok {
		return mem.ErrNoBuffer
	}
	defer buf.Release()
	return peer.SendBuffers([]mem.Buf{buf}, []udp.Endpoint{endpoint})
}

func (device *Device) SendHandshakeCookie(initiatingElem *QueueHandshakeElement) error {
	device.log.Verbosef("Sending cookie response for denied handshake message for %v", initiatingElem.endpoint.DstToString())

	sender := binary.LittleEndian.Uint32(initiatingElem.packet[4:8])
	reply, err := device.cookieChecker.CreateReply(initiatingElem.packet, sender, initiatingElem.endpoint.DstToBytes())
	if err != nil {
		device.log.Errorf("Failed to create cookie reply: %v", err)
		return err
	}

	packet := make([]byte, MessageCookieReplySize)
	_ = reply.marshal(packet)
	// TODO: allocation could be avoided
	buf, ok := device.copyMessage(packet)
	if !ok {
		return mem.ErrNoBuffer
	}
	defer buf.Release()
	device.net.bind.Send([]mem.Buf{buf}, initiatingElem.endpoint)

	return nil
}

func (peer *Peer) keepKeyFreshSending() {
	keypair := peer.keypairs.Current()
	if keypair == nil {
		return
	}
	nonce := keypair.sendNonce.Load()
	if nonce > RekeyAfterMessages || (keypair.isInitiator && time.Since(keypair.created) > RekeyAfterTime) {
		peer.SendHandshakeInitiation(false)
	}
}

func (device *Device) RoutineReadFromTUN() {
	defer func() {
		device.log.Verbosef("Routine: TUN reader - stopped")
		device.state.stopping.Done()
		device.queue.encryption.wg.Done()
	}()

	device.log.Verbosef("Routine: TUN reader - started")

	var (
		batchSize   = device.BatchSize()
		readErr     error
		elems       = make([]*QueueOutboundElement, batchSize)
		bufs        = make([]mem.Buf, batchSize)
		elemsByPeer = make(map[*Peer]*QueueOutboundElementsContainer, batchSize)
		count       = 0
		cache       = device.pool.buffers.NewCache(batchSize)
	)

	for i := range elems {
		elems[i] = device.GetOutboundElement()
	}

	defer func() {
		for _, elem := range elems {
			if elem != nil {
				device.PutOutboundElement(elem)
			}
		}
		cache.Release()
	}()

	for {
		// read packets
		count, readErr = device.tun.device.Read(cache, bufs)
		for i := 0; i < count; i++ {
			if bufs[i].Len() < 1 {
				continue
			}

			elem := elems[i]
			elem.buffer = bufs[i]
			elem.packet = bufs[i].Packet()

			// lookup peer
			var peer *Peer
			switch elem.packet[0] >> 4 {
			case 4:
				if len(elem.packet) < ipv4.HeaderLen {
					continue
				}
				dst := elem.packet[IPv4offsetDst : IPv4offsetDst+net.IPv4len]
				peer = device.allowedips.Lookup(dst)

			case 6:
				if len(elem.packet) < ipv6.HeaderLen {
					continue
				}
				dst := elem.packet[IPv6offsetDst : IPv6offsetDst+net.IPv6len]
				peer = device.allowedips.Lookup(dst)

			default:
				device.log.Verbosef("Received packet with unknown IP version")
			}

			if peer == nil {
				continue
			}
			elemsForPeer, ok := elemsByPeer[peer]
			if !ok {
				elemsForPeer = device.GetOutboundElementsContainer()
				elemsByPeer[peer] = elemsForPeer
			}
			elemsForPeer.elems = append(elemsForPeer.elems, elem)
			elems[i] = device.GetOutboundElement()
			bufs[i] = mem.Buf{}
		}
		// release the buffers of packets that were not routed
		for i := range bufs[:count] {
			if bufs[i].Valid() {
				cache.Put(bufs[i])
				bufs[i] = mem.Buf{}
			}
		}

		for peer, elemsForPeer := range elemsByPeer {
			if peer.isRunning.Load() {
				peer.StagePackets(elemsForPeer)
				peer.SendStagedPackets()
			} else {
				for _, elem := range elemsForPeer.elems {
					releaseBuffer(elem.buffer)
					device.PutOutboundElement(elem)
				}
				device.PutOutboundElementsContainer(elemsForPeer)
			}
			delete(elemsByPeer, peer)
		}

		if readErr != nil {
			if errors.Is(readErr, mem.ErrNoBuffer) {
				// Every buffer is in use: wait for packets in flight to be released.
				time.Sleep(time.Millisecond)
				continue
			}
			if errors.Is(readErr, tun.ErrTooManySegments) {
				// TODO: record stat for this
				// This will happen if MSS is surprisingly small (< 576)
				// coincident with reasonably high throughput.
				device.log.Verbosef("Dropped some packets from multi-segment read: %v", readErr)
				continue
			}
			if !device.isClosed() {
				if !errors.Is(readErr, os.ErrClosed) {
					device.log.Errorf("Failed to read packet from TUN device: %v", readErr)
				}
				go device.Close()
			}
			return
		}
	}
}

// MaxStagedPackets is the most packets staged for a peer, such as while it has
// no session.
const MaxStagedPackets = 1024

// StagePackets stages elems, or drops them if the peer already has
// QueueStagedSize batches or MaxStagedPackets packets staged. Packets come from
// a fixed pool, so staging is bounded by packets, not only batches; and staged
// packets wait for a session, which newer ones would wait for no less, so the
// queue keeps what it has.
func (peer *Peer) StagePackets(elems *QueueOutboundElementsContainer) {
	if peer.queue.stagedPackets.Load()+int64(len(elems.elems)) <= MaxStagedPackets && peer.pushStaged(elems) {
		return
	}
	for _, elem := range elems.elems {
		releaseBuffer(elem.buffer)
		peer.device.PutOutboundElement(elem)
	}
	peer.device.PutOutboundElementsContainer(elems)
}

// pushStaged stages c if the queue has room for another batch.
func (peer *Peer) pushStaged(c *QueueOutboundElementsContainer) bool {
	n := int64(len(c.elems))
	peer.queue.stagedPackets.Add(n)
	select {
	case peer.queue.staged <- c:
		return true
	default:
		peer.queue.stagedPackets.Add(-n)
		return false
	}
}

// usableKeypair returns the keypair to send with, or nil if the peer needs a
// handshake first.
func (peer *Peer) usableKeypair() *Keypair {
	keypair := peer.keypairs.Current()
	if keypair == nil || keypair.sendNonce.Load() >= RejectAfterMessages || time.Since(keypair.created) >= RejectAfterTime {
		return nil
	}
	return keypair
}

func (peer *Peer) SendStagedPackets() {
top:
	if len(peer.queue.staged) == 0 || !peer.device.isUp() {
		return
	}

	keypair := peer.usableKeypair()
	if keypair == nil {
		peer.SendHandshakeInitiation(false)
		return
	}

	for {
		var elemsContainerOOO *QueueOutboundElementsContainer
		select {
		case elemsContainer := <-peer.queue.staged:
			peer.queue.stagedPackets.Add(-int64(len(elemsContainer.elems)))
			i := 0
			for _, elem := range elemsContainer.elems {
				elem.peer = peer
				elem.nonce = keypair.sendNonce.Add(1) - 1
				if elem.nonce >= RejectAfterMessages {
					keypair.sendNonce.Store(RejectAfterMessages)
					if elemsContainerOOO == nil {
						elemsContainerOOO = peer.device.GetOutboundElementsContainer()
					}
					elemsContainerOOO.elems = append(elemsContainerOOO.elems, elem)
					continue
				} else {
					elemsContainer.elems[i] = elem
					i++
				}

				elem.keypair = keypair
			}
			elemsContainer.Lock()
			elemsContainer.elems = elemsContainer.elems[:i]

			if elemsContainerOOO != nil {
				peer.StagePackets(elemsContainerOOO) // XXX: Out of order, but we can't front-load go chans
			}

			if len(elemsContainer.elems) == 0 {
				peer.device.PutOutboundElementsContainer(elemsContainer)
				goto top
			}

			// add to parallel and sequential queue
			if peer.isRunning.Load() {
				peer.queue.outbound.c <- elemsContainer
				peer.device.queue.encryption.c <- elemsContainer
			} else {
				for _, elem := range elemsContainer.elems {
					releaseBuffer(elem.buffer)
					peer.device.PutOutboundElement(elem)
				}
				peer.device.PutOutboundElementsContainer(elemsContainer)
			}

			if elemsContainerOOO != nil {
				goto top
			}
		default:
			return
		}
	}
}

func (peer *Peer) FlushStagedPackets() {
	for {
		select {
		case elemsContainer := <-peer.queue.staged:
			peer.queue.stagedPackets.Add(-int64(len(elemsContainer.elems)))
			for _, elem := range elemsContainer.elems {
				releaseBuffer(elem.buffer)
				peer.device.PutOutboundElement(elem)
			}
			peer.device.PutOutboundElementsContainer(elemsContainer)
		default:
			return
		}
	}
}

func calculatePaddingSize(packetSize, mtu int) int {
	lastUnit := packetSize
	if mtu == 0 {
		return ((lastUnit + PaddingMultiple - 1) & ^(PaddingMultiple - 1)) - lastUnit
	}
	if lastUnit > mtu {
		lastUnit %= mtu
	}
	paddedSize := ((lastUnit + PaddingMultiple - 1) & ^(PaddingMultiple - 1))
	if paddedSize > mtu {
		paddedSize = mtu
	}
	return paddedSize - lastUnit
}

// makeRoom moves elem's packet to a buffer from the pool unless its buffer has
// room around it for the header, the padding for mtu and the tag, as a packet
// forwarded from another peer may not. It reports false if no buffer was
// available.
func (device *Device) makeRoom(elem *QueueOutboundElement, mtu int) bool {
	paddingSize := calculatePaddingSize(elem.buffer.Len(), mtu)
	if elem.buffer.Headroom() >= MessageTransportHeaderSize && elem.buffer.Tailroom() >= paddingSize+chacha20poly1305.Overhead {
		return true
	}
	moved, ok := device.copyMessage(elem.buffer.Packet())
	releaseBuffer(elem.buffer)
	elem.buffer = moved
	return ok
}

/* Encrypts the elements in the queue
 * and marks them for sequential consumption (by releasing the mutex)
 *
 * Obs. One instance per core
 */
func (device *Device) RoutineEncryption(id int) {
	var paddingZeros [PaddingMultiple]byte
	var nonce [chacha20poly1305.NonceSize]byte

	defer device.log.Verbosef("Routine: encryption worker %d - stopped", id)
	device.log.Verbosef("Routine: encryption worker %d - started", id)

	for elemsContainer := range device.queue.encryption.c {
		mtu := int(device.tun.mtu.Load())
		for _, elem := range elemsContainer.elems {
			if !device.makeRoom(elem, mtu) {
				elem.packet = nil
				continue
			}
			off := elem.buffer.Headroom()
			window := elem.buffer.Bytes()

			// populate header fields
			header := window[off-MessageTransportHeaderSize : off]

			fieldType := header[0:4]
			fieldReceiver := header[4:8]
			fieldNonce := header[8:16]

			binary.LittleEndian.PutUint32(fieldType, MessageTransportType)
			binary.LittleEndian.PutUint32(fieldReceiver, elem.keypair.remoteIndex)
			binary.LittleEndian.PutUint64(fieldNonce, elem.nonce)

			// pad content to multiple of 16
			elem.packet = window[off : off+elem.buffer.Len()]
			paddingSize := calculatePaddingSize(len(elem.packet), mtu)
			elem.packet = append(elem.packet, paddingZeros[:paddingSize]...)

			// encrypt content and release to consumer

			binary.LittleEndian.PutUint64(nonce[4:], elem.nonce)
			elem.packet = elem.keypair.send.Seal(
				header,
				nonce[:],
				elem.packet,
				nil,
			)
			elem.buffer.SetPacket(off-MessageTransportHeaderSize, len(elem.packet))
		}
		elemsContainer.Unlock()
	}
}

// partitionBuffersByEndpoint appends bufs to outBufs grouped by endpoint, and
// their endpoints to outEps, keeping the order of the buffers of each endpoint.
// A nil endpoint is the peer's default endpoint.
func partitionBuffersByEndpoint(bufs []mem.Buf, eps []udp.Endpoint, outBufs *[]mem.Buf, outEps *[]udp.Endpoint, peer *Peer) error {
	// use a naive O(n^2) algorithm since n is expected to be small
	peer.endpoint.Lock()
	for i := range eps {
		if eps[i] == nil {
			if len(peer.endpoint.val) == 0 {
				peer.endpoint.Unlock()
				return errors.New("no known endpoints for peer")
			}
			eps[i] = peer.endpoint.val[0]
		}
	}
	peer.endpoint.Unlock()

	for i := range bufs {
		if eps[i] == nil {
			continue // in an earlier group
		}
		current := eps[i]
		for j := i; j < len(bufs); j++ {
			if eps[j] == current {
				*outBufs = append(*outBufs, bufs[j])
				*outEps = append(*outEps, current)
				eps[j] = nil
			}
		}
	}
	return nil
}

func (peer *Peer) RoutineSequentialSender(maxBatchSize int) {
	device := peer.device
	defer func() {
		defer device.log.Verbosef("%v - Routine: sequential sender - stopped", peer)
		peer.stopping.Done()
	}()
	device.log.Verbosef("%v - Routine: sequential sender - started", peer)

	bufs := make([]mem.Buf, 0, maxBatchSize)
	parBufs := make([]mem.Buf, 0, maxBatchSize)
	eps := make([]udp.Endpoint, 0, maxBatchSize)
	parEps := make([]udp.Endpoint, 0, maxBatchSize)

	for elemsContainer := range peer.queue.outbound.c {
		bufs = bufs[:0]
		eps = eps[:0]
		parBufs = parBufs[:0]
		parEps = parEps[:0]
		if elemsContainer == nil {
			return
		}
		if !peer.isRunning.Load() {
			// peer has been stopped; return re-usable elems to the shared pool.
			// This is an optimization only. It is possible for the peer to be stopped
			// immediately after this check, in which case, elem will get processed.
			// The timers and SendBuffers code are resilient to a few stragglers.
			// TODO: rework peer shutdown order to ensure
			// that we never accidentally keep timers alive longer than necessary.
			elemsContainer.Lock()
			for _, elem := range elemsContainer.elems {
				releaseBuffer(elem.buffer)
				device.PutOutboundElement(elem)
			}
			device.PutOutboundElementsContainer(elemsContainer)
			continue
		}
		dataSent := false
		elemsContainer.Lock()
		for _, elem := range elemsContainer.elems {
			if elem.packet == nil {
				continue // no buffer to encrypt it in
			}
			if len(elem.packet) != MessageKeepaliveSize {
				dataSent = true
			}
			bufs = append(bufs, elem.buffer)
			eps = append(eps, elem.endpoint)
		}

		peer.timersAnyAuthenticatedPacketTraversal(false)
		peer.timersAnyAuthenticatedPacketSent()

		err := partitionBuffersByEndpoint(bufs, eps, &parBufs, &parEps, peer)
		if err == nil && len(parBufs) > 0 {
			err = peer.SendBuffers(parBufs, parEps)
		}
		if dataSent {
			peer.timersDataSent()
		}
		for _, elem := range elemsContainer.elems {
			releaseBuffer(elem.buffer)
			device.PutOutboundElement(elem)
		}
		device.PutOutboundElementsContainer(elemsContainer)
		if err != nil {
			var errGSO udp.ErrUDPGSODisabled
			if errors.As(err, &errGSO) {
				device.log.Verbosef(err.Error())
				err = errGSO.RetryErr
			}
		}
		if err != nil {
			device.log.Errorf("%v - Failed to send data packets: %v", peer, err)
			continue
		}

		peer.keepKeyFreshSending()
	}
}
