//go:build !android && !ios && !windows

/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package device

import "github.com/encodeous/amide-io/udp"

// Each queue element is a batch of up to QueueStagedSize packets. Packet
// buffers come from a fixed pool, so the queues are kept short: a deep queue
// would hold the pool rather than let packets be dropped early.
const (
	QueueStagedSize            = udp.IdealBatchSize
	QueueOutboundSize          = 256
	QueueInboundSize           = 256
	QueueHandshakeSize         = 1024
	MaxSegmentSize             = (1 << 16) - 1 // largest possible UDP datagram
	PreallocatedBuffersPerPool = 0             // Disable and allow for infinite memory growth
)
