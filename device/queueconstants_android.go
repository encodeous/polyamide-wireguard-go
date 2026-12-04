/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package device

import "github.com/encodeous/amide-io/udp"

/* Reduce memory consumption for Android */

const (
	QueueStagedSize            = udp.IdealBatchSize
	QueueOutboundSize          = 256
	QueueInboundSize           = 256
	QueueHandshakeSize         = 1024
	MaxSegmentSize             = (1 << 16) - 1 // largest possible UDP datagram
	PreallocatedBuffersPerPool = 4096
)
