package main

import (
	"github.com/encodeous/amide-io/mem"
	"github.com/encodeous/polyamide-wireguard-go/device"
)

// newPool reserves the packet buffers of the device: 64 MiB, committed by the
// system as blocks are first used. Every buffer has room to build a transport
// message around its packet, and the largest holds a 64 KiB UDP read.
func newPool() (*mem.Pool, error) {
	const (
		headroom = device.MessageTransportHeaderSize
		tailroom = 32 // at least device.MessageTailroom
		large    = (headroom + 1<<16 - 1 + 63) &^ 63
	)
	return mem.NewPool(mem.PoolConfig{
		Headroom: headroom,
		Tailroom: tailroom,
		Classes: []mem.Class{
			{Size: 2 << 10, Count: 16384},
			{Size: 16 << 10, Count: 512},
			{Size: large, Count: 368},
		},
	})
}
