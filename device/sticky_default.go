//go:build !linux

package device

import (
	"github.com/encodeous/amide-io/rwcancel"
	"github.com/encodeous/amide-io/udp"
)

func (device *Device) startRouteListener(_ udp.Socket) (*rwcancel.RWCancel, error) {
	return nil, nil
}
