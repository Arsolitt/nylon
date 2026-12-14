//go:build !linux

package conn

import "net"

func udpGROOption(*net.UDPConn) (int, error) {
	return 0, nil
}

func groKernelSupported() bool {
	return false
}
