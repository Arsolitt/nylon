package core

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/encodeous/nylon/polyamide/ipc"
	"github.com/encodeous/nylon/protocol"
)

func SendIPCRequest(itf string, req *protocol.IpcRequest) (*protocol.IpcResponse, error) {
	var (
		conn     net.Conn
		err      error
		deadline time.Time
	)
	switch req.Request.(type) {
	case *protocol.IpcRequest_PrefixStatus, *protocol.IpcRequest_PrefixMaintenance:
		timeout := 5 * time.Second
		if wait := time.Duration(req.GetPrefixMaintenance().GetWaitNs()); wait > 0 {
			// Leave room for the daemon to return its own timeout diagnosis.
			timeout = min(wait, MaxPrefixWait) + time.Second
		}
		deadline = time.Now().Add(timeout)
		conn, err = ipc.UAPIDialTimeout(itf, timeout)
	default:
		conn, err = ipc.UAPIDial(itf)
	}
	if err != nil {
		return nil, fmt.Errorf("connect to %s: %w", itf, err)
	}
	defer func() { _ = conn.Close() }()
	return sendIPCRequest(conn, req, deadline)
}

func sendIPCRequest(conn net.Conn, req *protocol.IpcRequest, deadline time.Time) (*protocol.IpcResponse, error) {
	if !deadline.IsZero() {
		if err := conn.SetDeadline(deadline); err != nil {
			return nil, fmt.Errorf("set IPC deadline: %w", err)
		}
	}
	rw := bufio.NewReadWriter(bufio.NewReader(conn), bufio.NewWriter(conn))

	if _, err := rw.WriteString("get=nylon\n"); err != nil {
		return nil, err
	}

	data, err := pjMarshal.Marshal(req)
	if err != nil {
		return nil, err
	}
	if _, err := rw.Write(data); err != nil {
		return nil, err
	}
	if _, err := rw.WriteString("\n"); err != nil {
		return nil, err
	}
	if err := rw.Flush(); err != nil {
		return nil, err
	}

	line, err := rw.ReadBytes('\n')
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}

	resp := &protocol.IpcResponse{}
	if err := pjUnmarshal.Unmarshal(line, resp); err != nil {
		return nil, errors.New("invalid IPC response")
	}
	return resp, nil
}

func SendIPCStream(itf string, req *protocol.IpcRequest, handler func(*protocol.IpcResponse) error) error {
	conn, err := ipc.UAPIDial(itf)
	if err != nil {
		return fmt.Errorf("connect to %s: %w", itf, err)
	}
	defer func() { _ = conn.Close() }()

	return sendIPCStream(bufio.NewReadWriter(bufio.NewReader(conn), bufio.NewWriter(conn)), req, handler)
}

// sendIPCStream runs the request/response exchange over an established
// connection. A clean end of stream (EOF before any partial line) is success;
// a truncated line or any other read error is reported so callers do not
// mistake a broken stream for a normal shutdown.
func sendIPCStream(rw *bufio.ReadWriter, req *protocol.IpcRequest, handler func(*protocol.IpcResponse) error) error {
	if _, err := rw.WriteString("get=nylon\n"); err != nil {
		return err
	}

	data, err := pjMarshal.Marshal(req)
	if err != nil {
		return err
	}
	if _, err := rw.Write(data); err != nil {
		return err
	}
	if _, err := rw.WriteString("\n"); err != nil {
		return err
	}
	if err := rw.Flush(); err != nil {
		return err
	}

	for {
		line, err := rw.ReadBytes('\n')
		if err != nil {
			if errors.Is(err, io.EOF) {
				if len(line) == 0 {
					return nil
				}
				return fmt.Errorf("read stream: %w", io.ErrUnexpectedEOF)
			}
			return fmt.Errorf("read stream: %w", err)
		}
		resp := &protocol.IpcResponse{}
		if err := pjUnmarshal.Unmarshal(line, resp); err != nil {
			return fmt.Errorf("unmarshal stream response: %w", err)
		}
		if err := handler(resp); err != nil {
			return err
		}
	}
}
