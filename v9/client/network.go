package client

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"sync"
	"time"

	"github.com/otuschhoff/gokrb5/v9/iana/errorcode"
	"github.com/otuschhoff/gokrb5/v9/messages"
)

//nolint:gochecknoglobals // Stateless sync.Pool reusing 64 KiB UDP scratch buffers across KDC calls.
var udpRecvBufPool = sync.Pool{
	New: func() any {
		return new([maxUDPDatagramSize]byte)
	},
}

const (
	maxKDCResponseSize = 16 << 20
	kdcTimeout         = 5 * time.Second
	maxUDPDatagramSize = 65535
	kdcTCPHeaderSize   = 4
)

// sendToKDC performs network actions to send data to the KDC.
func (cl *Client) sendToKDC(b []byte, realm string) ([]byte, error) {
	return cl.sendToKDCContext(context.Background(), b, realm)
}

func (cl *Client) sendToKDCContext(ctx context.Context, b []byte, realm string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("KDC request cancelled: %w", err)
	}
	switch limit := cl.config.LibDefaults.UDPPreferenceLimit; {
	case limit == 1:
		// 1 means we should always use TCP
		return cl.sendToKDCOnlyTCPContext(ctx, realm, b)
	case len(b) <= limit:
		return cl.sendToKDCUDPFirstContext(ctx, realm, b)
	default:
		return cl.sendToKDCTCPFirstContext(ctx, realm, b)
	}
}

func (cl *Client) sendToKDCOnlyTCPContext(ctx context.Context, realm string, b []byte) ([]byte, error) {
	reply, err := cl.sendKDCTCPContext(ctx, realm, b)
	if err == nil {
		return reply, nil
	}
	if e, ok := errors.AsType[messages.KRBError](err); ok {
		return reply, e
	}
	return reply, fmt.Errorf("communication error with KDC via TCP: %w", err)
}

func (cl *Client) sendToKDCUDPFirstContext(ctx context.Context, realm string, b []byte) ([]byte, error) {
	reply, errudp := cl.sendKDCUDPContext(ctx, realm, b)
	if errudp == nil {
		return reply, nil
	}
	if e, ok := errors.AsType[messages.KRBError](errudp); ok && e.ErrorCode != errorcode.KRB_ERR_RESPONSE_TOO_BIG {
		return reply, e
	}
	if ctx.Err() != nil {
		return reply, errudp
	}
	reply, errtcp := cl.sendKDCTCPContext(ctx, realm, b)
	if errtcp == nil {
		return reply, nil
	}
	if e, ok := errors.AsType[messages.KRBError](errtcp); ok {
		return reply, e
	}
	return reply, fmt.Errorf("failed to communicate with KDC via UDP and TCP: %w", errors.Join(errudp, errtcp))
}

func (cl *Client) sendToKDCTCPFirstContext(ctx context.Context, realm string, b []byte) ([]byte, error) {
	rb, errtcp := cl.sendKDCTCPContext(ctx, realm, b)
	if errtcp == nil {
		return rb, nil
	}
	if e, ok := errors.AsType[messages.KRBError](errtcp); ok {
		return rb, e
	}
	if ctx.Err() != nil {
		return rb, errtcp
	}
	rb, errudp := cl.sendKDCUDPContext(ctx, realm, b)
	if errudp == nil {
		return rb, nil
	}
	if e, ok := errors.AsType[messages.KRBError](errudp); ok {
		return rb, e
	}
	return rb, fmt.Errorf("failed to communicate with KDC via TCP and UDP: %w", errors.Join(errtcp, errudp))
}

// sendKDCUDPContext sends bytes to the KDC via UDP.
func (cl *Client) sendKDCUDPContext(ctx context.Context, realm string, b []byte) ([]byte, error) {
	var r []byte
	_, kdcs, err := cl.config.GetKDCsContext(ctx, realm, false)
	if err != nil {
		return r, fmt.Errorf("discover UDP KDCs: %w", err)
	}
	r, err = cl.sendToServersContext(ctx, kdcs, realm, b, false)
	if err != nil {
		return r, err
	}
	return checkForKRBError(r)
}

func dialSendUDP(kdcs map[int]string, b []byte) ([]byte, error) {
	return dialSendContext(context.Background(), &net.Dialer{Timeout: kdcTimeout}, kdcTimeout, "udp", kdcs, b, sendUDP)
}

func (cl *Client) dialSendUDPContext(ctx context.Context, kdcs map[int]string, b []byte) ([]byte, error) {
	return dialSendContext(ctx, cl.settings.netDialer(), cl.settings.attemptTimeoutDuration(), "udp", kdcs, b, sendUDP)
}

func dialSendContext(
	ctx context.Context,
	dialer *net.Dialer,
	timeout time.Duration,
	network string,
	kdcs map[int]string,
	b []byte,
	sendFn func(net.Conn, []byte) ([]byte, error),
) ([]byte, error) {
	var errs []error
	for i := 1; i <= len(kdcs); i++ {
		if err := ctx.Err(); err != nil {
			errs = append(errs, err)
			break
		}
		attemptCtx, cancel := context.WithTimeout(ctx, timeout)
		conn, err := dialer.DialContext(attemptCtx, network, kdcs[i])
		if err != nil {
			cancel()
			errs = append(errs, fmt.Errorf("error establishing connection to %s: %w", kdcs[i], err))
			continue
		}
		deadline, _ := attemptCtx.Deadline()
		if ierr := conn.SetDeadline(deadline); ierr != nil {
			cancel()
			closeErr := conn.Close()
			errs = append(errs, fmt.Errorf("error setting deadline on connection to %s: %w", kdcs[i], ierr))
			if closeErr != nil {
				errs = append(errs, fmt.Errorf("error closing connection to %s: %w", kdcs[i], closeErr))
			}
			continue
		}
		stop := context.AfterFunc(attemptCtx, func() { _ = conn.SetDeadline(time.Now()) })
		rb, err := sendFn(conn, b)
		stop()
		if ctxErr := attemptCtx.Err(); ctxErr != nil {
			err = ctxErr
		}
		cancel()
		if err != nil {
			errs = append(errs, fmt.Errorf("error sending to %s: %w", kdcs[i], err))
			continue
		}
		return rb, nil
	}
	return nil, kdcAttemptsError(errs)
}

// sendUDP sends bytes to connection over UDP.
func sendUDP(conn net.Conn, b []byte) ([]byte, error) {
	return exchangeAndClose(conn, b, exchangeUDP)
}

func exchangeUDP(conn net.Conn, b []byte) ([]byte, error) {
	var r []byte
	n, err := conn.Write(b)
	if err != nil {
		return r, fmt.Errorf("error sending to (%s): %w", conn.RemoteAddr().String(), err)
	}
	if n != len(b) {
		return r, fmt.Errorf("error sending to (%s): %w", conn.RemoteAddr().String(), io.ErrShortWrite)
	}
	bufPtr, ok := udpRecvBufPool.Get().(*[maxUDPDatagramSize]byte)
	if !ok || bufPtr == nil {
		bufPtr = new([maxUDPDatagramSize]byte)
	}
	defer udpRecvBufPool.Put(bufPtr)
	n, err = conn.Read(bufPtr[:])
	if err != nil {
		return nil, fmt.Errorf("sending over UDP failed to %s: %w", conn.RemoteAddr().String(), err)
	}
	if n < 1 {
		return nil, fmt.Errorf("no response data from %s", conn.RemoteAddr().String())
	}
	// Copy into a right-sized slice so the pooled 64 KiB receive buffer is not retained.
	r = make([]byte, n)
	copy(r, bufPtr[:n])
	return r, nil
}

// sendKDCTCPContext sends bytes to the KDC via TCP.
func (cl *Client) sendKDCTCPContext(ctx context.Context, realm string, b []byte) ([]byte, error) {
	var r []byte
	_, kdcs, err := cl.config.GetKDCsContext(ctx, realm, true)
	if err != nil {
		return r, fmt.Errorf("discover TCP KDCs: %w", err)
	}
	r, err = cl.sendToServersContext(ctx, kdcs, realm, b, true)
	if err != nil {
		return r, err
	}
	return checkForKRBError(r)
}

func dialSendTCP(kdcs map[int]string, b []byte) ([]byte, error) {
	return dialSendContext(context.Background(), &net.Dialer{Timeout: kdcTimeout}, kdcTimeout, "tcp", kdcs, b, sendTCP)
}

func (cl *Client) dialSendTCPContext(ctx context.Context, kdcs map[int]string, b []byte) ([]byte, error) {
	return dialSendContext(ctx, cl.settings.netDialer(), cl.settings.attemptTimeoutDuration(), "tcp", kdcs, b, sendTCP)
}

// sendTCP sends bytes to connection over TCP.
func sendTCP(conn net.Conn, b []byte) ([]byte, error) {
	return exchangeAndClose(conn, b, exchangeTCP)
}

func exchangeAndClose(conn net.Conn, b []byte, exchange func(net.Conn, []byte) ([]byte, error)) ([]byte, error) {
	reply, err := exchange(conn, b)
	if closeErr := conn.Close(); closeErr != nil {
		return nil, errors.Join(err, fmt.Errorf("close KDC connection: %w", closeErr))
	}
	return reply, err
}

func clientUint32FromInt(name string, value int) (uint32, error) {
	if value < 0 || uint64(value) > math.MaxUint32 { // #nosec G115 -- nonnegative branch is bounded before conversion.
		return 0, fmt.Errorf("%s %d exceeds uint32 range", name, value)
	}
	return uint32(value), nil // #nosec G115 -- bounded by MaxUint32 above.
}

func clientUint16FromInt(name string, value int) (uint16, error) {
	if value < 0 || value > math.MaxUint16 {
		return 0, fmt.Errorf("%s %d exceeds uint16 range", name, value)
	}
	return uint16(value), nil
}

func kdcAttemptsError(attempts []error) error {
	if len(attempts) == 0 {
		return errors.New("no KDC servers configured")
	}
	return fmt.Errorf("error sending Kerberos message: %w", errors.Join(attempts...))
}

func exchangeTCP(conn net.Conn, b []byte) ([]byte, error) {
	var r []byte
	if uint64(len(b)) > math.MaxUint32 {
		return nil, errors.New("KDC request exceeds the TCP frame size")
	}
	// RFC 4120 7.2.2 specifies the first 4 bytes indicate the length of the message in big endian order.
	hb := make([]byte, kdcTCPHeaderSize, kdcTCPHeaderSize+len(b))
	length, err := clientUint32FromInt("KDC TCP frame length", len(b))
	if err != nil {
		return nil, err
	}
	binary.BigEndian.PutUint32(hb, length)
	b = append(hb, b...)

	if _, err := io.Copy(conn, bytes.NewReader(b)); err != nil {
		return r, fmt.Errorf("error sending to KDC (%s): %w", conn.RemoteAddr().String(), err)
	}

	sh := make([]byte, kdcTCPHeaderSize)
	if _, err := io.ReadFull(conn, sh); err != nil {
		return r, fmt.Errorf("error reading response size header: %w", err)
	}
	s := binary.BigEndian.Uint32(sh)
	if s == 0 {
		return r, fmt.Errorf("no response data from KDC %s", conn.RemoteAddr().String())
	}
	if s > maxKDCResponseSize {
		return r, fmt.Errorf("KDC response from %s exceeds %d bytes", conn.RemoteAddr().String(), maxKDCResponseSize)
	}

	rb := make([]byte, s)
	if _, err := io.ReadFull(conn, rb); err != nil {
		return r, fmt.Errorf("error reading response: %w", err)
	}
	return rb, nil
}

// checkForKRBError checks if the response bytes from the KDC are a KRBError.
func checkForKRBError(b []byte) ([]byte, error) {
	var KRBErr messages.KRBError
	if err := KRBErr.Unmarshal(b); err == nil {
		return b, KRBErr
	}
	return b, nil
}
