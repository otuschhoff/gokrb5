package credentials

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"strings"
	"time"
)

const (
	kcmProtocolMajor uint8 = 2
	kcmProtocolMinor uint8 = 0

	kcmOpGenNew           uint16 = 3
	kcmOpInitialize       uint16 = 4
	kcmOpDestroy          uint16 = 5
	kcmOpStore            uint16 = 6
	kcmOpGetPrincipal     uint16 = 8
	kcmOpGetCacheUUIDList uint16 = 19
	kcmOpGetCacheByUUID   uint16 = 20
	kcmOpGetDefaultCache  uint16 = 21
	kcmOpGetKDCOffset     uint16 = 23
	kcmOpSetKDCOffset     uint16 = 24
	kcmOpGetCredUUIDList  uint16 = 13001
	kcmOpGetCredByUUID    uint16 = 13002

	kcmUUIDSize       = 16
	kcmHeaderSize     = 4 // major(1) + minor(1) + opcode(2)
	kcmFramePrefix    = 4 + kcmHeaderSize
	kcmMaxRequestSize = 10 << 20
	kcmMaxReplySize   = 10 << 20
	kcmIOTimeout      = 5 * time.Second

	// MIT krb5 error codes returned by KCM daemons (sssd-kcm / Heimdal).
	krb5ErrFCCNoFile  int32 = -1765328189
	krb5ErrCCNotFound int32 = -1765328243
	krb5ErrCCEnd      int32 = -1765328242
)

// KCMError represents a non-zero Kerberos status code returned by a KCM daemon.
type KCMError struct {
	Op   uint16
	Code int32
}

// Error implements the error interface.
func (e *KCMError) Error() string {
	return fmt.Sprintf("KCM op %d failed with status %d", e.Op, e.Code)
}

// Unwrap maps KCM not-found status codes to fs.ErrNotExist.
func (e *KCMError) Unwrap() error {
	if e.Code == krb5ErrFCCNoFile || e.Code == krb5ErrCCNotFound {
		return fs.ErrNotExist
	}
	return nil
}

type kcmClient struct {
	dial        func() (net.Conn, error)
	dialContext func(context.Context) (net.Conn, error)
}

func (k *kcmClient) callContext(ctx context.Context, op uint16, parts ...[]byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("KCM op %d cancelled: %w", op, err)
	}
	payloadLen := 0
	for _, part := range parts {
		if len(part) > kcmMaxRequestSize-payloadLen {
			return nil, fmt.Errorf("KCM op %d request exceeds size limit", op)
		}
		payloadLen += len(part)
	}

	attemptCtx, cancel := context.WithTimeout(ctx, kcmIOTimeout)
	defer cancel()

	var (
		conn net.Conn
		err  error
	)
	if k.dialContext != nil {
		conn, err = k.dialContext(attemptCtx)
	} else {
		conn, err = k.dial()
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()

	deadline, _ := attemptCtx.Deadline()
	if serr := conn.SetDeadline(deadline); serr != nil {
		return nil, fmt.Errorf("set KCM socket deadline: %w", serr)
	}
	stop := context.AfterFunc(attemptCtx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()

	if werr := writeKCMRequest(conn, op, payloadLen, parts); werr != nil {
		if ctxErr := attemptCtx.Err(); ctxErr != nil {
			return nil, fmt.Errorf("KCM op %d cancelled: %w", op, ctxErr)
		}
		return nil, werr
	}

	reply, err := readKCMReply(conn, op)
	if err != nil {
		if ctxErr := attemptCtx.Err(); ctxErr != nil {
			return nil, fmt.Errorf("KCM op %d cancelled: %w", op, ctxErr)
		}
		return nil, err
	}
	return reply, nil
}

func writeKCMRequest(conn net.Conn, op uint16, payloadLen int, parts [][]byte) error {
	var header [kcmFramePrefix]byte
	reqLen := uint32(kcmHeaderSize + payloadLen) // #nosec G115 -- payloadLen is bounded by kcmMaxRequestSize.
	binary.BigEndian.PutUint32(header[0:4], reqLen)
	header[4] = kcmProtocolMajor
	header[5] = kcmProtocolMinor
	binary.BigEndian.PutUint16(header[6:8], op)

	// Use scatter-gather writev via net.Buffers to avoid copying payload parts into a temporary frame buffer.
	var stackBufs [4][]byte
	bufs := stackBufs[:0]
	bufs = append(bufs, header[:])
	for _, part := range parts {
		if len(part) > 0 {
			bufs = append(bufs, part)
		}
	}
	netBufs := net.Buffers(bufs)
	if _, err := netBufs.WriteTo(conn); err != nil {
		return fmt.Errorf("write KCM request: %w", err)
	}
	return nil
}

func readKCMReply(r io.Reader, op uint16) ([]byte, error) {
	var lenBuf [4]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return nil, fmt.Errorf("read KCM reply length: %w", err)
	}
	replyLen := binary.BigEndian.Uint32(lenBuf[:])
	if replyLen < 4 || replyLen > kcmMaxReplySize {
		return nil, fmt.Errorf("invalid KCM reply length %d", replyLen)
	}

	reply := make([]byte, replyLen)
	if _, err := io.ReadFull(r, reply); err != nil {
		return nil, fmt.Errorf("read KCM reply payload: %w", err)
	}
	status := int32(binary.BigEndian.Uint32(reply[:4])) // #nosec G115 -- KCM status is a signed 32-bit Kerberos error code on the wire.
	if status != 0 {
		return nil, &KCMError{Op: op, Code: status}
	}
	return reply[4:], nil
}

func (k *kcmClient) resolveNameContext(ctx context.Context, residual string) (string, error) {
	if residual != "" {
		return residual, nil
	}
	reply, err := k.callContext(ctx, kcmOpGetDefaultCache)
	if err != nil {
		return "", err
	}
	return readKCMString(reply), nil
}

func (k *kcmClient) loadContext(ctx context.Context, residual string) (*CCache, error) {
	name, err := k.resolveNameContext(ctx, residual)
	if err != nil {
		return new(CCache), err
	}
	nameBytes := encodeKCMString(name)
	princReply, err := k.callContext(ctx, kcmOpGetPrincipal, nameBytes)
	if err != nil {
		return new(CCache), err
	}
	princ, err := unmarshalV4Principal(princReply)
	if err != nil {
		return new(CCache), fmt.Errorf("unmarshal KCM principal: %w", err)
	}
	c := NewCCache(princ.PrincipalName, princ.Realm)
	k.loadKDCOffsetContext(ctx, nameBytes, c)
	if err := k.loadCredentialsContext(ctx, nameBytes, c); err != nil {
		return new(CCache), err
	}
	c.Path = CCacheSchemeKCM + ":" + name
	return c, nil
}

func (k *kcmClient) loadKDCOffsetContext(ctx context.Context, nameBytes []byte, c *CCache) {
	offsetReply, err := k.callContext(ctx, kcmOpGetKDCOffset, nameBytes)
	if err != nil || len(offsetReply) < 4 {
		return
	}
	secs := int32(binary.BigEndian.Uint32(offsetReply[:4])) // #nosec G115 -- signed 32-bit KDC offset seconds.
	c.SetKDCTimeOffset(time.Duration(secs) * time.Second)
}

func (k *kcmClient) loadCredentialsContext(ctx context.Context, nameBytes []byte, c *CCache) error {
	uuidReply, err := k.callContext(ctx, kcmOpGetCredUUIDList, nameBytes)
	if err != nil {
		return err
	}
	if len(uuidReply)%kcmUUIDSize != 0 {
		return errors.New("invalid KCM credential UUID list length")
	}
	c.Credentials = make([]*Credential, 0, len(uuidReply)/kcmUUIDSize)
	for off := 0; off < len(uuidReply); off += kcmUUIDSize {
		credReply, cerr := k.callContext(ctx, kcmOpGetCredByUUID, nameBytes, uuidReply[off:off+kcmUUIDSize])
		if cerr != nil {
			if kerr, ok := errors.AsType[*KCMError](cerr); ok && kerr.Code == krb5ErrCCEnd {
				continue
			}
			return cerr
		}
		cred, uerr := unmarshalV4Credential(credReply)
		if uerr != nil {
			return fmt.Errorf("unmarshal KCM credential: %w", uerr)
		}
		c.Credentials = append(c.Credentials, cred)
	}
	return nil
}

func (k *kcmClient) resolveWriteNameContext(ctx context.Context, residual string) (string, error) {
	if residual != "" {
		return residual, nil
	}
	if resolved, err := k.resolveNameContext(ctx, ""); err == nil && resolved != "" {
		return resolved, nil
	}
	genReply, err := k.callContext(ctx, kcmOpGenNew)
	if err != nil {
		return "", err
	}
	return readKCMString(genReply), nil
}

func (k *kcmClient) writeContext(ctx context.Context, residual string, c *CCache) error {
	name, err := k.resolveWriteNameContext(ctx, residual)
	if err != nil {
		return err
	}
	nameBytes := encodeKCMString(name)

	var buf bytes.Buffer
	if err := marshalV4PrincipalInto(&buf, c.DefaultPrincipal); err != nil {
		return fmt.Errorf("marshal KCM default principal: %w", err)
	}
	if _, err := k.callContext(ctx, kcmOpInitialize, nameBytes, buf.Bytes()); err != nil {
		return err
	}
	if offset, ok := c.KDCTimeOffset(); ok {
		var offBuf [4]byte
		secs := int32(offset / time.Second)                 // #nosec G115 -- KDC offset is bounded by cache int32 seconds.
		binary.BigEndian.PutUint32(offBuf[:], uint32(secs)) // #nosec G115 -- wire encoding of signed int32 bit pattern.
		_, _ = k.callContext(ctx, kcmOpSetKDCOffset, nameBytes, offBuf[:])
	}
	for i, cred := range c.Credentials {
		if err := marshalV4CredentialInto(&buf, cred); err != nil {
			return fmt.Errorf("marshal KCM credential %d: %w", i, err)
		}
		if _, err := k.callContext(ctx, kcmOpStore, nameBytes, buf.Bytes()); err != nil {
			return err
		}
	}
	c.Path = CCacheSchemeKCM + ":" + name
	return nil
}

func (k *kcmClient) destroyContext(ctx context.Context, residual string) error {
	name, err := k.resolveNameContext(ctx, residual)
	if err != nil {
		return err
	}
	_, err = k.callContext(ctx, kcmOpDestroy, encodeKCMString(name))
	return err
}

func (k *kcmClient) listContext(ctx context.Context) ([]string, error) {
	uuidReply, err := k.callContext(ctx, kcmOpGetCacheUUIDList)
	if err != nil {
		return nil, err
	}
	if len(uuidReply)%kcmUUIDSize != 0 {
		return nil, errors.New("invalid KCM cache UUID list length")
	}
	names := make([]string, 0, len(uuidReply)/kcmUUIDSize)
	for off := 0; off < len(uuidReply); off += kcmUUIDSize {
		nameReply, cerr := k.callContext(ctx, kcmOpGetCacheByUUID, uuidReply[off:off+kcmUUIDSize])
		if cerr != nil {
			return nil, cerr
		}
		names = append(names, CCacheSchemeKCM+":"+readKCMString(nameReply))
	}
	return names, nil
}

func encodeKCMString(s string) []byte {
	b := make([]byte, len(s)+1)
	copy(b, s)
	return b
}

func readKCMString(b []byte) string {
	before, _, found := bytes.Cut(b, []byte{0})
	if !found {
		return strings.TrimSpace(string(b))
	}
	return string(before)
}
