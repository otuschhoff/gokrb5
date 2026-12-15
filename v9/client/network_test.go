package client

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/otuschhoff/gokrb5/v9/config"
)

func TestKDCDiscoveryErrorsRetainTransportContext(t *testing.T) {
	cfg := config.New()
	cfg.LibDefaults.DNSLookupKDC = false
	cfg.LibDefaults.UDPPreferenceLimit = 1024
	const realm = "MISSING.TEST"
	cl := mustNewWithPassword(t, "user", realm, "unused", cfg)

	reply, err := cl.sendToKDC([]byte{1}, realm)
	require.ErrorContains(t, err, "discover UDP KDCs")
	require.ErrorContains(t, err, "discover TCP KDCs")
	require.ErrorContains(t, err, "no KDCs defined in configuration")
	require.Empty(t, reply)

	cfg.LibDefaults.UDPPreferenceLimit = 1
	_, err = cl.sendToKDC([]byte{1}, realm)
	require.ErrorContains(t, err, "discover TCP KDCs")
	require.NotContains(t, err.Error(), "discover UDP KDCs")
	require.ErrorContains(t, errors.Unwrap(errors.Unwrap(err)), "no KDCs defined in configuration")
}

const testKDCReply = "KDC"

func mustClientTCPAddr(t *testing.T, value net.Addr) *net.TCPAddr {
	t.Helper()
	result, ok := value.(*net.TCPAddr)
	if !ok {
		t.Fatalf("unexpected type %T", value)
	}
	return result
}

func mustClientUDPAddr(t *testing.T, value net.Addr) *net.UDPAddr {
	t.Helper()
	result, ok := value.(*net.UDPAddr)
	if !ok {
		t.Fatalf("unexpected type %T", value)
	}
	return result
}

func startTCPResponseServer(t *testing.T, response []byte) (*net.TCPAddr, <-chan error) {
	t.Helper()
	listener, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0, Zone: ""})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	serverErr := make(chan error, 1)
	go func() {
		connection, acceptErr := listener.AcceptTCP()
		if acceptErr != nil {
			serverErr <- acceptErr
			return
		}
		defer func() { _ = connection.Close() }()
		header := make([]byte, 4)
		if _, readErr := io.ReadFull(connection, header); readErr != nil {
			serverErr <- readErr
			return
		}
		requestSize := binary.BigEndian.Uint32(header)
		if _, readErr := io.CopyN(io.Discard, connection, int64(requestSize)); readErr != nil {
			serverErr <- readErr
			return
		}
		_, writeErr := io.Copy(connection, bytes.NewReader(response))
		serverErr <- writeErr
	}()
	return mustClientTCPAddr(t, listener.Addr()), serverErr
}

func startSilentKDCServer(
	t *testing.T,
	network string,
) (string, func(net.Conn, []byte) ([]byte, error), <-chan struct{}) {
	t.Helper()
	requestReceived := make(chan struct{})
	if network == "tcp" {
		release := make(chan struct{})
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		t.Cleanup(func() { close(release); _ = listener.Close() })
		go serveSilentTCPKDC(listener, requestReceived, release)
		return listener.Addr().String(), sendTCP, requestReceived
	}
	listener, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		buf := make([]byte, 32)
		if _, _, readErr := listener.ReadFrom(buf); readErr == nil {
			close(requestReceived)
		}
	}()
	return listener.LocalAddr().String(), sendUDP, requestReceived
}

func serveSilentTCPKDC(listener net.Listener, requestReceived chan<- struct{}, release <-chan struct{}) {
	conn, err := listener.Accept()
	if err != nil {
		return
	}
	defer func() { _ = conn.Close() }()
	header := make([]byte, 4)
	if _, err := io.ReadFull(conn, header); err != nil {
		return
	}
	if _, err := io.CopyN(io.Discard, conn, int64(binary.BigEndian.Uint32(header))); err != nil {
		return
	}
	close(requestReceived)
	<-release
}

func TestDialSendContextCancelsActiveRead(t *testing.T) {
	for _, network := range []string{"tcp", "udp"} {
		t.Run(network, func(t *testing.T) {
			address, sendFn, requestReceived := startSilentKDCServer(t, network)

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			result := make(chan error, 1)
			go func() {
				_, err := dialSendContext(ctx, &net.Dialer{}, 3*time.Second, network, map[int]string{1: address}, []byte("request"), sendFn)
				result <- err
			}()
			select {
			case <-requestReceived:
			case <-time.After(2 * time.Second):
				t.Fatal("KDC request did not reach server")
			}
			cancel()
			select {
			case err := <-result:
				require.ErrorIs(t, err, context.Canceled)
			case <-time.After(time.Second):
				t.Fatal("KDC read did not stop after cancellation")
			}
		})
	}
}

func TestSendTCPResponseFraming(t *testing.T) {
	tests := []struct {
		name     string
		response []byte
		want     []byte
		wantErr  string
	}{
		{name: "success", response: append([]byte{0, 0, 0, 3}, testKDCReply...), want: []byte(testKDCReply), wantErr: ""},
		{name: "empty", response: []byte{0, 0, 0, 0}, want: nil, wantErr: "no response data"},
		{name: "truncated header", response: []byte{0, 0}, want: nil, wantErr: "response size header"},
		{
			name: "truncated body", response: append([]byte{0, 0, 0, 4}, testKDCReply...),
			want: nil, wantErr: "reading response",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			address, serverErr := startTCPResponseServer(t, test.response)
			connection, err := net.DialTCP("tcp", nil, address)
			if err != nil {
				t.Fatal(err)
			}
			got, err := sendTCP(connection, []byte("request"))
			if test.wantErr == "" {
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(got, test.want) {
					t.Fatalf("response = %q, want %q", got, test.want)
				}
			} else if err == nil || !strings.Contains(err.Error(), test.wantErr) {
				t.Fatalf("response error = %v, want substring %q", err, test.wantErr)
			}
			if err := <-serverErr; err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestSendToKDCTransportSelection(t *testing.T) {
	t.Run("forced TCP", func(t *testing.T) {
		address, serverErr := startTCPResponseServer(t, append([]byte{0, 0, 0, 3}, testKDCReply...))
		cfg := config.New()
		cfg.LibDefaults.UDPPreferenceLimit = 1
		cfg.Realms = []config.Realm{kdcTestRealmConfig(clientTestOrgRealm, []string{address.String()})}
		client := mustNewWithPassword(t, "user", clientTestOrgRealm, "password", cfg)
		response, err := client.sendToKDC([]byte("request"), clientTestOrgRealm)
		if err != nil || string(response) != testKDCReply {
			t.Fatalf("forced TCP response = %q, %v", response, err)
		}
		if err := <-serverErr; err != nil {
			t.Fatal(err)
		}
	})

	t.Run("TCP failure falls back to UDP", func(t *testing.T) {
		server, err := net.ListenUDP("udp", testLoopbackUDPAddr())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = server.Close() }()
		serverErr := make(chan error, 1)
		go func() {
			request := make([]byte, 32)
			_, clientAddress, readErr := server.ReadFromUDP(request)
			if readErr != nil {
				serverErr <- readErr
				return
			}
			_, writeErr := server.WriteToUDP([]byte(testKDCReply), clientAddress)
			serverErr <- writeErr
		}()
		cfg := config.New()
		cfg.LibDefaults.UDPPreferenceLimit = 4
		cfg.Realms = []config.Realm{kdcTestRealmConfig(clientTestOrgRealm, []string{server.LocalAddr().String()})}
		client := mustNewWithPassword(t, "user", clientTestOrgRealm, "password", cfg)
		response, err := client.sendToKDC([]byte("request"), clientTestOrgRealm)
		if err != nil || string(response) != testKDCReply {
			t.Fatalf("TCP-to-UDP response = %q, %v", response, err)
		}
		if err := <-serverErr; err != nil {
			t.Fatal(err)
		}
	})
}

func TestSendUDPSuccess(t *testing.T) {
	server, err := net.ListenUDP("udp", testLoopbackUDPAddr())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = server.Close() }()
	serverErr := make(chan error, 1)
	go func() {
		request := make([]byte, 32)
		n, clientAddress, readErr := server.ReadFromUDP(request)
		if readErr != nil {
			serverErr <- readErr
			return
		}
		if string(request[:n]) != "request" {
			serverErr <- io.ErrUnexpectedEOF
			return
		}
		_, writeErr := server.WriteToUDP([]byte(testKDCReply), clientAddress)
		serverErr <- writeErr
	}()

	connection, err := net.DialUDP("udp", nil, mustClientUDPAddr(t, server.LocalAddr()))
	if err != nil {
		t.Fatal(err)
	}
	response, err := sendUDP(connection, []byte("request"))
	if err != nil {
		t.Fatal(err)
	}
	if string(response) != testKDCReply {
		t.Fatalf("response = %q, want KDC", response)
	}
	if err := <-serverErr; err != nil {
		t.Fatal(err)
	}
}

func TestSendToKDCContextCancellationAndOptions(t *testing.T) {
	t.Parallel()
	dialer := &net.Dialer{Timeout: 25 * time.Millisecond}
	httpCl := &http.Client{Timeout: 50 * time.Millisecond}
	cfg := config.New()
	cfg.Realms = []config.Realm{kdcTestRealmConfig(clientTestOrgRealm, []string{"127.0.0.1:1"})}
	cl := mustNewWithPassword(t, "user", clientTestOrgRealm, "password", cfg,
		WithDialer(dialer),
		WithHTTPClient(httpCl),
		WithAttemptTimeout(30*time.Millisecond),
	)
	if cl.settings.netDialer() != dialer || cl.settings.httpClient() != httpCl || cl.settings.attemptTimeoutDuration() != 30*time.Millisecond {
		t.Fatal("network options were not applied")
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := cl.sendToKDCContext(ctx, []byte("req"), clientTestOrgRealm); !errors.Is(err, context.Canceled) {
		t.Fatalf("sendToKDCContext(canceled) = %v, want context.Canceled", err)
	}
	if err := cl.LoginContext(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("LoginContext(canceled) = %v, want context.Canceled", err)
	}
	if err := cl.AffirmLoginContext(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("AffirmLoginContext(canceled) = %v, want context.Canceled", err)
	}
	if _, err := cl.ChangePasswdContext(ctx, "newpw"); !errors.Is(err, context.Canceled) {
		t.Fatalf("ChangePasswdContext(canceled) = %v, want context.Canceled", err)
	}
	if _, _, err := cl.GetServiceTicketContext(ctx, "HTTP/host.example.org"); err == nil {
		t.Fatal("GetServiceTicketContext without session unexpectedly succeeded")
	}
}

func TestDialSendTCPFailover(t *testing.T) {
	response := append([]byte{0, 0, 0, 3}, testKDCReply...)
	address, serverErr := startTCPResponseServer(t, response)
	got, err := dialSendTCP(map[int]string{1: ":", 2: address.String()}, []byte("request"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != testKDCReply {
		t.Fatalf("response = %q, want KDC", got)
	}
	if err := <-serverErr; err != nil {
		t.Fatal(err)
	}
}

func TestDialSendUDPFailover(t *testing.T) {
	server, err := net.ListenUDP("udp", testLoopbackUDPAddr())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = server.Close() }()
	serverErr := make(chan error, 1)
	go func() {
		request := make([]byte, 32)
		_, clientAddress, readErr := server.ReadFromUDP(request)
		if readErr != nil {
			serverErr <- readErr
			return
		}
		_, writeErr := server.WriteToUDP([]byte(testKDCReply), clientAddress)
		serverErr <- writeErr
	}()

	got, err := dialSendUDP(map[int]string{1: ":", 2: server.LocalAddr().String()}, []byte("request"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != testKDCReply {
		t.Fatalf("response = %q, want KDC", got)
	}
	if err := <-serverErr; err != nil {
		t.Fatal(err)
	}
}

func TestSendUDPRejectsEmptyResponse(t *testing.T) {
	server, err := net.ListenUDP("udp", testLoopbackUDPAddr())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = server.Close() }()
	serverErr := make(chan error, 1)
	go func() {
		request := make([]byte, 32)
		_, clientAddress, readErr := server.ReadFromUDP(request)
		if readErr != nil {
			serverErr <- readErr
			return
		}
		_, writeErr := server.WriteToUDP(nil, clientAddress)
		serverErr <- writeErr
	}()

	connection, err := net.DialUDP("udp", nil, mustClientUDPAddr(t, server.LocalAddr()))
	if err != nil {
		t.Fatal(err)
	}
	_, err = sendUDP(connection, []byte("request"))
	if err == nil || !strings.Contains(err.Error(), "no response data") {
		t.Fatalf("empty UDP response error = %v", err)
	}
	if err := <-serverErr; err != nil {
		t.Fatal(err)
	}
}

func TestSendOnClosedConnections(t *testing.T) {
	testSendOnClosedUDPConnection(t)
	testSendOnClosedTCPConnection(t)
}

func testLoopbackUDPAddr() *net.UDPAddr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0, Zone: ""}
}

func testSendOnClosedUDPConnection(t *testing.T) {
	t.Helper()
	udpServer, err := net.ListenUDP("udp", testLoopbackUDPAddr())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = udpServer.Close() }()
	udpConnection, err := net.DialUDP("udp", nil, mustClientUDPAddr(t, udpServer.LocalAddr()))
	if err != nil {
		t.Fatal(err)
	}
	if ierr := udpConnection.Close(); ierr != nil {
		t.Fatal(ierr)
	}
	if _, err := sendUDP(udpConnection, []byte("request")); err == nil || !strings.Contains(err.Error(), "error sending") {
		t.Fatalf("closed UDP connection error = %v", err)
	}
}

func testSendOnClosedTCPConnection(t *testing.T) {
	t.Helper()
	tcpListener, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0, Zone: ""})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tcpListener.Close() }()
	tcpConnection, err := net.DialTCP("tcp", nil, mustClientTCPAddr(t, tcpListener.Addr()))
	if err != nil {
		t.Fatal(err)
	}
	if err := tcpConnection.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := sendTCP(tcpConnection, []byte("request")); err == nil || !strings.Contains(err.Error(), "error sending") {
		t.Fatalf("closed TCP connection error = %v", err)
	}
}

func TestDialSendRejectsUnavailableServers(t *testing.T) {
	for name, send := range map[string]func(map[int]string, []byte) ([]byte, error){
		"TCP": dialSendTCP,
		"UDP": dialSendUDP,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := send(map[int]string{1: "invalid"}, []byte("request"))
			if err == nil || !strings.Contains(err.Error(), "error establishing connection") {
				t.Fatalf("unavailable server error = %v", err)
			}
		})
	}
}

func TestSendTCPRejectsOversizedResponse(t *testing.T) {
	header := make([]byte, 4)
	binary.BigEndian.PutUint32(header, maxKDCResponseSize+1)
	address, serverErr := startTCPResponseServer(t, header)
	connection, err := net.DialTCP("tcp", nil, address)
	if err != nil {
		t.Fatal(err)
	}
	_, err = sendTCP(connection, []byte("request"))
	if err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("oversized response error = %v", err)
	}
	if err := <-serverErr; err != nil {
		t.Fatal(err)
	}
}
