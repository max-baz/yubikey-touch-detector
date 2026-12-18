package detector

import (
	"bytes"
	"io"
	"net"
	"testing"
	"time"
)

func TestForwardSSHConnectionSignalsOnlyClientRequests(t *testing.T) {
	clientConn, proxyConn := net.Pipe()
	backendConn, agentConn := net.Pipe()
	defer clientConn.Close()
	defer agentConn.Close()

	requestGPGCheck := make(chan bool, 4)
	forwardSSHConnection(proxyConn, backendConn, requestGPGCheck)

	req := []byte{0, 0, 0, 1, 11}
	if _, err := clientConn.Write(req); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(req))
	if _, err := io.ReadFull(agentConn, buf); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(buf, req) {
		t.Fatalf("forwarded request %v, want %v", buf, req)
	}
	select {
	case <-requestGPGCheck:
	case <-time.After(time.Second):
		t.Fatal("client request did not signal requestGPGCheck")
	}

	resp := []byte{0, 0, 0, 5, 12, 0, 0, 0, 0}
	if _, err := agentConn.Write(resp); err != nil {
		t.Fatal(err)
	}
	respBuf := make([]byte, len(resp))
	if _, err := io.ReadFull(clientConn, respBuf); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(respBuf, resp) {
		t.Fatalf("forwarded response %v, want %v", respBuf, resp)
	}
	select {
	case <-requestGPGCheck:
		t.Fatal("agent response unexpectedly signaled requestGPGCheck")
	case <-time.After(50 * time.Millisecond):
	}
}
