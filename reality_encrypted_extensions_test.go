package tls

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"io"
	"net"
	"reflect"
	"testing"
)

// newRealityTestScriptedTarget stands in for a REALITY destination by the
// record lengths of its first flight alone, which is all a REALITY server reads
// of it: a ServerHello that answers the client's hello with suite and an X25519
// share, a ChangeCipherSpec, then application_data records of the wire lengths
// lens with random contents, and nothing more until the peer closes. It
// returns the target's address.
func newRealityTestScriptedTarget(t *testing.T, suite uint16, lens []int) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			go realityTestScriptedFlight(raw, suite, lens)
		}
	}()
	return ln.Addr().String()
}

func realityTestScriptedFlight(raw net.Conn, suite uint16, lens []int) {
	defer raw.Close()
	header := make([]byte, recordHeaderLen)
	if _, err := io.ReadFull(raw, header); err != nil || recordType(header[0]) != recordTypeHandshake {
		return
	}
	body := make([]byte, binary.BigEndian.Uint16(header[3:5]))
	if _, err := io.ReadFull(raw, body); err != nil {
		return
	}
	hello := new(clientHelloMsg)
	if !hello.unmarshal(body) {
		return
	}
	serverHello := &serverHelloMsg{
		vers:              VersionTLS12,
		random:            make([]byte, 32),
		sessionId:         hello.sessionId,
		cipherSuite:       suite,
		compressionMethod: compressionNone,
		supportedVersion:  VersionTLS13,
		serverShare:       keyShare{group: X25519, data: make([]byte, 32)},
	}
	if _, err := rand.Read(serverHello.random); err != nil {
		return
	}
	if _, err := rand.Read(serverHello.serverShare.data); err != nil {
		return
	}
	msg, err := serverHello.marshal()
	if err != nil {
		return
	}
	flight := realityTestRecord(recordTypeHandshake, msg)
	flight = append(flight, realityTestRecord(recordTypeChangeCipherSpec, []byte{1})...)
	for _, n := range lens {
		payload := make([]byte, n-recordHeaderLen)
		if _, err := rand.Read(payload); err != nil {
			return
		}
		flight = append(flight, realityTestRecord(recordTypeApplicationData, payload)...)
	}
	if _, err := raw.Write(flight); err != nil {
		return
	}
	io.Copy(io.Discard, raw)
}

// realityTestRecord is a record of typ, versioned TLS 1.2 as TLS 1.3 sends
// them, holding payload.
func realityTestRecord(typ recordType, payload []byte) []byte {
	return append([]byte{byte(typ), 3, 3, byte(len(payload) >> 8), byte(len(payload))}, payload...)
}

// A target whose EncryptedExtensions carry nothing, neither ALPN nor the
// server_name ack, puts 28 bytes of them on the wire. A REALITY server pads its
// own records to the target's and cannot shorten one: with the ack crypto/tls
// sends since Go 1.25 its EncryptedExtensions took 32, and every authenticated
// handshake failed on a padding of -4. Without the ack the client gets the
// target's lengths and a working connection.
func TestRealityTargetWithEmptyEncryptedExtensions(t *testing.T) {
	const suite = TLS_AES_128_GCM_SHA256
	// EncryptedExtensions (4+2 bytes, the content type and the AEAD tag), a
	// certificate chain, a CertificateVerify and the Finished of SHA-256.
	lens := []int{28, 1205, 269, 58}
	config, pub := newRealityTestConfig(t, newRealityTestScriptedTarget(t, suite, lens))
	uconn, rec, boundary := realityTestDial(t, newRealityTestServer(t, config), pub, nil, []uint16{suite})
	defer uconn.Close()
	got := realityTestRecordLens(t, rec.bytes()[:boundary])
	if len(got) != 2+len(lens) || got[1] != 6 || !reflect.DeepEqual(got[2:], lens) {
		t.Fatalf("the server's first flight: %v, want a ServerHello, 6 and %v", got, lens)
	}
	buf := make([]byte, len(realityTestMarker))
	if _, err := io.ReadFull(uconn, buf); err != nil || !bytes.Equal(buf, realityTestMarker) {
		t.Fatalf("after the handshake: %q, %v", buf, err)
	}
}
