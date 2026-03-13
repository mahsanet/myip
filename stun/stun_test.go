package stun

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"testing"
)

func TestBuildBindingRequest(t *testing.T) {
	txID1, req1, err := buildBindingRequest()
	if err != nil {
		t.Fatalf("buildBindingRequest: %v", err)
	}

	if len(req1) != headerSize {
		t.Fatalf("expected %d bytes, got %d", headerSize, len(req1))
	}

	// Check message type
	if got := binary.BigEndian.Uint16(req1[0:2]); got != bindingRequest {
		t.Errorf("message type: want 0x%04x, got 0x%04x", bindingRequest, got)
	}

	// Check message length (0, no attributes)
	if got := binary.BigEndian.Uint16(req1[2:4]); got != 0 {
		t.Errorf("message length: want 0, got %d", got)
	}

	// Check magic cookie
	if got := binary.BigEndian.Uint32(req1[4:8]); got != magicCookie {
		t.Errorf("magic cookie: want 0x%08x, got 0x%08x", magicCookie, got)
	}

	// Check transaction ID is in the request
	var gotTxID [12]byte
	copy(gotTxID[:], req1[8:20])
	if gotTxID != txID1 {
		t.Errorf("transaction ID mismatch in request")
	}

	// Unique transaction IDs
	txID2, _, err := buildBindingRequest()
	if err != nil {
		t.Fatalf("buildBindingRequest: %v", err)
	}
	if txID1 == txID2 {
		t.Error("transaction IDs should be unique")
	}
}

// buildTestResponse constructs a STUN Binding Success Response with an
// XOR-MAPPED-ADDRESS attribute for testing.
func buildTestResponse(txID [12]byte, addr netip.Addr) []byte {
	var attrValue []byte
	var cookie [4]byte
	binary.BigEndian.PutUint32(cookie[:], magicCookie)

	if addr.Is4() {
		raw := addr.As4()
		attrValue = make([]byte, 8)
		attrValue[0] = 0 // reserved
		attrValue[1] = familyIPv4
		binary.BigEndian.PutUint16(attrValue[2:4], 0^uint16(magicCookie>>16))
		for i := 0; i < 4; i++ {
			attrValue[4+i] = raw[i] ^ cookie[i]
		}
	} else {
		raw := addr.As16()
		attrValue = make([]byte, 20)
		attrValue[0] = 0 // reserved
		attrValue[1] = familyIPv6
		binary.BigEndian.PutUint16(attrValue[2:4], 0^uint16(magicCookie>>16))
		for i := 0; i < 4; i++ {
			attrValue[4+i] = raw[i] ^ cookie[i]
		}
		for i := 0; i < 12; i++ {
			attrValue[8+i] = raw[4+i] ^ txID[i]
		}
	}

	// Build attribute TLV
	attrHeader := make([]byte, 4)
	binary.BigEndian.PutUint16(attrHeader[0:2], attrXORMappedAddress)
	binary.BigEndian.PutUint16(attrHeader[2:4], uint16(len(attrValue)))
	attrs := append(attrHeader, attrValue...)

	// Build full response
	resp := make([]byte, headerSize+len(attrs))
	binary.BigEndian.PutUint16(resp[0:2], bindingSuccess)
	binary.BigEndian.PutUint16(resp[2:4], uint16(len(attrs)))
	binary.BigEndian.PutUint32(resp[4:8], magicCookie)
	copy(resp[8:20], txID[:])
	copy(resp[headerSize:], attrs)

	return resp
}

func TestParseBindingResponseIPv4(t *testing.T) {
	expectedIP := netip.AddrFrom4([4]byte{203, 0, 113, 42})
	txID := [12]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}
	resp := buildTestResponse(txID, expectedIP)

	ip, err := parseBindingResponse(resp, txID)
	if err != nil {
		t.Fatalf("parseBindingResponse: %v", err)
	}

	if ip != expectedIP {
		t.Errorf("got %v, want %v", ip, expectedIP)
	}
}

func TestParseBindingResponseIPv6(t *testing.T) {
	expectedIP := netip.MustParseAddr("2001:db8::1")
	txID := [12]byte{10, 20, 30, 40, 50, 60, 70, 80, 90, 100, 110, 120}
	resp := buildTestResponse(txID, expectedIP)

	ip, err := parseBindingResponse(resp, txID)
	if err != nil {
		t.Fatalf("parseBindingResponse: %v", err)
	}

	if ip != expectedIP {
		t.Errorf("got %v, want %v", ip, expectedIP)
	}
}

func TestParseBindingResponseTxIDMismatch(t *testing.T) {
	txID := [12]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}
	wrongTxID := [12]byte{99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99}
	resp := buildTestResponse(txID, netip.AddrFrom4([4]byte{1, 2, 3, 4}))

	_, err := parseBindingResponse(resp, wrongTxID)
	if !errors.Is(err, ErrMalformedResponse) {
		t.Errorf("expected ErrMalformedResponse, got %v", err)
	}
}

func TestParseBindingResponseTooShort(t *testing.T) {
	_, err := parseBindingResponse([]byte{0, 0, 0}, [12]byte{})
	if !errors.Is(err, ErrMalformedResponse) {
		t.Errorf("expected ErrMalformedResponse, got %v", err)
	}
}

func TestParseBindingResponseBadMsgType(t *testing.T) {
	txID := [12]byte{}
	resp := make([]byte, headerSize)
	binary.BigEndian.PutUint16(resp[0:2], 0x0111) // wrong type
	binary.BigEndian.PutUint32(resp[4:8], magicCookie)

	_, err := parseBindingResponse(resp, txID)
	if !errors.Is(err, ErrMalformedResponse) {
		t.Errorf("expected ErrMalformedResponse, got %v", err)
	}
}

func TestParseMappedAddressFallback(t *testing.T) {
	// Build a response with MAPPED-ADDRESS instead of XOR-MAPPED-ADDRESS
	txID := [12]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}
	expectedIP := netip.AddrFrom4([4]byte{198, 51, 100, 1})

	attrValue := make([]byte, 8)
	attrValue[0] = 0
	attrValue[1] = familyIPv4
	binary.BigEndian.PutUint16(attrValue[2:4], 12345)
	raw := expectedIP.As4()
	copy(attrValue[4:8], raw[:])

	attrHeader := make([]byte, 4)
	binary.BigEndian.PutUint16(attrHeader[0:2], attrMappedAddress)
	binary.BigEndian.PutUint16(attrHeader[2:4], uint16(len(attrValue)))
	attrs := append(attrHeader, attrValue...)

	resp := make([]byte, headerSize+len(attrs))
	binary.BigEndian.PutUint16(resp[0:2], bindingSuccess)
	binary.BigEndian.PutUint16(resp[2:4], uint16(len(attrs)))
	binary.BigEndian.PutUint32(resp[4:8], magicCookie)
	copy(resp[8:20], txID[:])
	copy(resp[headerSize:], attrs)

	ip, err := parseBindingResponse(resp, txID)
	if err != nil {
		t.Fatalf("parseBindingResponse: %v", err)
	}
	if ip != expectedIP {
		t.Errorf("got %v, want %v", ip, expectedIP)
	}
}

func TestQueryIntegration(t *testing.T) {
	// This tests the full round trip using a mock STUN server
	expectedIP := netip.AddrFrom4([4]byte{192, 0, 2, 99})

	// Start a UDP listener as mock STUN server
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	defer pc.Close()

	serverAddr := pc.LocalAddr().String()

	// Run mock server in background
	go func() {
		buf := make([]byte, 576)
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		if n < headerSize {
			return
		}

		// Extract txID from request
		var txID [12]byte
		copy(txID[:], buf[8:20])

		// Build response
		resp := buildTestResponse(txID, expectedIP)
		pc.WriteTo(resp, addr)
	}()

	ip, err := Query(serverAddr, 2*1e9) // 2 seconds
	if err != nil {
		t.Fatalf("Query: %v", err)
	}

	if ip != expectedIP {
		t.Errorf("got %v, want %v", ip, expectedIP)
	}
}
