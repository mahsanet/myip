// Package stun implements a minimal STUN Binding Request/Response client
// per RFC 5389 over UDP. It crafts requests and parses XOR-MAPPED-ADDRESS
// responses to determine the reflexive transport address.
package stun

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"
)

// STUN message constants per RFC 5389.
const (
	magicCookie    uint32 = 0x2112A442
	headerSize            = 20
	bindingRequest uint16 = 0x0001
	bindingSuccess uint16 = 0x0101

	attrXORMappedAddress uint16 = 0x0020
	attrMappedAddress    uint16 = 0x0001

	familyIPv4 byte = 0x01
	familyIPv6 byte = 0x02
)

// Error types for distinguishing failure modes.
var (
	ErrTimeout           = errors.New("stun: request timed out")
	ErrNetwork           = errors.New("stun: network error")
	ErrMalformedResponse = errors.New("stun: malformed response")
)

// Query sends a STUN Binding Request to the given server address (host:port)
// and returns the reflexive IP address reported by the server.
// The timeout controls how long to wait for a response.
func Query(server string, timeout time.Duration) (netip.Addr, error) {
	txID, req, err := buildBindingRequest()
	if err != nil {
		return netip.Addr{}, fmt.Errorf("stun: building request: %w", err)
	}

	conn, err := net.DialTimeout("udp", server, timeout)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("%w: %v", ErrNetwork, err)
	}
	defer conn.Close()

	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return netip.Addr{}, fmt.Errorf("%w: setting deadline: %v", ErrNetwork, err)
	}

	if _, err := conn.Write(req); err != nil {
		return netip.Addr{}, fmt.Errorf("%w: writing request: %v", ErrNetwork, err)
	}

	buf := make([]byte, 576) // RFC 5389 recommends at least 576 bytes
	n, err := conn.Read(buf)
	if err != nil {
		if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
			return netip.Addr{}, ErrTimeout
		}
		return netip.Addr{}, fmt.Errorf("%w: reading response: %v", ErrNetwork, err)
	}

	return parseBindingResponse(buf[:n], txID)
}

// QueryWithConn sends a STUN Binding Request using an existing *net.UDPConn
// to a specific remote address. This allows sharing a single local socket
// across multiple queries. The caller is responsible for the connection
// lifecycle and deadline management.
func QueryWithConn(conn *net.UDPConn, remote *net.UDPAddr, timeout time.Duration) (netip.Addr, error) {
	txID, req, err := buildBindingRequest()
	if err != nil {
		return netip.Addr{}, fmt.Errorf("stun: building request: %w", err)
	}

	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return netip.Addr{}, fmt.Errorf("%w: setting deadline: %v", ErrNetwork, err)
	}

	if _, err := conn.WriteToUDP(req, remote); err != nil {
		return netip.Addr{}, fmt.Errorf("%w: writing request: %v", ErrNetwork, err)
	}

	buf := make([]byte, 576)
	n, _, err := conn.ReadFromUDP(buf)
	if err != nil {
		if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
			return netip.Addr{}, ErrTimeout
		}
		return netip.Addr{}, fmt.Errorf("%w: reading response: %v", ErrNetwork, err)
	}

	return parseBindingResponse(buf[:n], txID)
}

// buildBindingRequest creates a STUN Binding Request with a random
// transaction ID. Returns the txID and the serialized request bytes.
func buildBindingRequest() ([12]byte, []byte, error) {
	var txID [12]byte
	if _, err := rand.Read(txID[:]); err != nil {
		return txID, nil, fmt.Errorf("generating transaction ID: %w", err)
	}

	req := make([]byte, headerSize)
	binary.BigEndian.PutUint16(req[0:2], bindingRequest) // Message Type
	binary.BigEndian.PutUint16(req[2:4], 0)              // Message Length (no attributes)
	binary.BigEndian.PutUint32(req[4:8], magicCookie)    // Magic Cookie
	copy(req[8:20], txID[:])                             // Transaction ID

	return txID, req, nil
}

// parseBindingResponse validates a STUN Binding Success Response and
// extracts the reflexive address from XOR-MAPPED-ADDRESS (preferred)
// or MAPPED-ADDRESS (fallback).
func parseBindingResponse(data []byte, expectedTxID [12]byte) (netip.Addr, error) {
	if len(data) < headerSize {
		return netip.Addr{}, fmt.Errorf("%w: response too short (%d bytes)", ErrMalformedResponse, len(data))
	}

	msgType := binary.BigEndian.Uint16(data[0:2])
	msgLen := binary.BigEndian.Uint16(data[2:4])
	cookie := binary.BigEndian.Uint32(data[4:8])

	if msgType != bindingSuccess {
		return netip.Addr{}, fmt.Errorf("%w: unexpected message type 0x%04x", ErrMalformedResponse, msgType)
	}

	if cookie != magicCookie {
		return netip.Addr{}, fmt.Errorf("%w: invalid magic cookie 0x%08x", ErrMalformedResponse, cookie)
	}

	var txID [12]byte
	copy(txID[:], data[8:20])
	if txID != expectedTxID {
		return netip.Addr{}, fmt.Errorf("%w: transaction ID mismatch", ErrMalformedResponse)
	}

	if int(msgLen)+headerSize > len(data) {
		return netip.Addr{}, fmt.Errorf("%w: message length exceeds packet", ErrMalformedResponse)
	}

	attrs := data[headerSize : headerSize+int(msgLen)]
	return parseAttributes(attrs, txID)
}

// parseAttributes iterates over STUN attributes looking for
// XOR-MAPPED-ADDRESS or MAPPED-ADDRESS.
func parseAttributes(attrs []byte, txID [12]byte) (netip.Addr, error) {
	var mappedAddr netip.Addr

	for len(attrs) >= 4 {
		attrType := binary.BigEndian.Uint16(attrs[0:2])
		attrLen := binary.BigEndian.Uint16(attrs[2:4])

		if int(attrLen)+4 > len(attrs) {
			break
		}

		value := attrs[4 : 4+int(attrLen)]

		switch attrType {
		case attrXORMappedAddress:
			addr, err := parseXORMappedAddress(value, txID)
			if err == nil {
				return addr, nil // Prefer XOR-MAPPED-ADDRESS
			}
		case attrMappedAddress:
			addr, err := parseMappedAddress(value)
			if err == nil {
				mappedAddr = addr // Fallback
			}
		}

		// Advance: 4 bytes header + value padded to 4-byte boundary
		padded := int(attrLen)
		if padded%4 != 0 {
			padded += 4 - (padded % 4)
		}
		attrs = attrs[4+padded:]
	}

	if mappedAddr.IsValid() {
		return mappedAddr, nil
	}

	return netip.Addr{}, fmt.Errorf("%w: no mapped address attribute found", ErrMalformedResponse)
}

// parseXORMappedAddress decodes the XOR-MAPPED-ADDRESS attribute value.
func parseXORMappedAddress(value []byte, txID [12]byte) (netip.Addr, error) {
	if len(value) < 4 {
		return netip.Addr{}, fmt.Errorf("%w: XOR-MAPPED-ADDRESS too short", ErrMalformedResponse)
	}

	family := value[1]

	switch family {
	case familyIPv4:
		if len(value) < 8 {
			return netip.Addr{}, fmt.Errorf("%w: XOR-MAPPED-ADDRESS IPv4 too short", ErrMalformedResponse)
		}
		var buf [4]byte
		var cookie [4]byte
		binary.BigEndian.PutUint32(cookie[:], magicCookie)
		for i := range buf {
			buf[i] = value[4+i] ^ cookie[i]
		}
		return netip.AddrFrom4(buf), nil

	case familyIPv6:
		if len(value) < 20 {
			return netip.Addr{}, fmt.Errorf("%w: XOR-MAPPED-ADDRESS IPv6 too short", ErrMalformedResponse)
		}
		var buf [16]byte
		var cookie [4]byte
		binary.BigEndian.PutUint32(cookie[:], magicCookie)
		for i := 0; i < 4; i++ {
			buf[i] = value[4+i] ^ cookie[i]
		}
		for i := 0; i < 12; i++ {
			buf[4+i] = value[8+i] ^ txID[i]
		}
		return netip.AddrFrom16(buf), nil

	default:
		return netip.Addr{}, fmt.Errorf("%w: unknown address family 0x%02x", ErrMalformedResponse, family)
	}
}

// parseMappedAddress decodes the MAPPED-ADDRESS attribute value.
func parseMappedAddress(value []byte) (netip.Addr, error) {
	if len(value) < 4 {
		return netip.Addr{}, fmt.Errorf("%w: MAPPED-ADDRESS too short", ErrMalformedResponse)
	}

	family := value[1]

	switch family {
	case familyIPv4:
		if len(value) < 8 {
			return netip.Addr{}, fmt.Errorf("%w: MAPPED-ADDRESS IPv4 too short", ErrMalformedResponse)
		}
		return netip.AddrFrom4([4]byte(value[4:8])), nil

	case familyIPv6:
		if len(value) < 20 {
			return netip.Addr{}, fmt.Errorf("%w: MAPPED-ADDRESS IPv6 too short", ErrMalformedResponse)
		}
		return netip.AddrFrom16([16]byte(value[4:20])), nil

	default:
		return netip.Addr{}, fmt.Errorf("%w: unknown address family 0x%02x", ErrMalformedResponse, family)
	}
}
