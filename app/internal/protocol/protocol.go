// Package protocol defines the protocol for communication between the client and server.
package protocol

import "encoding/binary"

type DNSHeader struct {
	// Packet Identifier
	//
	// A random identifier is assigned to query packets.
	// Response packets must reply with the same id.
	// This is needed to differentiate responses due to the stateless nature of UDP.
	//
	// 16 bits
	ID int16
	// Query Response
	//
	// 0 for queries, 1 for responses.
	//
	// 1 bit
	QR int8
	// Operation Code
	//
	// Typically always 0, see RFC1035 for details.
	//
	// 4 bits
	OPCODE int8
	// Authoritative Answer
	//
	// Set to 1 if the responding server is authoritative - that is, it "owns" - the domain queried.
	//
	// 1 bit
	AA int8
	// Truncated Message
	//
	// Set to 1 if the message length exceeds 512 bytes.
	// Traditionally a hint that the query can be reissued using TCP,
	// for which the length limitation doesn't apply.
	//
	// 1 bit
	TC int8
	// Recursion Desired
	//
	// Set by the sender of the request if the server should attempt to resolve the query recursively
	// if it does not have an answer readily available.
	//
	// 1 bit
	RD int8
	// Recursion Available
	//
	// Set by the server to indicate whether or not recursive queries are allowed.
	//
	// 1 bit
	RA int8
	// Reserved (Z)
	//
	// Originally reserved for later use, but now used for DNSSEC queries.
	// 3 bits
	Z int8
	// Response Code
	//
	// Set by the server to indicate the status of the response,
	// i.e. whether or not it was successful or failed,
	// and in the latter case providing details about the cause of the failure.
	//
	// 4 bits
	RCODE int8
	// Question Count
	//
	// The number of entries in the Question Section
	//
	// 16 bits
	QDCOUNT int16
	// Answer Count
	//
	// The number of entries in the Answer Section
	//
	// 16 bits
	ANCOUNT int16
	// Authority Count
	//
	// The number of entries in the Authority Section
	//
	// 16 bits
	NSCOUNT int16
	// Additional Count
	//
	// The number of entries in the Additional Section
	//
	// 16 bits
	ARCOUNT int16
}

var DNSDefaultHeader DNSHeader = DNSHeader{
	ID:      1234,
	QR:      1,
	OPCODE:  0,
	AA:      0,
	TC:      0,
	RD:      0,
	RA:      0,
	Z:       0,
	RCODE:   0,
	QDCOUNT: 0,
	ANCOUNT: 0,
	NSCOUNT: 0,
	ARCOUNT: 0,
}

func (h DNSHeader) ToBytes() []byte {
	ret := make([]byte, 0, 12)

	ret = binary.BigEndian.AppendUint16(ret, uint16(h.ID))

	var byteThree int8
	byteThree += h.QR
	byteThree <<= 4
	byteThree += h.OPCODE
	byteThree <<= 1
	byteThree += h.AA
	byteThree <<= 1
	byteThree += h.TC
	byteThree <<= 1
	byteThree += h.RD
	ret = append(ret, byte(byteThree))

	var byteFour int8
	byteFour += h.RA
	byteThree <<= 3
	byteFour += h.Z
	byteThree <<= 4
	byteFour += h.RCODE
	ret = append(ret, byte(byteFour))

	ret = binary.BigEndian.AppendUint16(ret, uint16(h.QDCOUNT))
	ret = binary.BigEndian.AppendUint16(ret, uint16(h.ANCOUNT))
	ret = binary.BigEndian.AppendUint16(ret, uint16(h.NSCOUNT))
	ret = binary.BigEndian.AppendUint16(ret, uint16(h.ARCOUNT))

	return ret
}
