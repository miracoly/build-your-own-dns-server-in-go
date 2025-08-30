package main

import (
	"log"
	"net"

	"github.com/codecrafters-io/dns-server-starter-go/app/internal/protocol"
)

func main() {
	log.Println("running DNS server on port 2053")
	udpAddr, err := net.ResolveUDPAddr("udp", "127.0.0.1:2053")
	if err != nil {
		log.Println("Failed to resolve UDP address:", err)
		return
	}

	udpConn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		log.Println("Failed to bind to address:", err)
		return
	}
	defer udpConn.Close()

	buf := make([]byte, 512)

	for {
		size, source, err := udpConn.ReadFromUDP(buf)
		if err != nil {
			log.Println("error receiving data:", err)
			break
		}

		receivedData := string(buf[:size])
		log.Printf("received %d bytes from %s: %q\n", size, source, receivedData)

		// Create an empty response
		response := protocol.DNSDefaultHeader.ToBytes()

		_, err = udpConn.WriteToUDP(response, source)
		if err != nil {
			log.Println("Failed to send response:", err)
		}
	}
}
