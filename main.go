package main

import (
	"fmt"
	"log"

	"github.com/google/gopacket"
	"github.com/google/gopacket/pcap"
)

// Define the device name as a constant
const devName = "eth0"
const snapLen = 1600              // Snapshot length: read this many bytes of the packet
const promiscuous = false         // Set to true to capture all traffic on the network segment (if possible)
const timeout = pcap.BlockForever // Wait indefinitely for a packet

func main() {
	// 1. Find the desired device
	devices, err := pcap.FindAllDevs()
	if err != nil {
		log.Fatalf("Unable to fetch network interfaces: %v", err)
	}

	found := false
	for _, ifDev := range devices {
		if ifDev.Name == devName {
			found = true
			break
		}
	}

	if !found {
		log.Fatalf("Desired device '%s' not found. Please check available devices.", devName)
	}

	// 2. Open the device handle for live capture
	handle, err := pcap.OpenLive(devName, snapLen, promiscuous, timeout)
	if err != nil {
		// This error is often due to missing permissions (need sudo/Admin)
		log.Fatalf("Unable to open handle on device %s. Error: %v", devName, err)
	}
	defer handle.Close()

	// 3. Apply a BPF filter
	filter := "" // Capture TCP traffic on port 443 (HTTPS)
	if err := handle.SetBPFFilter(filter); err != nil {
		log.Fatalf("Unable to set BPF filter '%s': %v", filter, err)
	}
	fmt.Printf("Capturing packets on device '%s' with filter '%s'...\n", devName, filter)

	// 4. Start packet reading loop
	packetSource := gopacket.NewPacketSource(handle, handle.LinkType())
	for packet := range packetSource.Packets() {
		// Access specific layers for useful information
		netLayer := packet.NetworkLayer()
		transportLayer := packet.TransportLayer()

		// Ensure both layers are present (which they should be due to the filter)
		if netLayer != nil && transportLayer != nil {

			// Extract IP addresses and TCP ports
			srcIP, dstIP := netLayer.NetworkFlow().Endpoints()
			srcPort, dstPort := transportLayer.TransportFlow().Endpoints()

			fmt.Printf("--> %s:%s -> %s:%s (Length: %d)\n",
				srcIP, srcPort, dstIP, dstPort, packet.Metadata().Length)

			// Use the "raw" packet printout sparingly, as it's verbose
			// fmt.Println(packet.Dump())
		} else {
			// This case should be rare with the BPF filter
			fmt.Println("Captured non-IP/TCP packet.")
		}
	}
}
