package main

import (
	"encoding/binary"
	"net"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

func TestBuildSYNPacketIncludesIPv4Header(t *testing.T) {
	srcIP := net.ParseIP("192.0.2.1")
	dstIP := net.ParseIP("198.51.100.2")
	raw, err := buildSYNPacket(srcIP, dstIP, 12345, 80, 10010)
	if err != nil {
		t.Fatal(err)
	}

	// Broken historical behavior only wrote a TCP header (~20 bytes) with no IP header.
	if len(raw) < 40 {
		t.Fatalf("SYN packet too short (%d); missing IPv4 header?", len(raw))
	}
	if raw[0]>>4 != 4 {
		t.Fatalf("first nibble = %d, want IPv4", raw[0]>>4)
	}

	packet := gopacket.NewPacket(raw, layers.LayerTypeIPv4, gopacket.Default)
	if packet.Layer(layers.LayerTypeIPv4) == nil {
		t.Fatal("serialized SYN missing IPv4 layer")
	}
	tcpLayer := packet.Layer(layers.LayerTypeTCP)
	if tcpLayer == nil {
		t.Fatal("serialized SYN missing TCP layer")
	}
	tcp := tcpLayer.(*layers.TCP)
	if !tcp.SYN || tcp.RST {
		t.Fatalf("flags: SYN=%v RST=%v", tcp.SYN, tcp.RST)
	}
	if tcp.SrcPort != 12345 || tcp.DstPort != 80 {
		t.Fatalf("ports %v -> %v", tcp.SrcPort, tcp.DstPort)
	}
}

func TestBuildRSTPacketEthernetIPv4TCP(t *testing.T) {
	srcMac, _ := net.ParseMAC("02:00:00:00:00:01")
	dstMac, _ := net.ParseMAC("02:00:00:00:00:02")
	raw, err := buildRSTPacket(srcMac, dstMac, net.ParseIP("192.0.2.1"), net.ParseIP("198.51.100.2"), 80, 12345, 999)
	if err != nil {
		t.Fatal(err)
	}
	packet := gopacket.NewPacket(raw, layers.LayerTypeEthernet, gopacket.Default)
	if packet.Layer(layers.LayerTypeEthernet) == nil || packet.Layer(layers.LayerTypeIPv4) == nil || packet.Layer(layers.LayerTypeTCP) == nil {
		t.Fatalf("RST missing layers: %v", packet)
	}
	tcp := packet.Layer(layers.LayerTypeTCP).(*layers.TCP)
	if !tcp.RST {
		t.Fatal("expected RST")
	}
}

func buildRawLinuxSLLIPv4TCP(t *testing.T) []byte {
	t.Helper()
	ip := &layers.IPv4{
		Version:  4,
		TTL:      64,
		Protocol: layers.IPProtocolTCP,
		SrcIP:    net.ParseIP("192.0.2.10").To4(),
		DstIP:    net.ParseIP("198.51.100.20").To4(),
	}
	tcp := &layers.TCP{
		SrcPort: 443,
		DstPort: 54321,
		Ack:     42,
		Window:  1024,
		ACK:     true,
	}
	if err := tcp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatal(err)
	}
	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	if err := gopacket.SerializeLayers(buf, opts, ip, tcp); err != nil {
		t.Fatal(err)
	}
	payload := buf.Bytes()

	// Linux cooked capture (SLL) header, 16 bytes.
	sll := make([]byte, 16+len(payload))
	binary.BigEndian.PutUint16(sll[0:2], 0) // packet type: host
	binary.BigEndian.PutUint16(sll[2:4], 1) // ARPHRD_ETHER
	binary.BigEndian.PutUint16(sll[4:6], 6) // addr len
	copy(sll[6:12], []byte{0x02, 0x00, 0x00, 0x00, 0x00, 0xaa})
	binary.BigEndian.PutUint16(sll[14:16], uint16(layers.EthernetTypeIPv4))
	copy(sll[16:], payload)
	return sll
}

func TestEndpointFromPacketLinuxSLL(t *testing.T) {
	raw := buildRawLinuxSLLIPv4TCP(t)
	packet := gopacket.NewPacket(raw, layers.LayerTypeLinuxSLL, gopacket.Default)
	if packet.Layer(layers.LayerTypeLinuxSLL) == nil {
		t.Fatalf("failed to decode SLL: %v", packet)
	}

	srcMac, dstMac, srcIP, dstIP, srcPort, dstPort, ack, window, ok := endpointFromPacket(packet)
	if !ok {
		t.Fatal("expected SLL+IPv4+TCP packet to be accepted (regression: Ethernet-only skipped these)")
	}
	if srcIP.String() != "192.0.2.10" || dstIP.String() != "198.51.100.20" {
		t.Fatalf("ips %v -> %v", srcIP, dstIP)
	}
	if srcPort != 443 || dstPort != 54321 || ack != 42 || window != 1024 {
		t.Fatalf("tcp meta sport=%v dport=%v ack=%v win=%v", srcPort, dstPort, ack, window)
	}
	if len(srcMac) == 0 || len(dstMac) == 0 {
		t.Fatal("missing macs")
	}
}

func TestEndpointFromPacketEthernetStillWorks(t *testing.T) {
	srcMac, _ := net.ParseMAC("02:00:00:00:00:01")
	dstMac, _ := net.ParseMAC("02:00:00:00:00:02")
	ip := &layers.IPv4{
		Version: 4, TTL: 64, Protocol: layers.IPProtocolTCP,
		SrcIP: net.ParseIP("192.0.2.1").To4(), DstIP: net.ParseIP("198.51.100.2").To4(),
	}
	tcp := &layers.TCP{SrcPort: 1234, DstPort: 80, Ack: 7, Window: 100, ACK: true}
	_ = tcp.SetNetworkLayerForChecksum(ip)
	eth := &layers.Ethernet{SrcMAC: srcMac, DstMAC: dstMac, EthernetType: layers.EthernetTypeIPv4}
	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	if err := gopacket.SerializeLayers(buf, opts, eth, ip, tcp); err != nil {
		t.Fatal(err)
	}
	packet := gopacket.NewPacket(buf.Bytes(), layers.LayerTypeEthernet, gopacket.Default)
	_, _, _, _, sp, dp, ack, _, ok := endpointFromPacket(packet)
	if !ok || sp != 1234 || dp != 80 || ack != 7 {
		t.Fatalf("ethernet path failed ok=%v %v->%v ack=%v", ok, sp, dp, ack)
	}
}
