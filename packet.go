package main

import (
	"fmt"
	"net"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// buildRSTPacket crafts an Ethernet/IPv4/TCP RST frame.
func buildRSTPacket(srcMac, dstMac net.HardwareAddr, srcIP, dstIP net.IP, srcPort, dstPort layers.TCPPort, seq uint32) ([]byte, error) {
	if srcIP = srcIP.To4(); srcIP == nil {
		return nil, fmt.Errorf("src IP is not IPv4")
	}
	if dstIP = dstIP.To4(); dstIP == nil {
		return nil, fmt.Errorf("dst IP is not IPv4")
	}

	eth := layers.Ethernet{
		SrcMAC:       srcMac,
		DstMAC:       dstMac,
		EthernetType: layers.EthernetTypeIPv4,
	}
	ip := layers.IPv4{
		SrcIP:    srcIP,
		DstIP:    dstIP,
		Version:  4,
		TTL:      64,
		Protocol: layers.IPProtocolTCP,
	}
	tcp := layers.TCP{
		SrcPort: srcPort,
		DstPort: dstPort,
		Seq:     seq,
		RST:     true,
	}
	if err := tcp.SetNetworkLayerForChecksum(&ip); err != nil {
		return nil, err
	}

	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	if err := gopacket.SerializeLayers(buf, opts, &eth, &ip, &tcp); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// buildSYNPacket crafts an IPv4/TCP SYN packet.
// Older releases serialized only the TCP layer, so active probing never produced a valid IP packet.
func buildSYNPacket(srcIP, dstIP net.IP, srcPort, dstPort layers.TCPPort, seq uint32) ([]byte, error) {
	if srcIP = srcIP.To4(); srcIP == nil {
		return nil, fmt.Errorf("src IP is not IPv4")
	}
	if dstIP = dstIP.To4(); dstIP == nil {
		return nil, fmt.Errorf("dst IP is not IPv4")
	}

	ip := layers.IPv4{
		SrcIP:    srcIP,
		DstIP:    dstIP,
		Version:  4,
		TTL:      64,
		Protocol: layers.IPProtocolTCP,
	}
	tcp := layers.TCP{
		SrcPort: srcPort,
		DstPort: dstPort,
		Seq:     seq,
		SYN:     true,
	}
	if err := tcp.SetNetworkLayerForChecksum(&ip); err != nil {
		return nil, err
	}

	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	if err := gopacket.SerializeLayers(buf, opts, &ip, &tcp); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// endpointFromPacket extracts L2/L3/L4 endpoints from a captured packet.
// Supports Ethernet and Linux cooked (SLL) captures. Previously only Ethernet
// worked, so the default "any" interface on Linux silently ignored every frame.
func endpointFromPacket(packet gopacket.Packet) (srcMac, dstMac net.HardwareAddr, srcIP, dstIP net.IP, srcPort, dstPort layers.TCPPort, ack uint32, window uint16, ok bool) {
	tcpLayer := packet.Layer(layers.LayerTypeTCP)
	if tcpLayer == nil {
		return
	}
	tcp := tcpLayer.(*layers.TCP)
	if tcp.SYN || tcp.FIN || tcp.RST {
		return
	}

	ipv4Layer := packet.Layer(layers.LayerTypeIPv4)
	if ipv4Layer == nil {
		return
	}
	ip := ipv4Layer.(*layers.IPv4)
	srcIP, dstIP = ip.SrcIP, ip.DstIP

	if ethLayer := packet.Layer(layers.LayerTypeEthernet); ethLayer != nil {
		eth := ethLayer.(*layers.Ethernet)
		srcMac, dstMac = eth.SrcMAC, eth.DstMAC
	} else if sllLayer := packet.Layer(layers.LayerTypeLinuxSLL); sllLayer != nil {
		sll := sllLayer.(*layers.LinuxSLL)
		srcMac = net.HardwareAddr(sll.Addr)
		if len(srcMac) == 0 {
			srcMac = net.HardwareAddr{0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
		}
		dstMac = net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
	} else {
		return
	}

	srcPort, dstPort = tcp.SrcPort, tcp.DstPort
	ack, window = tcp.Ack, tcp.Window
	ok = true
	return
}
