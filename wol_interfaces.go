package main

import (
	"fmt"
	"net"
)

func buildWOLInterfaces(entry MachineEntry) ([]WOLInterface, error) {
	if len(entry.Interfaces) == 0 {
		return topLevelWOLInterface(entry)
	}
	if entry.MacAddress != "" {
		return nil, fmt.Errorf(
			"machine %s sets both mac_address and [[machines.interfaces]]; move the mac_address into an interfaces block",
			entry.Name)
	}

	interfaces := make([]WOLInterface, 0, len(entry.Interfaces))
	seen := make(map[string]bool, len(entry.Interfaces))
	for i, iface := range entry.Interfaces {
		mac, err := parseInterfaceMAC(entry.Name, i+1, iface.MacAddress)
		if err != nil {
			return nil, err
		}
		if seen[mac.String()] {
			return nil, fmt.Errorf("machine %s lists the interface %s twice", entry.Name, iface.MacAddress)
		}
		seen[mac.String()] = true

		broadcastIP, err := broadcastIPOrMachineDefault(entry, iface)
		if err != nil {
			return nil, err
		}
		interfaces = append(interfaces, WOLInterface{MacAddress: iface.MacAddress, BroadcastIP: broadcastIP})
	}
	return interfaces, nil
}

func topLevelWOLInterface(entry MachineEntry) ([]WOLInterface, error) {
	if entry.MacAddress == "" {
		return nil, nil
	}
	if _, err := net.ParseMAC(entry.MacAddress); err != nil {
		return nil, fmt.Errorf("machine %s: invalid mac_address %q", entry.Name, entry.MacAddress)
	}
	return []WOLInterface{{MacAddress: entry.MacAddress, BroadcastIP: entry.BroadcastIP}}, nil
}

func parseInterfaceMAC(machineName string, position int, macAddress string) (net.HardwareAddr, error) {
	if macAddress == "" {
		return nil, fmt.Errorf("machine %s: interface %d needs a mac_address", machineName, position)
	}
	mac, err := net.ParseMAC(macAddress)
	if err != nil {
		return nil, fmt.Errorf("machine %s: interface %d has an invalid mac_address %q", machineName, position, macAddress)
	}
	return mac, nil
}

func broadcastIPOrMachineDefault(entry MachineEntry, iface InterfaceEntry) (string, error) {
	broadcastIP := iface.BroadcastIP
	if broadcastIP == "" {
		broadcastIP = entry.BroadcastIP
	}
	if broadcastIP == "" {
		return "", fmt.Errorf(
			"machine %s: interface %s needs a broadcast_ip, either its own or the machine's",
			entry.Name, iface.MacAddress)
	}
	return broadcastIP, nil
}
