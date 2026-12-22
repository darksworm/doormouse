package main

import (
	"fmt"
	"net"
)

// buildWOLInterfaces resolves the interfaces a machine is woken through. A machine
// names them one of two ways: a single top-level mac_address, or a list of
// [[machines.interfaces]] blocks. Both end up as the same list, so the wake path
// never has to tell them apart.
func buildWOLInterfaces(entry MachineEntry) ([]WOLInterface, error) {
	if len(entry.Interfaces) == 0 {
		if entry.MacAddress == "" {
			return nil, nil
		}
		if _, err := net.ParseMAC(entry.MacAddress); err != nil {
			return nil, fmt.Errorf("machine %s: invalid mac_address %q", entry.Name, entry.MacAddress)
		}
		return []WOLInterface{{MacAddress: entry.MacAddress, BroadcastIP: entry.BroadcastIP}}, nil
	}

	if entry.MacAddress != "" {
		return nil, fmt.Errorf(
			"machine %s sets both mac_address and [[machines.interfaces]]; move the mac_address into an interfaces block",
			entry.Name)
	}

	interfaces := make([]WOLInterface, 0, len(entry.Interfaces))
	seen := make(map[string]bool, len(entry.Interfaces))
	for i, iface := range entry.Interfaces {
		if iface.MacAddress == "" {
			return nil, fmt.Errorf("machine %s: interface %d needs a mac_address", entry.Name, i+1)
		}
		mac, err := net.ParseMAC(iface.MacAddress)
		if err != nil {
			return nil, fmt.Errorf("machine %s: interface %d has an invalid mac_address %q", entry.Name, i+1, iface.MacAddress)
		}
		if seen[mac.String()] {
			return nil, fmt.Errorf("machine %s lists the interface %s twice", entry.Name, iface.MacAddress)
		}
		seen[mac.String()] = true

		// The machine's broadcast_ip is the default, so interfaces on the same
		// subnet need not repeat it.
		broadcastIP := iface.BroadcastIP
		if broadcastIP == "" {
			broadcastIP = entry.BroadcastIP
		}
		if broadcastIP == "" {
			return nil, fmt.Errorf(
				"machine %s: interface %s needs a broadcast_ip, either its own or the machine's",
				entry.Name, iface.MacAddress)
		}

		interfaces = append(interfaces, WOLInterface{MacAddress: iface.MacAddress, BroadcastIP: broadcastIP})
	}
	return interfaces, nil
}
