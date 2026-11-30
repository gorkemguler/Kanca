package proxy

import (
	"net"
	"sort"
	"strings"
)

// interfaceAddrs lists the machine's interface addresses; tests replace it.
var interfaceAddrs = net.InterfaceAddrs

// IsWildcard reports whether a listen address binds every interface
// ("0.0.0.0:8080", "[::]:8080", ":8080"), which is what lets phones and other
// devices on the network use the proxy.
func IsWildcard(addr string) bool {
	switch hostOnly(addr) {
	case "", "0.0.0.0", "::":
		return true
	}
	return false
}

// LANAddrs returns this machine's private IPv4 addresses, the ones a phone on
// the same network can reach, most likely first: 192.168/16 (home and office
// Wi-Fi), then 10/8, then 172.16/12 (where container bridges usually sit).
func LANAddrs() []string {
	addrs, err := interfaceAddrs()
	if err != nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, a := range addrs {
		ipnet, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip := ipnet.IP.To4()
		if ip == nil || !ip.IsPrivate() || seen[ip.String()] {
			continue
		}
		seen[ip.String()] = true
		out = append(out, ip.String())
	}
	rank := func(ip string) int {
		switch {
		case strings.HasPrefix(ip, "192.168."):
			return 0
		case strings.HasPrefix(ip, "10."):
			return 1
		default:
			return 2
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return rank(out[i]) < rank(out[j]) })
	return out
}

// isLocalIP reports whether host is an IP literal assigned to one of this
// machine's interfaces. Host names never qualify, so a DNS-rebound page can't
// pass for the machine.
func isLocalIP(host string) bool {
	ip := net.ParseIP(strings.Trim(host, "[]"))
	if ip == nil {
		return false
	}
	addrs, err := interfaceAddrs()
	if err != nil {
		return false
	}
	for _, a := range addrs {
		if ipnet, ok := a.(*net.IPNet); ok && ipnet.IP.Equal(ip) {
			return true
		}
	}
	return false
}
