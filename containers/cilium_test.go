package containers

import (
	"os"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"inet.af/netaddr"
)

// TestLookupCiliumConntrackTable resolves service addresses through real BPF
// maps filled with the bytes Cilium's datapath writes, so it checks the struct
// layouts and byte orders in cilium.go rather than restating them. Creating
// maps needs root:
//
//	go test -c -o containers.test ./containers
//	sudo VM=1 ./containers.test -test.run TestLookupCiliumConntrackTable -test.v
func TestLookupCiliumConntrackTable(t *testing.T) {
	if os.Getenv("VM") == "" {
		t.Skip("creates BPF maps in the running kernel; set VM=1 and run as root")
	}

	v4 := func(a, b, c, d byte) []byte { return []byte{a, b, c, d} }
	v6 := func(s string) []byte {
		ip := netaddr.MustParseIP(s).As16()
		return ip[:]
	}
	concat := func(parts ...[]byte) []byte {
		var res []byte
		for _, p := range parts {
			res = append(res, p...)
		}
		return res
	}
	newMap := func(name string, key, value []byte) *ciliumMap {
		m, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.Hash, KeySize: uint32(len(key)), ValueSize: uint32(len(value)), MaxEntries: 1})
		require.NoError(t, err)
		t.Cleanup(func() { _ = m.Close() })
		require.NoError(t, m.Put(key, value))
		return &ciliumMap{name: name, m: m}
	}

	backendID := []byte{4, 3, 2, 1} // host byte order
	ctEntry := make([]byte, 56)
	copy(ctEntry[8:], backendID)

	// Client port 43210, service port 80, TCP, the service flag. Ports are in
	// network byte order.
	ports := []byte{0xa8, 0xca, 0x00, 0x50, 6, 4}
	backendPort := []byte{0x1f, 0x90, 0, 0} // 8080, proto, flags
	v3Tail := []byte{0, 0, 0, 0}            // cluster_id, zone, pad

	ct4, ct6, b4, b6 := ciliumCt4, ciliumCt6, ciliumBackends4, ciliumBackends6
	t.Cleanup(func() { ciliumCt4, ciliumCt6, ciliumBackends4, ciliumBackends6 = ct4, ct6, b4, b6 })
	// The service address comes first, then the client's.
	ciliumCt4 = newMap("ct4", concat(v4(198, 51, 100, 1), v4(192, 0, 2, 5), ports), ctEntry)
	ciliumCt6 = newMap("ct6", concat(v6("2001:db8::1"), v6("2001:db8::5"), ports), ctEntry)

	for _, tc := range []struct {
		name     string
		src, dst string
		b4, b6   []byte
		expected string
	}{
		{"v4 backend v2", "192.0.2.5:43210", "198.51.100.1:80", concat(v4(203, 0, 113, 9), backendPort), nil, "203.0.113.9:8080"},
		{"v4 backend v3", "192.0.2.5:43210", "198.51.100.1:80", concat(v4(203, 0, 113, 9), backendPort, v3Tail), nil, "203.0.113.9:8080"},
		{"v4-mapped socket addresses", "[::ffff:192.0.2.5]:43210", "[::ffff:198.51.100.1]:80", concat(v4(203, 0, 113, 9), backendPort, v3Tail), nil, "203.0.113.9:8080"},
		{"v6 backend v2", "[2001:db8::5]:43210", "[2001:db8::1]:80", nil, concat(v6("2001:db8::9"), backendPort), "[2001:db8::9]:8080"},
		{"v6 backend v3", "[2001:db8::5]:43210", "[2001:db8::1]:80", nil, concat(v6("2001:db8::9"), backendPort, v3Tail), "[2001:db8::9]:8080"},
		{"v6 service, v4 backend", "[2001:db8::5]:43210", "[2001:db8::1]:80", nil, concat(v6("::ffff:203.0.113.9"), backendPort, v3Tail), "203.0.113.9:8080"},
		{"unknown connection", "192.0.2.5:43211", "198.51.100.1:80", concat(v4(203, 0, 113, 9), backendPort, v3Tail), nil, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ciliumBackends4, ciliumBackends6 = nil, nil
			if tc.b4 != nil {
				ciliumBackends4 = newMap("backends4", backendID, tc.b4)
			}
			if tc.b6 != nil {
				ciliumBackends6 = newMap("backends6", backendID, tc.b6)
			}
			res := lookupCiliumConntrackTable(netaddr.MustParseIPPort(tc.src), netaddr.MustParseIPPort(tc.dst))
			if tc.expected == "" {
				assert.Nil(t, res)
				return
			}
			require.NotNil(t, res)
			assert.Equal(t, tc.expected, res.String())
		})
	}
}
