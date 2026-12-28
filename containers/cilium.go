package containers

import (
	"encoding/binary"
	"errors"
	"path/filepath"
	"slices"

	"github.com/cilium/ebpf"
	"github.com/coroot/coroot-node-agent/proc"
	"inet.af/netaddr"
	"k8s.io/klog/v2"
)

const (
	ciliumMapsDir      = "/sys/fs/bpf/tc/globals"
	ciliumCt4MapName   = "cilium_ct4_global"
	ciliumCt6MapName   = "cilium_ct6_global"
	ciliumTupleService = 4
	ciliumProtoTCP     = 6
)

var (
	// v3 first: while Cilium migrates from v2, both exist and only v3 is
	// written to.
	ciliumBackends4MapNames = []string{"cilium_lb4_backends_v3", "cilium_lb4_backends_v2"}
	ciliumBackends6MapNames = []string{"cilium_lb6_backends_v3", "cilium_lb6_backends_v2"}
)

// The structs below mirror Cilium's own map layouts (bpf/lib/common.h in
// cilium/cilium). They are declared here because importing Cilium's Go packages
// pins this module's Kubernetes dependencies to the versions Cilium uses.

type ciliumTupleKey4 struct {
	DestAddr   [4]byte
	SourceAddr [4]byte
	DestPort   [2]byte
	SourcePort [2]byte
	NextHeader uint8
	Flags      uint8
}

type ciliumTupleKey6 struct {
	DestAddr   [16]byte
	SourceAddr [16]byte
	DestPort   [2]byte
	SourcePort [2]byte
	NextHeader uint8
	Flags      uint8
}

// ciliumCtEntry is a conntrack entry. BackendID is only meaningful in service
// entries, the only ones looked up here.
type ciliumCtEntry struct {
	Reserved0        uint64
	BackendID        uint64
	Packets          uint64
	Bytes            uint64
	Lifetime         uint32
	Flags            uint16
	RevNAT           uint16
	IfIndex          uint16
	TxFlagsSeen      uint8
	RxFlagsSeen      uint8
	SourceSecurityID uint32
	LastTxReport     uint32
	LastRxReport     uint32
}

type ciliumBackend4Value struct {
	Address [4]byte
	Port    [2]byte
	Proto   uint8
	Flags   uint8
}

type ciliumBackend4ValueV3 struct {
	Address   [4]byte
	Port      [2]byte
	Proto     uint8
	Flags     uint8
	ClusterID uint16
	Zone      uint8
	Pad       uint8
}

type ciliumBackend6Value struct {
	Address [16]byte
	Port    [2]byte
	Proto   uint8
	Flags   uint8
}

type ciliumBackend6ValueV3 struct {
	Address   [16]byte
	Port      [2]byte
	Proto     uint8
	Flags     uint8
	ClusterID uint16
	Zone      uint8
	Pad       uint8
}

type ciliumMap struct {
	name string
	m    *ebpf.Map
}

// openCiliumMap opens the first of the named maps that exists and has the key
// and value sizes this file knows how to decode.
func openCiliumMap(keySize int, valueSizes []int, names ...string) *ciliumMap {
	for _, name := range names {
		m, err := ebpf.LoadPinnedMap(proc.HostPath(filepath.Join(ciliumMapsDir, name)), &ebpf.LoadPinOptions{ReadOnly: true})
		if err != nil {
			klog.Infof("cilium ebpf-map %s: %v", name, err)
			continue
		}
		if int(m.KeySize()) != keySize || !slices.Contains(valueSizes, int(m.ValueSize())) {
			klog.Warningf("cilium ebpf-map %s: unsupported layout: key size %d, value size %d", name, m.KeySize(), m.ValueSize())
			_ = m.Close()
			continue
		}
		klog.Infoln("found cilium ebpf-map:", name)
		return &ciliumMap{name: name, m: m}
	}
	return nil
}

func (m *ciliumMap) lookup(key, value any) bool {
	err := m.m.Lookup(key, value)
	if err == nil {
		return true
	}
	if !errors.Is(err, ebpf.ErrKeyNotExist) {
		klog.Warningf("cilium map %s lookup failed: %v", m.name, err)
	}
	return false
}

func (m *ciliumMap) valueSize() int {
	return int(m.m.ValueSize())
}

var (
	ciliumCt4       *ciliumMap
	ciliumCt6       *ciliumMap
	ciliumBackends4 *ciliumMap
	ciliumBackends6 *ciliumMap
)

func init() {
	ctEntrySize := []int{binary.Size(ciliumCtEntry{})}
	ciliumCt4 = openCiliumMap(binary.Size(ciliumTupleKey4{}), ctEntrySize, ciliumCt4MapName)
	ciliumCt6 = openCiliumMap(binary.Size(ciliumTupleKey6{}), ctEntrySize, ciliumCt6MapName)

	backendKeySize := binary.Size(uint32(0))
	ciliumBackends4 = openCiliumMap(
		backendKeySize,
		[]int{binary.Size(ciliumBackend4Value{}), binary.Size(ciliumBackend4ValueV3{})},
		ciliumBackends4MapNames...,
	)
	ciliumBackends6 = openCiliumMap(
		backendKeySize,
		[]int{binary.Size(ciliumBackend6Value{}), binary.Size(ciliumBackend6ValueV3{})},
		ciliumBackends6MapNames...,
	)
}

func lookupCiliumConntrackTable(src, dst netaddr.IPPort) *netaddr.IPPort {
	// IPv4-mapped IPv6 addresses are tracked by Cilium as IPv4
	srcIP, dstIP := src.IP().Unmap(), dst.IP().Unmap()
	switch {
	case srcIP.Is4() && dstIP.Is4():
		return lookupCilium4(srcIP, src.Port(), dstIP, dst.Port())
	case srcIP.Is6() && dstIP.Is6():
		return lookupCilium6(srcIP, src.Port(), dstIP, dst.Port())
	}
	return nil
}

func lookupCilium4(srcIP netaddr.IP, srcPort uint16, dstIP netaddr.IP, dstPort uint16) *netaddr.IPPort {
	if ciliumCt4 == nil || ciliumBackends4 == nil {
		return nil
	}
	key := ciliumTupleKey4{SourceAddr: srcIP.As4(), DestAddr: dstIP.As4(), NextHeader: ciliumProtoTCP, Flags: ciliumTupleService}
	binary.BigEndian.PutUint16(key.SourcePort[:], dstPort)
	binary.BigEndian.PutUint16(key.DestPort[:], srcPort)
	var entry ciliumCtEntry
	if !ciliumCt4.lookup(&key, &entry) {
		return nil
	}
	backendID := uint32(entry.BackendID)
	var addr [4]byte
	var port [2]byte
	switch ciliumBackends4.valueSize() {
	case binary.Size(ciliumBackend4Value{}):
		var b ciliumBackend4Value
		if !ciliumBackends4.lookup(&backendID, &b) {
			return nil
		}
		addr, port = b.Address, b.Port
	case binary.Size(ciliumBackend4ValueV3{}):
		var b ciliumBackend4ValueV3
		if !ciliumBackends4.lookup(&backendID, &b) {
			return nil
		}
		addr, port = b.Address, b.Port
	default:
		return nil
	}
	res := netaddr.IPPortFrom(netaddr.IPFrom4(addr), binary.BigEndian.Uint16(port[:]))
	return &res
}

func lookupCilium6(srcIP netaddr.IP, srcPort uint16, dstIP netaddr.IP, dstPort uint16) *netaddr.IPPort {
	if ciliumCt6 == nil || ciliumBackends6 == nil {
		return nil
	}
	key := ciliumTupleKey6{SourceAddr: srcIP.As16(), DestAddr: dstIP.As16(), NextHeader: ciliumProtoTCP, Flags: ciliumTupleService}
	binary.BigEndian.PutUint16(key.SourcePort[:], dstPort)
	binary.BigEndian.PutUint16(key.DestPort[:], srcPort)
	var entry ciliumCtEntry
	if !ciliumCt6.lookup(&key, &entry) {
		return nil
	}
	backendID := uint32(entry.BackendID)
	var addr [16]byte
	var port [2]byte
	switch ciliumBackends6.valueSize() {
	case binary.Size(ciliumBackend6Value{}):
		var b ciliumBackend6Value
		if !ciliumBackends6.lookup(&backendID, &b) {
			return nil
		}
		addr, port = b.Address, b.Port
	case binary.Size(ciliumBackend6ValueV3{}):
		var b ciliumBackend6ValueV3
		if !ciliumBackends6.lookup(&backendID, &b) {
			return nil
		}
		addr, port = b.Address, b.Port
	default:
		return nil
	}
	// An IPv6 service can have IPv4 backends (NAT46), stored as IPv4-mapped.
	res := netaddr.IPPortFrom(netaddr.IPFrom16(addr).Unmap(), binary.BigEndian.Uint16(port[:]))
	return &res
}
