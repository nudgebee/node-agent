package containers

import (
	"bytes"
	"encoding/binary"
	"testing"
	"time"

	"github.com/coroot/coroot-node-agent/ebpftracer"
	"github.com/coroot/coroot-node-agent/ebpftracer/l7"
	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	"github.com/stretchr/testify/assert"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
	"inet.af/netaddr"
)

// inboundCounts collects the inbound metrics: the value of each counter and the
// number of observations of each histogram.
func inboundCounts(t *testing.T, c *Container) map[string]float64 {
	t.Helper()
	ch := make(chan prometheus.Metric, 100)
	c.collectInbound(ch)
	close(ch)
	reg := prometheus.NewPedanticRegistry()
	reg.MustRegister(metricList(collectAll(ch)))
	families, err := reg.Gather()
	assert.NoError(t, err)
	got := map[string]float64{}
	for _, f := range families {
		for _, m := range f.GetMetric() {
			name := f.GetName()
			for _, l := range m.GetLabel() {
				if l.GetName() == "status" {
					name += " " + l.GetValue()
				}
			}
			if f.GetType() == dto.MetricType_HISTOGRAM {
				got[name] = float64(m.GetHistogram().GetSampleCount())
			} else {
				got[name] = m.GetCounter().GetValue()
			}
		}
	}
	return got
}

type metricList []prometheus.Metric

func collectAll(ch <-chan prometheus.Metric) (res metricList) {
	for m := range ch {
		res = append(res, m)
	}
	return res
}

func (l metricList) Describe(ch chan<- *prometheus.Desc) {
	prometheus.DescribeByCollect(l, ch)
}

func (l metricList) Collect(ch chan<- prometheus.Metric) {
	for _, m := range l {
		ch <- m
	}
}

func newInboundTestContainer() *Container {
	return &Container{inboundStats: newInboundStats(prometheus.Labels{"container_id": "/k8s/shop/web/app"})}
}

func TestInboundRequestsAreCountedByStatus(t *testing.T) {
	c := newInboundTestContainer()
	send := func(p l7.Protocol, status l7.Status, payload string) {
		c.onInboundRequest(1, 3, 100, &l7.RequestData{
			Protocol: p, Status: status, Payload: []byte(payload), Duration: time.Millisecond, IsInbound: true,
		})
	}
	send(l7.ProtocolHTTP, 200, "GET / HTTP/1.1\r\n")
	send(l7.ProtocolHTTP, 200, "GET /items/1 HTTP/1.1\r\n")
	send(l7.ProtocolHTTP, 503, "GET / HTTP/1.1\r\n")
	send(l7.ProtocolPostgres, l7.StatusOk, "")
	send(l7.ProtocolPostgres, l7.StatusFailed, "")
	send(l7.ProtocolDNS, 3, "")
	send(l7.ProtocolZookeeper, -101, "")
	send(l7.ProtocolNats, l7.StatusOk, "") // has no inbound metrics

	assert.Equal(t, map[string]float64{
		"container_http_inbound_requests_total 200":                   2,
		"container_http_inbound_requests_total 503":                   1,
		"container_http_inbound_requests_duration_seconds_total":      3,
		"container_postgres_inbound_queries_total ok":                 1,
		"container_postgres_inbound_queries_total failed":             1,
		"container_postgres_inbound_queries_duration_seconds_total":   2,
		"container_dns_inbound_requests_total nxdomain":               1,
		"container_dns_inbound_requests_duration_seconds_total":       1,
		"container_zookeeper_inbound_requests_total ok":               1,
		"container_zookeeper_inbound_requests_duration_seconds_total": 1,
	}, inboundCounts(t, c))
}

func http2Headers(streamID uint32, endStream bool, fields ...string) []byte {
	var block bytes.Buffer
	enc := hpack.NewEncoder(&block)
	for i := 0; i < len(fields); i += 2 {
		_ = enc.WriteField(hpack.HeaderField{Name: fields[i], Value: fields[i+1], Sensitive: true})
	}
	f := make([]byte, 9, 9+block.Len())
	f[2] = byte(block.Len())
	f[3] = byte(http2.FrameHeaders)
	f[4] = byte(http2.FlagHeadersEndHeaders)
	if endStream {
		f[4] |= byte(http2.FlagHeadersEndStream)
	}
	binary.BigEndian.PutUint32(f[5:], streamID)
	return append(f, block.Bytes()...)
}

// HTTP/2 and gRPC requests are counted together with HTTP/1 ones, and the state of a
// connection goes away with it.
func TestInboundHTTP2(t *testing.T) {
	c := newInboundTestContainer()
	k := PidFd{Pid: 1, Fd: 3}
	frames := func(ts uint64, m l7.Method, at uint64, data []byte) {
		c.onInboundRequest(k.Pid, k.Fd, ts, &l7.RequestData{
			Protocol: l7.ProtocolHTTP2, Method: m, Payload: data, PayloadSize: uint64(len(data)), KernelTime: at, IsInbound: true,
		})
	}
	request := func(ts uint64, stream uint32, path string) {
		frames(ts, l7.MethodHttp2ClientFrames, 1000, http2Headers(stream, true, ":method", "POST", ":scheme", "http", ":path", path))
	}
	request(100, 1, "/shop.Cart/Add")
	frames(100, l7.MethodHttp2ServerFrames, 2000, append(
		http2Headers(1, false, ":status", "200", "content-type", "application/grpc"),
		http2Headers(1, true, "grpc-status", "5")...))
	request(100, 5, "/items")
	frames(100, l7.MethodHttp2ServerFrames, 4000, http2Headers(5, true, ":status", "404"))

	want := map[string]float64{
		"container_http_inbound_requests_total grpc:NOT_FOUND":   1,
		"container_http_inbound_requests_total 404":              1,
		"container_http_inbound_requests_duration_seconds_total": 2,
	}
	assert.Equal(t, want, inboundCounts(t, c))

	// The fd is reused: the response must not be matched to the old connection's request.
	request(100, 7, "/items")
	frames(200, l7.MethodHttp2ServerFrames, 5000, http2Headers(7, true, ":status", "200"))
	assert.Equal(t, want, inboundCounts(t, c))

	c.inboundStats.closeConnection(k, 100) // the event of the old connection comes late
	assert.Len(t, c.inboundStats.parsers, 1)
	c.inboundStats.gc(func(id PidFd, ts uint64) bool { return id == k && ts == 200 })
	assert.Len(t, c.inboundStats.parsers, 1)
	c.inboundStats.closeConnection(k, 200)
	assert.Empty(t, c.inboundStats.parsers)

	request(300, 1, "/items")
	c.inboundStats.gc(func(PidFd, uint64) bool { return false })
	assert.Empty(t, c.inboundStats.parsers)
}

func TestInboundHTTP2ParsersAreCapped(t *testing.T) {
	c := newInboundTestContainer()
	for fd := uint64(0); fd < maxInboundHTTP2ParsersPerContainer; fd++ {
		assert.NotNil(t, c.inboundStats.parser(PidFd{Pid: 1, Fd: fd}, 1))
	}
	assert.Nil(t, c.inboundStats.parser(PidFd{Pid: 2, Fd: 1}, 1))
	assert.NotNil(t, c.inboundStats.parser(PidFd{Pid: 1, Fd: 1}, 2), "a new connection on a known fd replaces the old one")
}

// Events of a process may be handled after its exit, and if it was gone before its start
// was handled, only its parent is known.
func TestContainerOfL7Event(t *testing.T) {
	now := time.Now()
	live, exited, parent := &Container{id: "live"}, &Container{id: "exited"}, &Container{id: "parent"}
	r := &Registry{
		containersByPid: map[uint32]*Container{1: live},
		exitedPids: map[uint32]exitedPid{
			1: {container: exited, at: now},
			2: {container: exited, at: now},
			3: {container: parent, at: now.Add(-exitedPidTTL / 2), inboundOnly: true},
		},
	}
	get := func(pid uint32, inbound bool) ContainerID {
		return containerIdOf(r.containerOfL7Event(ebpftracer.Event{Pid: pid, L7Request: &l7.RequestData{IsInbound: inbound}}))
	}
	assert.Equal(t, ContainerID("live"), get(1, false))
	assert.Equal(t, ContainerID("exited"), get(2, false))
	assert.Equal(t, ContainerID("exited"), get(2, true))
	assert.Equal(t, ContainerID(""), get(3, false))
	assert.Equal(t, ContainerID("parent"), get(3, true))

	r.forgetExitedPids(now.Add(exitedPidTTL * 3 / 4))
	assert.Equal(t, ContainerID("exited"), get(2, false))
	assert.Equal(t, ContainerID(""), get(3, true))
	assert.Equal(t, ContainerID(""), get(4, true))
}

// The address a process looked up is named even if the process has exited before the
// answer is handled, also if its resolver is on a loopback or a public address, which are
// not tracked by default.
func TestDNSAnswerOfExitedProcess(t *testing.T) {
	for _, resolver := range []string{"127.0.0.53", "198.51.100.53"} {
		c := newSocketTestContainer(t, nil)
		c.l7Stats = NewL7Stats(prometheus.Labels{"container_id": "/k8s/shop/web/app"})
		r := c.registry
		r.ip_resolver = c.ip_resolver
		r.exitedPids = map[uint32]exitedPid{1: {container: c, at: time.Now()}}
		r.processL7Event(ebpftracer.Event{
			Pid: 1, Fd: 7, Timestamp: 100,
			L7Request:  dnsResponse(t, "api.example.com", "203.0.113.7"),
			SocketInfo: udpSocketInfo("198.51.100.2", 40000, resolver, 53),
		})
		d := r.getDomain(netaddr.MustParseIP("203.0.113.7"))
		if assert.NotNil(t, d, resolver) {
			assert.Equal(t, "api.example.com", d.FQDN, resolver)
		}
	}
}
