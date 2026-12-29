package containers

import (
	"github.com/coroot/coroot-node-agent/common"
	"github.com/coroot/coroot-node-agent/ebpftracer/l7"
	"github.com/prometheus/client_golang/prometheus"
	"k8s.io/klog/v2"
)

// maxInboundHTTP2ParsersPerContainer limits the memory a server with very many
// HTTP/2 clients can take. Connections past it are counted in
// Http2ParserCapDropsTotal.
const maxInboundHTTP2ParsersPerContainer = 1000

// inboundDestClass is the destination label of the HTTP/2 parser's own metrics for
// the connections a container serves.
const inboundDestClass = "inbound"

type inboundMetrics struct {
	requests *prometheus.CounterVec
	latency  prometheus.Histogram
}

// inboundStats are the metrics of the requests a container serves, by protocol.
// Container.lock guards it.
type inboundStats struct {
	constLabels prometheus.Labels
	byProtocol  map[l7.Protocol]*inboundMetrics
	parsers     map[PidFd]*l7.Http2Parser
}

func newInboundStats(constLabels prometheus.Labels) *inboundStats {
	return &inboundStats{
		constLabels: constLabels,
		byProtocol:  map[l7.Protocol]*inboundMetrics{},
		parsers:     map[PidFd]*l7.Http2Parser{},
	}
}

func (s *inboundStats) observe(protocol l7.Protocol, status string, r *l7.RequestData) {
	m := s.byProtocol[protocol]
	if m == nil {
		cOpts, hOpts := L7InboundRequests[protocol], L7InboundLatency[protocol]
		cOpts.ConstLabels, hOpts.ConstLabels = s.constLabels, s.constLabels
		m = &inboundMetrics{
			requests: prometheus.NewCounterVec(cOpts, []string{"status"}),
			latency:  prometheus.NewHistogram(hOpts),
		}
		s.byProtocol[protocol] = m
	}
	m.requests.WithLabelValues(status).Inc()
	if r.Duration != 0 {
		m.latency.Observe(r.Duration.Seconds())
	}
}

func (s *inboundStats) metrics() []*inboundMetrics {
	res := make([]*inboundMetrics, 0, len(s.byProtocol))
	for _, m := range s.byProtocol {
		res = append(res, m)
	}
	return res
}

func (c *Container) collectInbound(ch chan<- prometheus.Metric) {
	c.lock.RLock()
	all := c.inboundStats.metrics()
	c.lock.RUnlock()
	for _, m := range all {
		m.requests.Collect(ch)
		m.latency.Collect(ch)
	}
}

// parser returns the HTTP/2 parser of a connection, or nil if there are too many.
func (s *inboundStats) parser(k PidFd, timestamp uint64) *l7.Http2Parser {
	p := s.parsers[k]
	if p != nil && p.ConnTimestamp == timestamp {
		return p
	}
	if p == nil && len(s.parsers) >= maxInboundHTTP2ParsersPerContainer {
		Http2ParserCapDropsTotal.WithLabelValues(inboundDestClass).Inc()
		return nil
	}
	p = l7.NewHttp2Parser()
	p.ConnTimestamp = timestamp
	p.DestClass = inboundDestClass
	s.parsers[k] = p
	return p
}

func (s *inboundStats) closeConnection(k PidFd, timestamp uint64) {
	if p := s.parsers[k]; p != nil && p.ConnTimestamp == timestamp {
		delete(s.parsers, k)
	}
}

// gc deletes the parsers of closed connections. Their close event does that too,
// but not for a process that exits without closing them, and it may be handled
// before the last frames, which then create a new parser.
func (s *inboundStats) gc(isOpen func(k PidFd, timestamp uint64) bool) {
	for k, p := range s.parsers {
		if !isOpen(k, p.ConnTimestamp) {
			delete(s.parsers, k)
		}
	}
}

func (c *Container) onInboundRequest(pid uint32, fd uint64, timestamp uint64, r *l7.RequestData) {
	c.lock.Lock()
	defer c.lock.Unlock()

	switch r.Protocol {
	case l7.ProtocolHTTP:
		if _, path := l7.ParseHttp(r.Payload); common.HttpFilter.ShouldBeSkipped(path) {
			return
		}
		c.inboundStats.observe(r.Protocol, r.Status.Http(), r)
	case l7.ProtocolHTTP2:
		p := c.inboundStats.parser(PidFd{Pid: pid, Fd: fd}, timestamp)
		if p == nil {
			return
		}
		if r.LostBefore != 0 {
			p.Lost(r.LostBefore)
		}
		var missing uint64
		if r.PayloadSize > uint64(len(r.Payload)) {
			missing = r.PayloadSize - uint64(len(r.Payload))
		}
		for _, req := range p.Parse(r.Method, r.Payload, r.KernelTime, missing) {
			if common.HttpFilter.ShouldBeSkipped(req.Path) {
				continue
			}
			status := req.Status.Http()
			if req.GrpcStatus >= 0 {
				status = req.GrpcStatus.GRPC()
			}
			c.inboundStats.observe(l7.ProtocolHTTP, status, &l7.RequestData{Duration: req.Duration})
		}
	case l7.ProtocolDNS:
		if status := r.Status.DNS(); status != "" {
			c.inboundStats.observe(r.Protocol, status, r)
		}
	case l7.ProtocolZookeeper:
		c.inboundStats.observe(r.Protocol, r.Status.Zookeeper(), r)
	default:
		if _, ok := L7InboundRequests[r.Protocol]; !ok {
			klog.Warningf("unexpected protocol of an inbound request: %s", r.Protocol)
			return
		}
		c.inboundStats.observe(r.Protocol, r.Status.String(), r)
	}
}
