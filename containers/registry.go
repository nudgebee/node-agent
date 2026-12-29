package containers

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coroot/coroot-node-agent/cgroup"
	"github.com/coroot/coroot-node-agent/common"
	"github.com/coroot/coroot-node-agent/ebpftracer"
	"github.com/coroot/coroot-node-agent/ebpftracer/l7"
	"github.com/coroot/coroot-node-agent/flags"
	"github.com/coroot/coroot-node-agent/gpu"
	"github.com/coroot/coroot-node-agent/logs"
	"github.com/coroot/coroot-node-agent/proc"
	"github.com/nudgebee/logparser"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/vishvananda/netns"
	"inet.af/netaddr"
	"k8s.io/klog/v2"
)

const (
	MinTrafficStatsUpdateInterval = 5 * time.Second
	IgnoredContainersCacheTTL     = 15 * time.Second
)

// eventTypeInitialScanDone, which the kernel never sends, follows the events of the
// processes running when the agent started: their containers have been found.
const eventTypeInitialScanDone ebpftracer.EventType = math.MaxUint32

var (
	selfNetNs                = netns.None()
	hostNetNsId              = netns.None().UniqueId()
	agentPid                 = uint32(os.Getpid())
	containerIdRegexp        = regexp.MustCompile(`[a-z0-9]{64}`)
	cronjobPodName           = regexp.MustCompile(`([a-z0-9-]+)-([0-9]{8})-[bcdfghjklmnpqrstvwxz2456789]{5}`)
	cronjobPodScheduleWindow = 7 * 24 * time.Hour
)

type ProcessInfo struct {
	Pid         uint32
	ContainerId ContainerID
	StartedAt   time.Time
	Flags       proc.Flags
}

type IPResolver interface {
	ResolveIP(string) common.Workload
	ResolveActualIP(string) common.Workload
	// ResolveSource names the source of a connection from its IP and the
	// workload of the container that opened it.
	ResolveSource(ip string, container common.Workload) common.Workload
	CacheDNS(string, string) common.Workload
	StartWatching() error
	StopWatching()
	ResolvePodOwner(string, string) common.Workload
	// ResolvePodOwnerChain names a pod's owners as they are, where ResolvePodOwner
	// gives the identity metrics use.
	ResolvePodOwnerChain(podName, podNamespace string, cacheOnly bool) (owners []common.PodOwner, complete bool)
}

type NodeConstLabels struct {
	MachineID  string
	SystemUUID string
	AZ         string
	Region     string
}

// Values returns the label values in the order matching constLabelNames.
func (n NodeConstLabels) Values() []string {
	return []string{n.MachineID, n.SystemUUID, n.AZ, n.Region}
}

type Registry struct {
	reg prometheus.Registerer // wrapped registerer for ip2fqdn and LLM metrics

	tracer *ebpftracer.Tracer
	events chan ebpftracer.Event
	// actualDestination is the tracer's post-NAT destination lookup for a
	// TCP connection's local address (ebpftracer.Tracer.ActualDestination).
	// NewRegistry always sets it.
	actualDestination func(src netaddr.IPPort) (netaddr.IPPort, bool)

	containersById         map[ContainerID]*Container
	containersByCgroupId   map[string]*Container
	containersByPid        map[uint32]*Container
	containersByPidIgnored map[uint32]*time.Time
	containerLock          sync.RWMutex // Protects container maps and registration
	ecsPending             ecsPending
	ip2fqdn                *common.FQDNCache

	processInfoCh chan<- ProcessInfo
	ip_resolver   IPResolver

	gpuProcessUsageSampleChan chan gpu.ProcessUsageSample

	// nodeConstLabels holds node-level label values for embedding directly
	// in container metrics (avoids WrapRegistererWith overhead).
	nodeConstLabels NodeConstLabels

	// pendingL7Events stores L7 events that arrived before their connection was established
	// This handles the race condition between ring buffer (L7 events) and perf buffer (TCP events)
	pendingL7Events     []pendingL7Event
	pendingL7EventsLock sync.Mutex

	// exitedPids holds the containers of processes that exited recently, for the L7
	// events they sent before that. Those come through another buffer than the exit, so
	// they may be handled after it. Only the event handler goroutine uses it.
	exitedPids map[uint32]exitedPid

	// llmDestinations are the endpoints already marked in the kernel as LLM
	// API destinations (Container.detectLLMEndpoint), keyed by "ip:port".
	llmDestinations sync.Map
}

type exitedPid struct {
	container *Container
	at        time.Time
	// The process was gone before its start was handled, and container is its parent's. A
	// server's child serves the connections of its parent, so this is right for inbound
	// requests, but for others the child may have been on its way to another container.
	inboundOnly bool
}

// exitedPidTTL is how long L7 events are attributed to a process that has exited.
const exitedPidTTL = 10 * time.Second

// pendingL7Event stores an L7 event that's waiting for its connection to be established
type pendingL7Event struct {
	event      ebpftracer.Event
	addedAt    time.Time
	retryCount int
}

func NewRegistry(reg prometheus.Registerer, rawReg prometheus.Registerer, processInfoCh chan<- ProcessInfo, ip_resolver IPResolver, gpuProcessUsageSampleChan chan gpu.ProcessUsageSample, machineId, systemUuid, az, region string) (*Registry, error) {
	ns, err := proc.GetSelfNetNs()
	if err != nil {
		return nil, err
	}
	selfNetNs = ns
	hostNetNs, err := proc.GetHostNetNs()
	if err != nil {
		return nil, err
	}
	defer hostNetNs.Close()
	hostNetNsId = hostNetNs.UniqueId()

	err = proc.ExecuteInNetNs(hostNetNs, selfNetNs, func() error {
		if err := TaskstatsInit(); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if err = cgroup.Init(); err != nil {
		return nil, err
	}
	if err = DockerdInit(); err != nil {
		klog.Warningln(err)
	}
	if err = ContainerdInit(); err != nil {
		klog.Warningln(err)
	}
	if err = CrioInit(); err != nil {
		klog.Warningln(err)
	}
	if err = JournaldInit(); err != nil {
		klog.Warningln(err)
	}

	r := &Registry{
		reg:                    reg,
		events:                 make(chan ebpftracer.Event, 2000),
		containersById:         map[ContainerID]*Container{},
		containersByCgroupId:   map[string]*Container{},
		containersByPid:        map[uint32]*Container{},
		containersByPidIgnored: map[uint32]*time.Time{},
		ecsPending:             ecsPending{},
		exitedPids:             map[uint32]exitedPid{},
		ip2fqdn:                common.NewFQDNCache(),

		processInfoCh: processInfoCh,
		ip_resolver:   ip_resolver,
		tracer:        ebpftracer.NewTracer(hostNetNs, selfNetNs, *flags.DisableL7Tracing, *flags.EnableLLMCapture, *flags.EnableInboundRequests),

		gpuProcessUsageSampleChan: gpuProcessUsageSampleChan,
		nodeConstLabels:           NodeConstLabels{MachineID: machineId, SystemUUID: systemUuid, AZ: az, Region: region},
	}
	r.actualDestination = r.tracer.ActualDestination
	// Register LLM metrics with the same registerer used for other container metrics
	RegisterL7SelfMetrics(reg)
	if *flags.EnableLLMCapture {
		RegisterLLMMetrics(reg)
	}
	if err = reg.Register(kernelCounterCollector{tracer: r.tracer}); err != nil {
		return nil, err
	}
	if err = reg.Register(r); err != nil {
		return nil, err
	}
	// Register a single collector for all containers on the raw registry.
	// Individual containers are NOT registered/unregistered because prometheus.Registry
	// does not support Unregister for unchecked collectors (empty Describe).
	if err = rawReg.Register(&containerCollector{registry: r}); err != nil {
		return nil, err
	}
	go r.handleEvents(r.events)
	if err = r.tracer.Run(r.events); err != nil {
		close(r.events)
		return nil, err
	}
	// Queued after the start events of the processes running now, which Run has sent.
	r.events <- ebpftracer.Event{Type: eventTypeInitialScanDone}

	return r, nil
}

func (r *Registry) Describe(ch chan<- *prometheus.Desc) {
	ch <- metrics.Ip2Fqdn
	ch <- metrics.NodeLogMessages
}

func (r *Registry) Collect(ch chan<- prometheus.Metric) {
	r.ip2fqdn.ForEach(func(ip netaddr.IP, domain *common.Domain) {
		ch <- prometheus.MustNewConstMetric(metrics.Ip2Fqdn, prometheus.GaugeValue, 1, ip.String(), domain.FQDN)
	})
	if journaldReader == nil {
		return
	}
	for source, counters := range journaldReader.NodeLogCounters() {
		for _, c := range counters {
			if c.Level == logparser.LevelCritical || c.Level == logparser.LevelError {
				ch <- prometheus.MustNewConstMetric(metrics.NodeLogMessages, prometheus.CounterValue, float64(c.Messages), source, c.Level.String(), c.Hash, common.TruncateUtf8(c.Sample, *flags.MaxLabelLength))
			}
		}
	}
}

// containerCollector is registered on the raw Prometheus registry and collects
// metrics from all known containers. This avoids registering each Container as
// an individual unchecked collector, which is needed because prometheus.Registry
// does not support Unregister for unchecked collectors (Describe returns nothing).
type containerCollector struct {
	registry *Registry
}

func (cc *containerCollector) Describe(chan<- *prometheus.Desc) {
	// Unchecked collector: container metrics are dynamic
}

func (cc *containerCollector) Collect(ch chan<- prometheus.Metric) {
	cc.registry.containerLock.RLock()
	containers := make([]*Container, 0, len(cc.registry.containersById))
	for _, c := range cc.registry.containersById {
		containers = append(containers, c)
	}
	cc.registry.containerLock.RUnlock()

	for _, c := range containers {
		c.Collect(ch)
	}
}

func (r *Registry) Close() {
	r.tracer.Close()
	close(r.events)
}

func (r *Registry) handleEvents(ch <-chan ebpftracer.Event) {
	gcTicker := time.NewTicker(gcInterval)
	defer gcTicker.Stop()
	ebpfStatsTicker := time.NewTicker(MinTrafficStatsUpdateInterval)
	defer ebpfStatsTicker.Stop()
	counterEvictTicker := time.NewTicker(gcInterval)
	defer counterEvictTicker.Stop()
	for {
		select {
		case <-ebpfStatsTicker.C:
			r.updateEbpfStatsAndActiveConns()
			r.rescanECSPending()
			r.forgetExitedPids(time.Now())
		case <-counterEvictTicker.C:
			r.evictStaleCounterLabels()
		case now := <-gcTicker.C:
			for pid, c := range r.containersByPid {
				cg, err := proc.ReadCgroup(pid)
				if err != nil {
					delete(r.containersByPid, pid)
					if c != nil {
						c.onProcessExit(pid, false)
					}
					continue
				}
				if c != nil && cg.Id != c.cgroup.Id {
					delete(r.containersByPid, pid)
					c.onProcessExit(pid, false)
				}
			}
			r.containersByPidIgnored = map[uint32]*time.Time{}
			deadContainers := []*Container{}

			// First pass: identify dead containers with read lock
			r.containerLock.RLock()
			for _, c := range r.containersById {
				if c.Dead(now) {
					deadContainers = append(deadContainers, c)
				}
			}
			r.containerLock.RUnlock()

			// Second pass: cleanup dead containers with write lock
			if len(deadContainers) > 0 {
				r.containerLock.Lock()
				for _, c := range deadContainers {
					// Double-check that container is still dead after acquiring write lock
					if !c.Dead(now) {
						continue
					}
					klog.Infoln("deleting dead container:", c.id)

					// Remove from all maps
					for cg, cc := range r.containersByCgroupId {
						if cc == c {
							delete(r.containersByCgroupId, cg)
						}
					}
					for pid, cc := range r.containersByPid {
						if cc == c {
							delete(r.containersByPid, pid)
						}
					}
					delete(r.containersById, c.id)
					c.Close()
				}
				r.containerLock.Unlock()
			}
			// Expire stale IP→FQDN mappings on their own TTL. They are
			// deliberately not tied to live connections: applications cache DNS
			// themselves, so a reconnect to an IP whose mapping was dropped
			// emits no DNS packet and the destination degrades to a bare IP.
			r.ip2fqdn.GC()
		case sample := <-r.gpuProcessUsageSampleChan:
			r.containerLock.RLock()
			c := r.containersByPid[sample.Pid]
			r.containerLock.RUnlock()
			if c != nil {
				if p := c.processes[sample.Pid]; p != nil {
					p.addGpuUsageSample(sample)
				}
			}
		case e, more := <-ch:
			if !more {
				return
			}
			switch e.Type {
			case eventTypeInitialScanDone:
				logs.InitialScanDone()
			case ebpftracer.EventTypeProcessStart:
				delete(r.exitedPids, e.Pid)
				r.containerLock.RLock()
				c, seen := r.containersByPid[e.Pid]
				r.containerLock.RUnlock()
				switch { // possible pids wraparound + missed `process-exit` event
				case c == nil && seen: // ignored
					r.containerLock.Lock()
					delete(r.containersByPid, e.Pid)
					r.containerLock.Unlock()
				case c != nil: // revalidating by cgroup
					cg, err := proc.ReadCgroup(e.Pid)
					if err != nil || cg.Id != c.cgroup.Id {
						r.forgetProcess(e.Pid, c)
					}
				}
				if r.startProcess(e.Pid) {
					continue
				}
				if parent := r.containersByPid[e.ParentPid]; parent != nil {
					if _, err := os.Stat(proc.Path(e.Pid)); errors.Is(err, os.ErrNotExist) {
						r.exitedPids[e.Pid] = exitedPid{container: parent, at: time.Now(), inboundOnly: true}
					}
				}
			case ebpftracer.EventTypeProcessExec:
				// A container runtime starts a process in its own cgroup, moves it to the
				// container's and then executes the program.
				r.containerLock.RLock()
				c := r.containersByPid[e.Pid]
				r.containerLock.RUnlock()
				if c != nil {
					if cg, err := proc.ReadCgroup(e.Pid); err == nil && cg.Id != c.cgroup.Id {
						r.forgetProcess(e.Pid, c)
						r.startProcess(e.Pid)
					}
				}
				if c := r.getOrCreateContainer(e.Pid); c != nil {
					c.onProcessExec(r.tracer, e.Pid)
				}
			case ebpftracer.EventTypeProcessExit:
				r.ecsPending.remove(e.Pid)
				r.containerLock.RLock()
				c := r.containersByPid[e.Pid]
				r.containerLock.RUnlock()
				if c != nil {
					c.onProcessExit(e.Pid, e.Reason == ebpftracer.EventReasonOOMKill)
					r.exitedPids[e.Pid] = exitedPid{container: c, at: time.Now()}
				}
				r.containerLock.Lock()
				delete(r.containersByPid, e.Pid)
				r.containerLock.Unlock()

			case ebpftracer.EventTypeFileOpen:
				if c := r.getOrCreateContainer(e.Pid); c != nil {
					c.onFileOpen(e.Pid, e.Fd, e.Mnt, e.Log)
				}

			case ebpftracer.EventTypeListenOpen:
				r.tracer.AddListenPort(e.SrcAddr.Port())
				if c := r.getOrCreateContainer(e.Pid); c != nil {
					c.ensureProcess(e.Pid)
					c.onListenOpen(e.Pid, e.SrcAddr, false)
					c.attachTlsUprobes(r.tracer, e.Pid, true)
				}
			case ebpftracer.EventTypeListenClose:
				r.containerLock.RLock()
				c := r.containersByPid[e.Pid]
				r.containerLock.RUnlock()
				if c != nil {
					c.onListenClose(e.Pid, e.SrcAddr)
				}

			case ebpftracer.EventTypeConnectionOpen:
				if c := r.getOrCreateContainer(e.Pid); c != nil {
					c.ensureProcess(e.Pid)
					c.onConnectionOpen(e.Pid, e.Fd, e.SrcAddr, e.DstAddr, e.ActualDstAddr, e.Timestamp, false, e.Duration)
					c.attachTlsUprobes(r.tracer, e.Pid, true)
				}
			case ebpftracer.EventTypeConnectionError:
				if c := r.getOrCreateContainer(e.Pid); c != nil {
					c.ensureProcess(e.Pid)
					c.onConnectionOpen(e.Pid, e.Fd, e.SrcAddr, e.DstAddr, e.ActualDstAddr, 0, true, e.Duration)
				}
			case ebpftracer.EventTypeConnectionClose:
				r.containerLock.RLock()
				c := r.containersByPid[e.Pid]
				r.containerLock.RUnlock()
				if c != nil {
					c.onConnectionClose(e)
				}
			case ebpftracer.EventTypeTCPRetransmit:
				r.containerLock.RLock()
				containers := make([]*Container, 0, len(r.containersById))
				for _, c := range r.containersById {
					containers = append(containers, c)
				}
				r.containerLock.RUnlock()
				for _, c := range containers {
					if c.onRetransmission(e.SrcAddr, e.DstAddr) {
						break
					}
				}
			case ebpftracer.EventTypeL7Request:
				if e.L7Request == nil {
					continue
				}
				klog.V(5).Infof("L7_EVENT_REGISTRY: pid=%d fd=%d protocol=%d timestamp=%d",
					e.Pid, e.Fd, e.L7Request.Protocol, e.Timestamp)
				r.processL7Event(e)
			case ebpftracer.EventTypeLLMData:
				r.containerLock.RLock()
				c := r.containersByPid[e.Pid]
				r.containerLock.RUnlock()
				if c != nil {
					c.onLLMData(e)
				}
			}
			// Process any pending L7 events after handling new events
			r.processPendingL7Events()
		}
	}
}

func containerIdOf(c *Container) ContainerID {
	if c == nil {
		return ""
	}
	return c.id
}

// forgetProcess removes a process from a container it turned out not to belong to.
func (r *Registry) forgetProcess(pid uint32, c *Container) {
	r.containerLock.Lock()
	delete(r.containersByPid, pid)
	r.containerLock.Unlock()
	c.onProcessExit(pid, false)
}

// startProcess registers a process with its container. It returns false if there is none.
func (r *Registry) startProcess(pid uint32) bool {
	c := r.getOrCreateContainer(pid)
	if c == nil {
		return false
	}
	// onProcessStart, not ensureProcess: it also replaces a registered process whose
	// pid was reused.
	p := c.onProcessStart(pid)
	if r.processInfoCh != nil && p != nil {
		r.processInfoCh <- ProcessInfo{Pid: p.Pid, ContainerId: c.id, StartedAt: p.StartedAt, Flags: p.Flags}
	}
	return true
}

// processL7Event handles an L7 event, queueing it for retry if the connection isn't found yet
func (r *Registry) processL7Event(e ebpftracer.Event) {
	defer func() {
		if p := recover(); p != nil {
			klog.Errorf("recovered from panic in L7 event handler: pid=%d fd=%d protocol=%d: %v", e.Pid, e.Fd, e.L7Request.Protocol, p)
			dropL7Event(containerIdOf(r.containersByPid[e.Pid]), "panic", e.Pid, e.Fd, e.L7Request, e.SocketInfo)
		}
	}()
	c := r.containerOfL7Event(e)
	if e.L7Request.IsInbound {
		if c == nil { // it may be a new child that serves the connection
			c = r.getOrCreateContainer(e.Pid)
		}
		if c != nil {
			c.onInboundRequest(e.Pid, e.Fd, e.Timestamp, e.L7Request)
		}
		return
	}
	if c != nil {
		klog.V(5).Infof("L7_EVENT_CONTAINER_FOUND: pid=%d container=%s", e.Pid, c.id)
		ip2fqdn, result := c.onL7RequestWithResult(e.Pid, e.Fd, e.Timestamp, e.L7Request, e.SocketInfo)
		if result == L7RequestConnNotFound {
			// Connection not found - queue for retry
			// This handles the race condition where L7 events (via ring buffer)
			// arrive before TCP connect events (via perf buffer)
			r.queueL7EventForRetry(e)
			return
		}
		if e.L7Request.Protocol == l7.ProtocolDNS && len(ip2fqdn) == 0 && r.containersByPid[e.Pid] == nil {
			// The process has exited. Its container does not track some resolvers (a
			// loopback or a public address), but the answer still names the address, as
			// one to a process without a container does.
			ip2fqdn = r.handleHostDNSRequest(e.L7Request)
		}
		for ip, domain := range ip2fqdn {
			r.ip2fqdn.Put(ip, domain)
			r.ip_resolver.CacheDNS(ip.String(), domain.FQDN)
		}
	} else if e.L7Request.Protocol == l7.ProtocolTLSClientHello {
		// SNI events from pids not yet tracked in containersByPid (transient
		// processes, or the race where the main /app/services pid is sending
		// its first ClientHello before the agent's process detection has
		// indexed it). Queue for retry — by the time the agent processes
		// the next batch the pid is usually mapped.
		r.queueL7EventForRetry(e)
		return
	} else if e.L7Request.Protocol == l7.ProtocolDNS {
		// Handle DNS queries from non-monitored processes for global ip2fqdn mapping
		ip2fqdn := r.handleHostDNSRequest(e.L7Request)
		for ip, domain := range ip2fqdn {
			r.ip2fqdn.Put(ip, domain)
			r.ip_resolver.CacheDNS(ip.String(), domain.FQDN)
		}
	}
}

func (r *Registry) containerOfL7Event(e ebpftracer.Event) *Container {
	if c := r.containersByPid[e.Pid]; c != nil {
		return c
	}
	if p := r.exitedPids[e.Pid]; e.L7Request.IsInbound || !p.inboundOnly {
		return p.container
	}
	return nil
}

func (r *Registry) forgetExitedPids(now time.Time) {
	for pid, p := range r.exitedPids {
		if now.Sub(p.at) > exitedPidTTL {
			delete(r.exitedPids, pid)
		}
	}
}

// queueL7EventForRetry adds an L7 event to the pending queue for later retry
func (r *Registry) queueL7EventForRetry(e ebpftracer.Event) {
	r.pendingL7EventsLock.Lock()
	defer r.pendingL7EventsLock.Unlock()

	// Limit queue size to prevent memory issues
	const maxPendingEvents = 500
	if len(r.pendingL7Events) >= maxPendingEvents {
		klog.V(3).Infof("L7_EVENT_QUEUE_FULL: dropping event pid=%d fd=%d", e.Pid, e.Fd)
		dropL7Event(containerIdOf(r.containersByPid[e.Pid]), "retry_queue_full", e.Pid, e.Fd, e.L7Request, e.SocketInfo)
		return
	}

	klog.V(3).Infof("L7_EVENT_QUEUED: pid=%d fd=%d protocol=%d", e.Pid, e.Fd, e.L7Request.Protocol)
	r.pendingL7Events = append(r.pendingL7Events, pendingL7Event{
		event:      e,
		addedAt:    time.Now(),
		retryCount: 0,
	})
}

// processPendingL7Events retries pending L7 events
func (r *Registry) processPendingL7Events() {
	r.pendingL7EventsLock.Lock()
	if len(r.pendingL7Events) == 0 {
		r.pendingL7EventsLock.Unlock()
		return
	}

	// Process pending events (copy and clear to avoid holding lock during processing)
	pending := r.pendingL7Events
	r.pendingL7Events = nil
	r.pendingL7EventsLock.Unlock()

	const maxRetries = 3
	const maxAge = 5 * time.Second
	now := time.Now()

	var stillPending []pendingL7Event

	for _, p := range pending {
		// Expire old events
		if now.Sub(p.addedAt) > maxAge {
			klog.V(3).Infof("L7_EVENT_EXPIRED: pid=%d fd=%d age=%v", p.event.Pid, p.event.Fd, now.Sub(p.addedAt))
			dropL7Event(containerIdOf(r.containersByPid[p.event.Pid]), "retry_expired", p.event.Pid, p.event.Fd, p.event.L7Request, p.event.SocketInfo)
			continue
		}

		// Try to process the event
		c := r.containerOfL7Event(p.event)
		if c == nil {
			if p.retryCount < maxRetries {
				p.retryCount++
				stillPending = append(stillPending, p)
			} else {
				dropL7Event("", "unknown_process", p.event.Pid, p.event.Fd, p.event.L7Request, p.event.SocketInfo)
			}
			continue
		}

		ip2fqdn, result, panicked := r.safeOnL7Request(c, p.event)
		if panicked {
			dropL7Event(c.id, "panic", p.event.Pid, p.event.Fd, p.event.L7Request, p.event.SocketInfo)
			continue
		}
		if result == L7RequestConnNotFound {
			// Still not found - keep in queue if not exceeded max retries
			if p.retryCount < maxRetries {
				p.retryCount++
				stillPending = append(stillPending, p)
			} else {
				klog.V(3).Infof("L7_EVENT_MAX_RETRIES: pid=%d fd=%d", p.event.Pid, p.event.Fd)
				dropL7Event(c.id, unknownConnectionReason(p.event.SocketInfo), p.event.Pid, p.event.Fd, p.event.L7Request, p.event.SocketInfo)
			}
			continue
		}

		// Successfully processed
		klog.V(3).Infof("L7_EVENT_RETRY_SUCCESS: pid=%d fd=%d retries=%d", p.event.Pid, p.event.Fd, p.retryCount)
		for ip, domain := range ip2fqdn {
			r.ip2fqdn.Put(ip, domain)
			r.ip_resolver.CacheDNS(ip.String(), domain.FQDN)
		}
	}

	// Re-queue still pending events
	if len(stillPending) > 0 {
		r.pendingL7EventsLock.Lock()
		r.pendingL7Events = append(r.pendingL7Events, stillPending...)
		r.pendingL7EventsLock.Unlock()
	}
}

func (r *Registry) safeOnL7Request(c *Container, e ebpftracer.Event) (ip2fqdn map[netaddr.IP]*common.Domain, result L7RequestResult, panicked bool) {
	defer func() {
		if p := recover(); p != nil {
			klog.Errorf("recovered from panic in pending L7 retry: pid=%d fd=%d protocol=%d: %v", e.Pid, e.Fd, e.L7Request.Protocol, p)
			panicked = true
		}
	}()
	ip2fqdn, result = c.onL7RequestWithResult(e.Pid, e.Fd, e.Timestamp, e.L7Request, e.SocketInfo)
	return
}

func (r *Registry) getOrCreateContainer(pid uint32) *Container {
	// Fast path: try to find existing container with read lock
	lockStart := time.Now()

	r.containerLock.RLock()
	lockAcquireTime := time.Since(lockStart)
	if lockAcquireTime > 50*time.Millisecond {
		klog.Warningf("LOCK_CONTENTION: Registry read lock took %v (pid %d)", lockAcquireTime, pid)
	}

	if c := r.containersByPid[pid]; c != nil {
		r.containerLock.RUnlock()
		return c
	}
	if t := r.containersByPidIgnored[pid]; t != nil {
		if time.Since(*t) < IgnoredContainersCacheTTL {
			r.containerLock.RUnlock()
			return nil
		}
		// Will clean up ignored container later with write lock
	}
	r.containerLock.RUnlock()
	cg, err := proc.ReadCgroup(pid)
	if err != nil {
		if !common.IsNotExist(err) {
			klog.Warningln("failed to read proc cgroup:", err)
		}
		return nil
	}
	if strings.HasSuffix(cg.Id, "(deleted)") {
		return nil
	}

	// Check if container exists by cgroup ID with read lock
	r.containerLock.RLock()
	if c := r.containersByCgroupId[cg.Id]; c != nil {
		r.containerLock.RUnlock()
		// Need write lock to update PID mapping
		r.containerLock.Lock()
		r.containersByPid[pid] = c
		r.containerLock.Unlock()
		// The pid may have been mapped without its start event (e.g. a unit's
		// new main process after a restart); register it so the container
		// does not go zombie while the process is alive.
		c.ensureProcess(pid)
		return c
	}
	r.containerLock.RUnlock()
	if cg.ContainerType == cgroup.ContainerTypeSandbox {
		cmdline := proc.GetCmdline(pid)
		parts := bytes.Split(cmdline, []byte{0})
		if len(parts) > 0 {
			cmd := parts[0]
			lastArg := parts[len(parts)-1]
			if (bytes.HasSuffix(cmd, []byte("runsc-sandbox")) || bytes.HasSuffix(cmd, []byte("runsc"))) && containerIdRegexp.Match(lastArg) {
				cg.ContainerId = string(lastArg)
			}
		}
	}
	if r.ecsPending.wait(cg.Id, pid) {
		return nil
	}
	md, err := getContainerMetadata(cg)
	if errors.Is(err, errECSServiceUnknown) {
		r.ecsPending.add(cg.Id, pid)
		return nil
	}
	if err != nil {
		klog.Warningf("failed to get container metadata for pid %d -> %s: %s", pid, cg.Id, err)
		return nil
	}
	id := calcId(cg, md)
	if id == "" {
		// systemd forks a unit's process inside its own /init.scope and
		// moves it to the unit's cgroup before exec. Caching the pid as
		// ignored here would drop that exec, and a unit that does nothing
		// else would never be detected. Processes in the root cgroup (hosts
		// without systemd) are cached as before.
		if cg.InitScope() && pid != 1 {
			klog.V(5).InfoS("ignoring without persisting", "cg", cg.Id, "pid", pid)
		} else {
			klog.V(5).InfoS("ignoring", "cg", cg.Id, "pid", pid)
			r.containerLock.Lock()
			t := time.Now()
			r.containersByPidIgnored[pid] = &t
			r.containerLock.Unlock()
		}
		return nil
	}
	if common.ContainerFilter.ShouldBeSkipped(string(id)) {
		klog.InfoS("skipping due to user-defined settings", "id", id, "pid", pid)
		r.containerLock.Lock()
		t := time.Now()
		r.containersByPidIgnored[pid] = &t
		r.containerLock.Unlock()
		return nil
	}
	if cg.ContainerType == cgroup.ContainerTypeSystemdService && *flags.SkipSystemdSystemServices {
		if md.systemd.IsSystemService() {
			klog.InfoS("skipping system service", "id", id, "unit", md.systemd.Unit, "type", md.systemd.Type, "triggered_by", md.systemd.TriggeredBy, "pid", pid)
			t := time.Now()
			r.containersByPidIgnored[pid] = &t
			return nil
		}
	}

	// Acquire write lock for container creation to prevent race conditions
	writeLockStart := time.Now()

	r.containerLock.Lock()
	writeLockAcquireTime := time.Since(writeLockStart)
	if writeLockAcquireTime > 100*time.Millisecond {
		klog.Warningf("LOCK_CONTENTION: Registry write lock took %v (pid %d)", writeLockAcquireTime, pid)
	}
	defer func() {
		writeLockHeldTime := time.Since(writeLockStart)
		if writeLockHeldTime > 500*time.Millisecond {
			klog.Warningf("LOCK_CONTENTION: Registry held write lock for %v (pid %d)", writeLockHeldTime, pid)
		}
		r.containerLock.Unlock()
	}()

	// Double-check pattern: verify container doesn't exist after acquiring write lock
	if c := r.containersByPid[pid]; c != nil {
		return c
	}
	if c := r.containersByCgroupId[cg.Id]; c != nil {
		r.containersByPid[pid] = c
		c.ensureProcess(pid)
		return c
	}
	if c := r.containersById[id]; c != nil {
		klog.Warningln("id conflict, replacing container:", id)
		delete(r.containersById, c.id)
		for cgid, container := range r.containersByCgroupId {
			if container == c {
				delete(r.containersByCgroupId, cgid)
			}
		}
		for p, container := range r.containersByPid {
			if container == c {
				delete(r.containersByPid, p)
			}
		}
		c.Close()
	}

	// Create new container while holding write lock
	c, err := NewContainer(id, cg, md, pid, r)
	if err != nil {
		klog.Warningf("failed to create container pid=%d cg=%s id=%s: %s", pid, cg.Id, id, err)
		return nil
	}
	klog.InfoS("detected a new container", "pid", pid, "cg", cg.Id, "id", id, "app", c.appId)

	// Update all maps atomically while holding the lock
	r.containersByPid[pid] = c
	r.containersByCgroupId[cg.Id] = c
	r.containersById[id] = c
	c.ensureProcess(pid)
	return c
}

// updateEbpfStatsAndActiveConns reads eBPF maps and updates container stats
// directly from the event handler goroutine. Also refreshes active connection gauges.
func (r *Registry) updateEbpfStatsAndActiveConns() {
	// handleEvents starts before tracer.Run has loaded the eBPF collection;
	// iterating its maps before then panics on a nil dereference.
	if !r.tracer.Ready() {
		return
	}
	// TLS plaintext the kernel could not attribute to a socket, per process:
	// counted on the process's container and logged once per binary.
	for pid, byReason := range r.tracer.TLSPlaintextDroppedByPid() {
		r.containerLock.RLock()
		c := r.containersByPid[pid]
		r.containerLock.RUnlock()
		if c != nil {
			c.recordTLSDrops(pid, byReason)
		}
	}

	// Traffic stats from eBPF maps
	iter := r.tracer.ActiveConnectionsIterator()
	cid := ebpftracer.ConnectionId{}
	stats := ebpftracer.Connection{}
	tlsRechecked := map[uint32]bool{}
	pidExited := map[uint32]bool{}
	var stale []ebpftracer.ConnectionId
	for iter.Next(&cid, &stats) {
		r.containerLock.RLock()
		c := r.containersByPid[cid.PID]
		r.containerLock.RUnlock()
		if c == nil && stats.Inbound != 0 {
			// The kernel deletes an entry when the connection is closed, but not
			// when its process exits, as each PostgreSQL backend does with one
			// connection.
			exited, checked := pidExited[cid.PID]
			if !checked {
				_, err := os.Stat(proc.Path(cid.PID))
				exited = errors.Is(err, os.ErrNotExist)
				pidExited[cid.PID] = exited
			}
			if exited {
				stale = append(stale, cid)
			}
		}
		if c != nil {
			if stats.Inbound == 0 {
				c.updateTrafficStats(&TrafficStatsUpdate{
					Pid:           cid.PID,
					FD:            cid.FD,
					BytesSent:     stats.BytesSent,
					BytesReceived: stats.BytesReceived,
					Protocol:      stats.Protocol,
				})
			}
			// A process that keeps one connection open never produces another
			// connect event, so a libssl miss on its first connect would
			// otherwise never be retried.
			if !tlsRechecked[cid.PID] {
				tlsRechecked[cid.PID] = true
				c.attachTlsUprobes(r.tracer, cid.PID, false)
			}
		}
	}
	if err := iter.Err(); err != nil {
		klog.Warningln(err)
	}

	r.tracer.DeleteConnections(stale)

	// Node.js stats
	njsIter := r.tracer.NodejsStatsIterator()
	var pid uint64
	njsStats := ebpftracer.NodejsStats{}
	for njsIter.Next(&pid, &njsStats) {
		r.containerLock.RLock()
		c := r.containersByPid[uint32(pid)]
		r.containerLock.RUnlock()
		if c != nil {
			c.updateNodejsStats(NodejsStatsUpdate{Pid: uint32(pid), Stats: njsStats})
		}
	}
	if err := njsIter.Err(); err != nil {
		klog.Warningln(err)
	}

	// Python stats
	pyIter := r.tracer.PythonStatsIterator()
	pyStats := ebpftracer.PythonStats{}
	for pyIter.Next(&pid, &pyStats) {
		r.containerLock.RLock()
		c := r.containersByPid[uint32(pid)]
		r.containerLock.RUnlock()
		if c != nil {
			c.updatePythonStats(PythonStatsUpdate{Pid: uint32(pid), Stats: pyStats})
		}
	}
	if err := pyIter.Err(); err != nil {
		klog.Warningln(err)
	}

	// Refresh active connection gauges for all containers
	r.containerLock.RLock()
	containers := make([]*Container, 0, len(r.containersById))
	for _, c := range r.containersById {
		containers = append(containers, c)
	}
	r.containerLock.RUnlock()
	for _, c := range containers {
		c.refreshActiveConnections()
	}
}

// evictStaleCounterLabels removes CounterVec entries for destinations that no
// longer have active connections. Runs at gcInterval from the event handler goroutine.
func (r *Registry) evictStaleCounterLabels() {
	r.containerLock.RLock()
	containers := make([]*Container, 0, len(r.containersById))
	for _, c := range r.containersById {
		containers = append(containers, c)
	}
	r.containerLock.RUnlock()

	for _, c := range containers {
		activeKeys, activeFailedDsts := c.activeCounterLabelKeys()
		c.tcpMetrics.EvictStaleLabels(activeKeys, activeFailedDsts)
		c.l7Stats.EvictIdleHTTP(time.Now(), *flags.HTTPPathIdleTTL)
	}
}

func (r *Registry) getDomain(ip netaddr.IP) *common.Domain {
	return r.ip2fqdn.Get(ip)
}

// handleHostDNSRequest processes DNS queries from non-monitored processes
// to populate global ip2fqdn mapping for hostname resolution
func (r *Registry) handleHostDNSRequest(req *l7.RequestData) map[netaddr.IP]*common.Domain {
	status := req.Status.DNS()
	if status == "" {
		return nil
	}

	t, fqdn, ips := l7.ParseDns(req.Payload)
	if t == "" {
		return nil
	}
	fqdn = common.NormalizeFQDN(fqdn, t)

	// Skip AAAA requests with empty results (same logic as Container.onDNSRequest)
	if t == "TypeAAAA" && req.Status == 0 && len(ips) == 0 {
		return nil
	}

	// Create ip2fqdn mapping without container-specific metrics
	ip2fqdn := map[netaddr.IP]*common.Domain{}
	if fqdn != "" {
		d := common.NewDomain(fqdn, ips)
		for _, ip := range ips {
			ip2fqdn[ip] = d
		}
	}
	return ip2fqdn
}

func calcId(cg *cgroup.Cgroup, md *ContainerMetadata) ContainerID {
	switch cg.ContainerType {
	case cgroup.ContainerTypeSystemdService:
		if strings.HasPrefix(cg.ContainerId, "/system.slice/crio-conmon-") {
			return ""
		}
		// Skip systemd services that match the ignore control plane list
		if ignoreControlPlane(cg.ContainerId) {
			return ""
		}
		return ContainerID(cg.ContainerId)
	case cgroup.ContainerTypeTalosRuntime:
		return ContainerID(cg.ContainerId)
	case cgroup.ContainerTypeDocker, cgroup.ContainerTypeContainerd, cgroup.ContainerTypeSandbox, cgroup.ContainerTypeCrio:
	default:
		return ""
	}
	if cg.ContainerId == "" {
		return ""
	}
	if md.labels["io.kubernetes.pod.name"] != "" {
		pod := md.labels["io.kubernetes.pod.name"]
		namespace := md.labels["io.kubernetes.pod.namespace"]
		name := md.labels["io.kubernetes.container.name"]
		if cg.ContainerType == cgroup.ContainerTypeSandbox {
			name = "sandbox"
		}
		if name == "" || name == "POD" { // skip pause containers
			return ""
		}
		if g := cronjobPodName.FindStringSubmatch(pod); len(g) == 3 {
			now := time.Now()
			tsMiniutes, _ := strconv.ParseUint(g[2], 10, 64)
			scheduledAt := time.Unix(int64(tsMiniutes)*60, 0)
			if scheduledAt.After(now.Add(-cronjobPodScheduleWindow)) && scheduledAt.Before(now.Add(cronjobPodScheduleWindow)) {
				return ContainerID(fmt.Sprintf("/k8s-cronjob/%s/%s/%s", namespace, g[1], name))
			}
		}
		return ContainerID(fmt.Sprintf("/k8s/%s/%s/%s", namespace, pod, name))
	}
	if md.labels[ecsLabelTaskArn] != "" {
		return ecsContainerId(md)
	}
	if taskNameParts := strings.SplitN(md.labels["com.docker.swarm.task.name"], ".", 3); len(taskNameParts) == 3 {
		namespace := md.labels["com.docker.stack.namespace"]
		service := md.labels["com.docker.swarm.service.name"]
		if namespace != "" {
			service = strings.TrimPrefix(service, namespace+"_")
		}
		if namespace == "" {
			namespace = "_"
		}
		return ContainerID(fmt.Sprintf("/swarm/%s/%s/%s", namespace, service, taskNameParts[1]))
	}
	if md.env != nil {
		allocId := md.env["NOMAD_ALLOC_ID"]
		group := md.env["NOMAD_GROUP_NAME"]
		job := md.env["NOMAD_JOB_NAME"]
		namespace := md.env["NOMAD_NAMESPACE"]
		task := md.env["NOMAD_TASK_NAME"]
		if allocId != "" && group != "" && job != "" && namespace != "" && task != "" {
			return ContainerID(fmt.Sprintf("/nomad/%s/%s/%s/%s/%s", namespace, job, group, allocId, task))
		}
	}
	if md.name == "" { // should be "pure" dockerd container here
		klog.Warningln("empty dockerd container name for:", cg.ContainerId)
		return ""
	}
	return ContainerID("/docker/" + md.name)
}

func getContainerMetadata(cg *cgroup.Cgroup) (*ContainerMetadata, error) {
	switch cg.ContainerType {
	case cgroup.ContainerTypeSystemdService:
		var err error
		md := &ContainerMetadata{}
		md.systemd, err = getSystemdProperties(cg.Id)
		return md, err
	case cgroup.ContainerTypeDocker, cgroup.ContainerTypeContainerd, cgroup.ContainerTypeSandbox, cgroup.ContainerTypeCrio:
	default:
		return &ContainerMetadata{}, nil
	}
	if cg.ContainerId == "" {
		return &ContainerMetadata{}, nil
	}
	if cg.ContainerType == cgroup.ContainerTypeCrio {
		return CrioInspect(cg.ContainerId)
	}
	var dockerdErr error
	if dockerdClient != nil {
		md, err := DockerdInspect(cg.ContainerId)
		if err == nil {
			if err = ecsEnrichMetadata(md); err != nil {
				return nil, err
			}
			return md, nil
		}
		dockerdErr = err
	}
	var containerdErr error
	if containerdClient != nil {
		md, err := ContainerdInspect(cg.ContainerId)
		if err == nil {
			return md, nil
		}
		containerdErr = err
	}
	return nil, fmt.Errorf("failed to interact with dockerd (%s) or with containerd (%s)", dockerdErr, containerdErr)
}

type TrafficStatsUpdate struct {
	Pid           uint32
	FD            uint64
	BytesSent     uint64
	BytesReceived uint64
	Protocol      uint8
}

type NodejsStatsUpdate struct {
	Pid   uint32
	Stats ebpftracer.NodejsStats
}

type PythonStatsUpdate struct {
	Pid   uint32
	Stats ebpftracer.PythonStats
}
