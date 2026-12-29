package containers

import (
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coroot/coroot-node-agent/cgroup"
	"github.com/coroot/coroot-node-agent/common"
	"github.com/coroot/coroot-node-agent/ebpftracer"
	"github.com/coroot/coroot-node-agent/ebpftracer/l7"
	"github.com/coroot/coroot-node-agent/flags"
	"github.com/coroot/coroot-node-agent/llm"
	"github.com/coroot/coroot-node-agent/logs"
	"github.com/coroot/coroot-node-agent/node"
	"github.com/coroot/coroot-node-agent/pinger"
	"github.com/coroot/coroot-node-agent/proc"
	"github.com/coroot/coroot-node-agent/tracing"
	"github.com/nudgebee/logparser"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/vishvananda/netns"
	"golang.org/x/exp/maps"
	"inet.af/netaddr"
	"k8s.io/klog/v2"
)

var (
	gcInterval                = 5 * time.Minute
	pingTimeout               = 300 * time.Millisecond
	multilineCollectorTimeout = time.Second
	payloadThreshold          = 1024 * 1024
	gpuStatsWindow            = 15 * time.Second
)

const (
	// Max per-connection HTTP/2 parsers per container.
	// Each parser holds HPACK decoders and active request state.
	maxHTTP2ParsersPerContainer = 50

	// Max connectionsByPidFd entries per container.
	//
	// The map is keyed by pid+fd, so the number of entries that can legitimately
	// be live is bounded by the container's open socket fds — hundreds in
	// practice. This is a backstop against runaway growth between gc() runs, not
	// a working limit; hitting it means reclamation is not keeping up.
	maxConnectionsPerContainer = 8192
)

type ContainerID string

type ContainerNetwork struct {
	NetworkID string
}

type ContainerMetadata struct {
	name        string
	labels      map[string]string
	volumes     map[string]string
	logPath     string
	image       string
	logDecoder  logparser.Decoder
	hostListens map[string][]netaddr.IPPort
	networks    map[string]ContainerNetwork
	env         map[string]string
	systemd     SystemdProperties
	ecsService  string
}

type Delays struct {
	cpu  time.Duration
	disk time.Duration
}

// Removed complex HTTP fragment reassembly - using simple 5KB L7 events instead

type LogParser struct {
	parser *logparser.Parser
	stop   func()
}

func (p *LogParser) Stop() {
	if p.stop != nil {
		p.stop()
	}
	p.parser.Stop()
}

type ConnectionKey struct {
	src netaddr.IPPort
	dst netaddr.IPPort
}

type ActiveConnection struct {
	DestinationKey common.DestinationKey
	srcWorkload    common.Workload
	Pid            uint32
	Fd             uint64
	Timestamp      uint64
	Closed         time.Time

	// dst is the address the socket is connected to, before NAT. It tells
	// this connection apart from another socket that had the same fd number.
	dst netaddr.IPPort

	BytesSent     uint64
	BytesReceived uint64
	Protocol      uint8

	http2Parser    *l7.Http2Parser
	postgresParser *l7.PostgresParser
	mysqlParser    *l7.MysqlParser

	parseFailCount   int
	protocolOverride l7.Protocol // non-zero = override eBPF-detected protocol
}

type ListenDetails struct {
	ClosedAt time.Time
	NsIPs    []netaddr.IP
}

type PidFd struct {
	Pid uint32
	Fd  uint64
}

type Container struct {
	id       ContainerID
	appId    string
	cgroup   *cgroup.Cgroup
	metadata *ContainerMetadata

	processes map[uint32]*Process

	createdAt time.Time // when the agent found the container
	startedAt time.Time
	zombieAt  time.Time

	delays      Delays
	delaysByPid map[uint32]Delays

	listens map[netaddr.IPPort]map[uint32]*ListenDetails

	lastConnectionAttempts map[common.HostPort]time.Time
	activeConnections      map[ConnectionKey]*ActiveConnection
	connectionsByPidFd     map[PidFd]*ActiveConnection
	googleHTTP2Parsers     map[PidFd]*l7.Http2Parser // Per-connection HTTP/2 parsers (keyed by pid:fd for correct HPACK state)

	l7Stats      L7Stats
	inboundStats *inboundStats
	tcpMetrics   *TCPMetrics

	// Connections identified as LLM API connections, whose byte stream the
	// kernel copies in full (see llm_capture.go).
	llmCaptures map[PidFd]*llmCapture

	gpuStats map[string]*GpuUsage

	nodejsStats *ebpftracer.NodejsStats
	pythonStats *ebpftracer.PythonStats
	// tlsDrops counts TLS plaintext the kernel could not attribute to a
	// socket for this container's processes, by reason. Guarded by lock.
	tlsDrops map[string]float64

	mounts     map[string]proc.MountInfo
	seenMounts map[uint64]struct{}

	logParsers map[string]*LogParser
	logSamples sync.Map // map[string]string — hash -> truncated sample (write-once)

	tracer *tracing.Tracer

	registry *Registry

	lock sync.RWMutex

	done        chan struct{}
	ip_resolver IPResolver
	srcWorkload common.Workload
	constLabels []string // [container_id, app_id, machine_id, system_uuid, az, region]

	// collectMu serializes Collect. Several gathers can run at once (more
	// than one scraper, or a scrape and the remote writer), and Collect
	// updates per-container state such as the delay accounting.
	collectMu sync.Mutex
}

func NewContainer(id ContainerID, cg *cgroup.Cgroup, md *ContainerMetadata, pid uint32, registry *Registry) (*Container, error) {
	netNs, err := proc.GetNetNs(pid)
	if err != nil {
		return nil, err
	}
	defer netNs.Close()

	// Resolve workload based on container type
	var src_workload common.Workload
	idStr := string(id)
	split := strings.Split(idStr, "/")

	if strings.HasPrefix(idStr, "/k8s/") || strings.HasPrefix(idStr, "/k8s-cronjob/") {
		// Kubernetes container: /k8s/namespace/pod/container or /k8s-cronjob/namespace/job/container
		if len(split) < 4 {
			klog.Errorf("unexpected k8s container id %s", id)
			return nil, errors.New("unexpected container id")
		}
		namespace := split[2]
		podName := split[3]
		src_workload = registry.ip_resolver.ResolvePodOwner(podName, namespace)
		klog.Infof("Pod %s/%s is owned by %s/%s/%s", namespace, podName, src_workload.Name, src_workload.Namespace, src_workload.Kind)
	} else {
		// Non-k8s containers (docker, systemd, swarm, nomad): use container name as workload
		name := ""
		if strings.HasPrefix(idStr, "/swarm/") && len(split) >= 4 {
			// /swarm/namespace/service/slot: the slot number is not a name
			name = split[3]
		} else if strings.HasPrefix(idStr, "/ecs/") && len(split) >= 6 {
			// /ecs/cluster/service/task/container
			name = split[3]
		} else if len(split) > 0 {
			name = split[len(split)-1]
		}
		src_workload = common.Workload{Name: name, Kind: "container"}
		klog.V(2).Infof("Non-k8s container %s using workload name: %s", id, name)
	}

	cid := string(id)
	appId := common.ContainerIdToOtelServiceName(cid)
	if appId == cid {
		appId = ""
	}

	// Build const labels for direct embedding in metrics (avoids WrapRegistererWith overhead)
	nl := registry.nodeConstLabels
	nodeValues := nl.Values()
	constLabels := make([]string, 0, 2+len(nodeValues))
	constLabels = append(constLabels, cid, appId)
	constLabels = append(constLabels, nodeValues...)

	promConstLabels := prometheus.Labels{
		"container_id": cid,
		"app_id":       appId,
		"machine_id":   nl.MachineID,
		"system_uuid":  nl.SystemUUID,
		"az":           nl.AZ,
		"region":       nl.Region,
	}

	c := &Container{
		id:       id,
		appId:    appId,
		cgroup:   cg,
		metadata: md,

		createdAt: time.Now(),

		processes: map[uint32]*Process{},

		delaysByPid: map[uint32]Delays{},

		listens: map[netaddr.IPPort]map[uint32]*ListenDetails{},

		lastConnectionAttempts: map[common.HostPort]time.Time{},
		activeConnections:      map[ConnectionKey]*ActiveConnection{},
		connectionsByPidFd:     map[PidFd]*ActiveConnection{},
		l7Stats:                NewL7Stats(promConstLabels),
		inboundStats:           newInboundStats(promConstLabels),
		tcpMetrics:             NewTCPMetrics(promConstLabels),

		gpuStats: map[string]*GpuUsage{},

		mounts:     map[string]proc.MountInfo{},
		seenMounts: map[uint64]struct{}{},

		logParsers: map[string]*LogParser{},

		tracer: tracing.GetContainerTracer(string(id)),

		done:        make(chan struct{}),
		ip_resolver: registry.ip_resolver,
		registry:    registry,
		srcWorkload: src_workload,
		constLabels: constLabels,
	}

	c.llmCaptures = map[PidFd]*llmCapture{}

	c.runLogParser("")

	go func() {
		ticker := time.NewTicker(gcInterval)
		defer ticker.Stop()
		for {
			select {
			case <-c.done:
				return
			case t := <-ticker.C:
				c.gc(t)
			}
		}
	}()

	return c, nil
}

func (c *Container) Close() {
	for _, p := range c.logParsers {
		p.Stop()
	}
	c.closeAllLLMCaptures()
	close(c.done)
}

func (c *Container) Dead(now time.Time) bool {
	return !c.zombieAt.IsZero() && now.Sub(c.zombieAt) > gcInterval
}

func (c *Container) Describe(ch chan<- *prometheus.Desc) {
	// Unchecked collector: each container emits varying metrics over its lifecycle
	// (different L7 protocols, connections, etc.), and we manage label uniqueness
	// via constLabels embedded directly in each metric.
	// Sending no descriptors lets prometheus handle registration/unregistration by pointer.
}

func (c *Container) Collect(ch chan<- prometheus.Metric) {
	// Every gather gets the container's full metric set; concurrent gathers
	// wait their turn. Answering a gather that arrives soon after another
	// with nothing makes that scraper mark every series of the container
	// stale, which breaks rate() and increase() over the gap.
	c.collectMu.Lock()
	defer c.collectMu.Unlock()
	collectStart := time.Now()

	if taskstatsClient != nil {
		// Processes whose exit event was missed: without this they keep
		// the container out of zombie state and its age wrong.
		for pid, p := range c.updateDelays() {
			c.onProcessExitIf(pid, p)
		}
	}

	if minAge := *flags.MinContainerAge; minAge > 0 && c.youngerThan(minAge) {
		return
	}

	if c.metadata.image != "" || !c.metadata.systemd.IsEmpty() {
		ch <- c.gauge(metrics.ContainerInfo, 1, c.metadata.image, c.metadata.systemd.TriggeredBy, c.metadata.systemd.Type)
	}

	// --- Cgroup/procfs metrics (no c.lock needed) ---

	if cpu := c.cgroup.CpuStat(); cpu != nil {
		if cpu.LimitCores > 0 {
			ch <- c.gauge(metrics.CPULimit, cpu.LimitCores)
		}
		ch <- c.counter(metrics.CPUUsage, cpu.UsageSeconds)
		ch <- c.counter(metrics.ThrottledTime, cpu.ThrottledTimeSeconds)
	}

	if taskstatsClient != nil {
		ch <- c.counter(metrics.CPUDelay, float64(c.delays.cpu)/float64(time.Second))
		ch <- c.counter(metrics.DiskDelay, float64(c.delays.disk)/float64(time.Second))
	}

	if s := c.cgroup.MemoryStat(); s != nil {
		ch <- c.gauge(metrics.MemoryRss, float64(s.RSS))
		ch <- c.gauge(metrics.MemoryCache, float64(s.Cache))
		ch <- c.gauge(metrics.MemoryWorkingSet, float64(s.WorkingSet))
		if s.Limit > 0 {
			ch <- c.gauge(metrics.MemoryLimit, float64(s.Limit))
		}
	}

	if psi := c.cgroup.PSI(); psi != nil {
		ch <- c.counter(metrics.PsiCPU, psi.CPUSecondsSome, "some")
		ch <- c.counter(metrics.PsiCPU, psi.CPUSecondsFull, "full")
		ch <- c.counter(metrics.PsiMemory, psi.MemorySecondsSome, "some")
		ch <- c.counter(metrics.PsiMemory, psi.MemorySecondsFull, "full")
		ch <- c.counter(metrics.PsiIO, psi.IOSecondsSome, "some")
		ch <- c.counter(metrics.PsiIO, psi.IOSecondsFull, "full")
	}

	if disks, err := node.GetDisks(); err == nil {
		ioStat := c.cgroup.IOStat()
		seenVolumes := map[string]struct{}{}
		for majorMinor, mounts := range c.getMounts() {
			var device string
			if dev := disks.GetParentBlockDevice(majorMinor); dev != nil {
				device = dev.Name
			}
			for mountPoint, fsStat := range mounts {
				if _, ok := seenVolumes[mountPoint+":"+device]; ok {
					continue
				}
				seenVolumes[mountPoint+":"+device] = struct{}{}
				dls := []string{mountPoint, device, c.metadata.volumes[mountPoint]}
				ch <- c.gauge(metrics.DiskSize, float64(fsStat.CapacityBytes), dls...)
				ch <- c.gauge(metrics.DiskUsed, float64(fsStat.UsedBytes), dls...)
				ch <- c.gauge(metrics.DiskReserved, float64(fsStat.ReservedBytes), dls...)
				if ioStat != nil {
					if io, ok := ioStat[majorMinor]; ok {
						ch <- c.counter(metrics.DiskReadOps, float64(io.ReadOps), dls...)
						ch <- c.counter(metrics.DiskReadBytes, float64(io.ReadBytes), dls...)
						ch <- c.counter(metrics.DiskWriteOps, float64(io.WriteOps), dls...)
						ch <- c.counter(metrics.DiskWriteBytes, float64(io.WrittenBytes), dls...)
					}
				}
			}
		}
	}

	// --- Listens: brief snapshot under c.lock ---
	c.lock.RLock()
	listens := c.getListens()
	proxiedListens := c.getProxiedListens()
	c.lock.RUnlock()

	for addr, open := range listens {
		ch <- c.gauge(metrics.NetListenInfo, float64(open), addr.String(), "")
	}
	for proxy, addrs := range proxiedListens {
		for addr := range addrs {
			ch <- c.gauge(metrics.NetListenInfo, 1, addr.String(), proxy)
		}
	}

	// --- TCP/connection metrics: push-model, no c.lock ---
	c.tcpMetrics.collect(ch)

	// --- Log metrics: use sync.Map for samples, brief c.lock for logParsers snapshot ---
	c.lock.RLock()
	logParsersCopy := make(map[string]*LogParser, len(c.logParsers))
	for k, v := range c.logParsers {
		logParsersCopy[k] = v
	}
	c.lock.RUnlock()

	for source, p := range logParsersCopy {
		for _, ctr := range p.parser.GetCounters() {
			if ctr.Level == logparser.LevelCritical || ctr.Level == logparser.LevelError {
				sample, _ := c.logSamples.LoadOrStore(ctr.Hash, common.TruncateUtf8(ctr.Sample, *flags.MaxLabelLength))
				ch <- c.counter(metrics.LogMessages, float64(ctr.Messages), source, ctr.Level.String(), ctr.Hash, sampleString(sample))
			}
		}
		for _, sc := range p.parser.GetSensitiveCounters() {
			ch <- c.counter(metrics.SensitiveLogMessages, float64(sc.Messages), source, sc.Pattern, common.TruncateUtf8(sc.Sample, *flags.MaxLabelLength), sc.Regex, sc.Name, sc.Hash)
		}
	}

	// --- Process-level metrics: brief snapshot under c.lock ---
	appTypes := map[string]struct{}{}
	seenJvms := map[string]bool{}
	seenDotNetApps := map[string]bool{}

	c.lock.RLock()
	processesCopy := make(map[uint32]*Process, len(c.processes))
	for pid, p := range c.processes {
		processesCopy[pid] = p
	}
	c.lock.RUnlock()

	pids := maps.Keys(processesCopy)
	sort.Slice(pids, func(i, j int) bool {
		return pids[i] < pids[j]
	})

	for _, pid := range pids {
		process := processesCopy[pid]
		cmdline := proc.GetCmdline(pid)
		if len(cmdline) == 0 {
			continue
		}
		if appType := guessApplicationTypeByCmdline(cmdline); appType != "" {
			appTypes[appType] = struct{}{}
		} else {
			if exe, err := os.Readlink(proc.Path(pid, "exe")); err == nil {
				if appType = guessApplicationTypeByExe(exe); appType != "" {
					appTypes[appType] = struct{}{}
				}
			}
		}
		if process.golang() {
			appTypes["golang"] = struct{}{}
		}
		dotNetMonitor := process.dotNet()
		switch {
		case proc.IsJvm(cmdline):
			jvm, jMetrics := c.jvmMetrics(pid)
			if len(jMetrics) > 0 && !seenJvms[jvm] {
				seenJvms[jvm] = true
				for _, m := range jMetrics {
					ch <- m
				}
			}
		case dotNetMonitor != nil:
			appTypes["dotnet"] = struct{}{}
			appName := dotNetMonitor.AppName()
			if !seenDotNetApps[appName] {
				seenDotNetApps[appName] = true
				dotNetMonitor.Collect(ch)
			}
		}

		for _, usage := range c.gpuStats {
			usage.Reset()
		}
		if usage := process.getGPUUsage(); usage != nil {
			for uuid, u := range usage {
				tu := c.gpuStats[uuid]
				if tu == nil {
					tu = &GpuUsage{}
					c.gpuStats[uuid] = tu
				}
				tu.GPU += u.GPU
				tu.Memory += u.Memory
			}
		}
	}
	for uuid, usage := range c.gpuStats {
		ch <- c.gauge(metrics.GpuUsagePercent, usage.GPU, uuid)
		ch <- c.gauge(metrics.GpuMemoryUsagePercent, usage.Memory, uuid)
	}

	for appType := range appTypes {
		ch <- c.gauge(metrics.ApplicationType, 1, appType)
	}
	// Written under c.lock by updatePythonStats/updateNodejsStats on the
	// registry's event loop; read under it here.
	c.lock.RLock()
	pythonStats, nodejsStats := c.pythonStats, c.nodejsStats
	tlsDrops := make(map[string]float64, len(c.tlsDrops))
	for reason, n := range c.tlsDrops {
		tlsDrops[reason] = n
	}
	var pythonLockWait, nodejsBlocked float64
	if pythonStats != nil {
		pythonLockWait = pythonStats.ThreadLockWaitTime.Seconds()
	}
	if nodejsStats != nil {
		nodejsBlocked = nodejsStats.EventLoopBlockedTime.Seconds()
	}
	c.lock.RUnlock()
	if pythonStats != nil {
		ch <- c.counter(metrics.PythonThreadLockWaitTime, pythonLockWait)
	}
	if nodejsStats != nil {
		ch <- c.counter(metrics.NodejsEventLoopBlockedTime, nodejsBlocked)
	}
	for reason, n := range tlsDrops {
		ch <- c.counter(metrics.TLSPlaintextDropped, n, reason)
	}

	// --- L7 metrics: push-model, own lock ---
	c.l7Stats.collect(ch)
	c.collectInbound(ch)

	if !*flags.DisablePinger {
		for ip, rtt := range c.ping() {
			destination_workload := c.ip_resolver.ResolveIP(ip.String())
			destIP := common.DestinationIPLabelValue(ip, destination_workload)
			ch <- c.gauge(metrics.NetLatency, rtt, destIP, destination_workload.Name, destination_workload.Namespace, destination_workload.Kind)
		}
	}

	totalTime := time.Since(collectStart)
	if totalTime > 2*time.Second {
		klog.Errorf("COLLECT_SLOW: Container %s total Collect() took %v", c.id, totalTime)
	} else if totalTime > 1*time.Second {
		klog.Warningf("COLLECT_SLOW: Container %s total Collect() took %v", c.id, totalTime)
	}
}

func (c *Container) onProcessStart(pid uint32) *Process {
	c.lock.Lock()
	defer c.lock.Unlock()
	startedAt := proc.GetStartTime(pid)
	if startedAt.IsZero() {
		return nil
	}
	if p := c.processes[pid]; p != nil {
		// Already registered for this same process: a connection can be
		// handled before the process start event (see attachTlsUprobes).
		// Replacing it would drop its uprobes without closing them.
		if p.StartedAt.Equal(startedAt) {
			return p
		}
		// The pid was reused: the previous process exited unnoticed.
		c.closeProcess(pid, p)
	}
	c.zombieAt = time.Time{}
	p := NewProcess(pid, startedAt, c.registry.tracer)

	if p == nil {
		return nil
	}
	c.processes[pid] = p

	if c.startedAt.IsZero() {
		c.startedAt = startedAt
	} else {
		min := startedAt
		for _, p := range c.processes {
			if p.StartedAt.Before(min) {
				min = p.StartedAt
			}
		}
		if min.After(c.startedAt) {
			c.tcpMetrics.ObserveRestart()
			c.startedAt = min
		}
	}
	return p
}

func (c *Container) onProcessExitLocked(pid uint32, oomKill bool) {
	if p := c.processes[pid]; p != nil {
		c.closeProcess(pid, p)
	}
	delete(c.processes, pid)
	if len(c.processes) == 0 {
		c.zombieAt = time.Now()
	}
	delete(c.delaysByPid, pid)
	if oomKill {
		c.tcpMetrics.ObserveOOMKill()
	}
}

// dropStaleHTTP2Parser removes the HTTP/2 parser an earlier connection left on
// pid+fd. Parsers are keyed by pid+fd alone, so a recycled fd would otherwise
// hand the new connection the old one's HPACK dynamic table, and its headers
// would fail to decode or decode wrong. A parser already tagged with this
// connection's timestamp is its own, created by an L7 event that arrived
// before the open event, and is kept.
//
// A parser without a timestamp is dropped too. It was created by events from
// a socket the kernel was not tracking, such as a connection that predates
// the agent. The connection opening now is tracked, and the kernel stamps
// every event of a tracked connection with its timestamp, so such a parser
// cannot be this connection's.
func (c *Container) dropStaleHTTP2Parser(k PidFd, timestamp uint64) {
	if p := c.googleHTTP2Parsers[k]; p != nil && p.ConnTimestamp != timestamp {
		delete(c.googleHTTP2Parsers, k)
	}
}

// closeProcess releases everything held for a process that is gone. The
// caller holds c.lock.
func (c *Container) closeProcess(pid uint32, p *Process) {
	p.Close()
	if p.golang() {
		c.registry.tracer.ReleaseGoTLSOffsets(pid)
	}
	if p.tlsAttached {
		// The last chance to attribute its losses: the periodic read comes
		// too late for a short-lived process.
		if d := c.registry.tracer.TLSPlaintextDroppedForPid(pid); len(d) > 0 {
			c.recordTLSDropsLocked(pid, p, d)
		}
	}
}

func (c *Container) onProcessExit(pid uint32, oomKill bool) {
	c.lock.Lock()
	defer c.lock.Unlock()
	c.onProcessExitLocked(pid, oomKill)
}

// onProcessExitIf handles the exit of pid only if it is still registered as
// p: between finding p gone and getting here, the pid may have been reused
// by a new process that must not be untracked.
func (c *Container) onProcessExitIf(pid uint32, p *Process) {
	c.lock.Lock()
	defer c.lock.Unlock()
	if c.processes[pid] == p {
		c.onProcessExitLocked(pid, false)
	}
}

func (c *Container) onFileOpen(pid uint32, fd uint64, mnt uint64, log bool) {
	if mnt > 0 && !log {
		c.lock.Lock()
		_, ok := c.seenMounts[mnt]
		c.lock.Unlock()
		if ok {
			return
		}
	}
	info := proc.GetFdInfo(pid, fd)
	mntId, logPath := resolveFd(info)
	func() {
		if mntId == "" {
			return
		}
		c.lock.Lock()
		if mnt > 0 {
			c.seenMounts[mnt] = struct{}{}
		}
		_, ok := c.mounts[mntId]
		c.lock.Unlock()
		if ok {
			return
		}
		byMountId := proc.GetMountInfo(pid)
		if byMountId == nil {
			return
		}
		if mi, ok := byMountId[mntId]; ok {
			c.lock.Lock()
			c.mounts[mntId] = mi
			c.lock.Unlock()
		}
	}()
	if *flags.EnableDynamicLogTailing {
		var logPaths []string
		switch {
		case logPath != "":
			logPaths = []string{logPath}
		case log && (info == nil || !strings.HasPrefix(info.Dest, "/var/log/")):
			// The kernel saw a /var/log/ file opened, but the fd now points
			// elsewhere (freopen): find the log files the process holds.
			if c.logFilesScanDue(pid) {
				logPaths = findLogFiles(pid)
			}
		}
		for _, logPath := range logPaths {
			c.lock.Lock()
			c.runLogParser(logPath)
			c.lock.Unlock()
		}
	}
}

func (c *Container) onListenOpen(pid uint32, addr netaddr.IPPort, safe bool) {
	klog.Infof("TCP listen open pid=%d id=%s addr=%s", pid, c.id, addr)
	if common.PortFilter.ShouldBeSkipped(addr.Port()) {
		return
	}
	if !safe {
		c.lock.Lock()
		defer c.lock.Unlock()
	}
	if _, ok := c.listens[addr]; !ok {
		c.listens[addr] = map[uint32]*ListenDetails{}
	}
	details := &ListenDetails{}
	c.listens[addr][pid] = details

	if addr.IP().IsUnspecified() {
		ns, err := proc.GetNetNs(pid)
		if err != nil {
			if !common.IsNotExist(err) {
				klog.Warningln(err)
			}
			return
		}
		defer ns.Close()
		ips, err := proc.GetNsIps(ns)
		if err != nil {
			klog.Warningln(err)
			return
		}
		klog.Infof("got IPs %s for %s", ips, ns.UniqueId())
		details.NsIPs = ips
	}
}

func (c *Container) onListenClose(pid uint32, addr netaddr.IPPort) {
	klog.Infof("TCP listen close pid=%d id=%s addr=%s", pid, c.id, addr)
	c.lock.Lock()
	defer c.lock.Unlock()
	if _, byAddr := c.listens[addr]; byAddr {
		if _, byPid := c.listens[addr][pid]; byPid {
			if details := c.listens[addr][pid]; details != nil {
				details.ClosedAt = time.Now()
			}
		}
	}
}

func ignoreControlPlane(name string) bool {
	keywords := strings.Split(*flags.IgnoreControlPlane, ",")
	if len(keywords) == 0 {
		return false
	}
	for _, keyword := range keywords {
		if strings.Contains(strings.ToLower(name), keyword) {
			return true
		}
	}
	return false
}

// connectionKey applies the filters a connection must pass to be tracked and
// builds its destination key. actualDst is the post-NAT destination if known,
// zero otherwise. ok is false if the connection is not to be tracked. Both
// ways a connection is created — its open event (onConnectionOpen) and the
// socket tuple of an L7 event that arrived first (createConnectionFromSocketInfo)
// — go through here, so they track the same connections with the same labels.
func (c *Container) connectionKey(p *Process, src, dst, actualDst netaddr.IPPort) (key common.DestinationKey, srcWorkload, dstWorkload common.Workload, ok bool) {
	if common.PortFilter.ShouldBeSkipped(dst.Port()) {
		return
	}
	hostNs := p != nil && p.isHostNs()
	if dst.IP().IsLoopback() && !hostNs {
		return
	}
	if actualDst.Port() == 0 {
		if a := lookupCiliumConntrackTable(src, dst); a != nil {
			actualDst = *a
		} else {
			actualDst = dst
		}
	}

	srcWorkload = c.ip_resolver.ResolveSource(src.IP().String(), c.srcWorkload)
	if ignoreControlPlane(srcWorkload.Name) {
		return
	}
	dstWorkload = c.ip_resolver.ResolveIP(dst.IP().String())
	if ignoreControlPlane(dstWorkload.Name) {
		return
	}
	actualDstWorkload := c.ip_resolver.ResolveActualIP(actualDst.IP().String())
	if actualDst.IP().IsLoopback() && !hostNs {
		return
	}
	if common.ConnectionFilter.ShouldBeSkipped(dst.IP(), actualDst.IP()) {
		return
	}
	key = common.NewDestinationKey(dst, actualDst, c.registry.getDomain(dst.IP()), dstWorkload, actualDstWorkload)
	return key, srcWorkload, dstWorkload, true
}

func (c *Container) onConnectionOpen(pid uint32, fd uint64, src, dst, actualDst netaddr.IPPort, timestamp uint64, failed bool, duration time.Duration) {
	if common.PortFilter.ShouldBeSkipped(dst.Port()) {
		return
	}
	c.lock.RLock()
	p := c.processes[pid]
	c.lock.RUnlock()
	if p == nil {
		return
	}
	key, srcWorkload, dstWorkload, ok := c.connectionKey(p, src, dst, actualDst)
	if !ok {
		return
	}

	if !failed && c.connectionTracked(pid, fd, src, dst, timestamp) {
		return // reported before, see ebpftracer.Tracer.Scan
	}

	if failed {
		c.tcpMetrics.ObserveConnectionFailed(key.Destination(), dstWorkload)
	} else {
		c.tcpMetrics.ObserveConnectionOpen(key, srcWorkload, duration.Seconds())
	}

	c.lock.Lock()
	defer c.lock.Unlock()

	if !failed {
		connection := &ActiveConnection{
			DestinationKey: key,
			Pid:            pid,
			Fd:             fd,
			Timestamp:      timestamp,
			srcWorkload:    srcWorkload,
			dst:            dst,
		}
		c.activeConnections[ConnectionKey{src: src, dst: dst}] = connection
		k := PidFd{Pid: pid, Fd: fd}
		prev := c.connectionsByPidFd[k]
		if prev != nil {
			prev.Closed = time.Now()
		}
		c.connectionsByPidFd[k] = connection
		c.dropStaleHTTP2Parser(k, timestamp)
	}
	c.lastConnectionAttempts[key.Destination()] = time.Now()
}

func (c *Container) connectionTracked(pid uint32, fd uint64, src, dst netaddr.IPPort, timestamp uint64) bool {
	c.lock.RLock()
	defer c.lock.RUnlock()
	conn := c.activeConnections[ConnectionKey{src: src, dst: dst}]
	return conn != nil && conn.Pid == pid && conn.Fd == fd && conn.Timestamp == timestamp
}

// createConnectionFromSocketInfo creates an ActiveConnection from socket info extracted in eBPF
// This is used when TCP connection tracking fails (common for Go TLS due to goroutine thread switching)
// but we have socket tuple info extracted directly from the fd
func (c *Container) createConnectionFromSocketInfo(pid uint32, fd uint64, timestamp uint64, socketInfo *ebpftracer.SocketInfo) (conn *ActiveConnection, filtered bool) {
	connection, filtered := c.connectionFromSocketInfo(pid, fd, timestamp, socketInfo)
	if connection == nil {
		return nil, filtered
	}

	// Store in connectionsByPidFd for future L7 events on same connection
	k := PidFd{Pid: pid, Fd: fd}
	if !c.canTrackConnection(k) {
		ConnectionCapDropsTotal.Inc()
		return nil, false
	}
	c.connectionsByPidFd[k] = connection

	klog.V(3).Infof("L7_CONN_CREATED_FROM_SOCKET: pid=%d fd=%d dst=%s actual_dst=%s",
		pid, fd, connection.dst, connection.DestinationKey.ActualDestinationIfKnown())

	return connection, false
}

// connectionFromSocketInfo builds the connection an L7 event's socket tuple
// describes, without tracking it. filtered is true for a connection the agent
// does not track.
func (c *Container) connectionFromSocketInfo(pid uint32, fd uint64, timestamp uint64, socketInfo *ebpftracer.SocketInfo) (conn *ActiveConnection, filtered bool) {
	if socketInfo == nil || !socketInfo.Valid {
		return nil, false
	}
	// connectionKey applies the same filter below; checking it first skips
	// the parsing and the kernel map lookup for the commonest case. A TLS
	// server's accepted sockets have a client's ephemeral port as their
	// destination, are never tracked, and come through here on every event.
	if common.PortFilter.ShouldBeSkipped(socketInfo.DstPort) {
		return nil, true
	}

	dst, ok := socketDestination(socketInfo)
	if !ok {
		klog.V(2).Infof("connectionFromSocketInfo: failed to parse dst IP %s", socketInfo.DstIP)
		return nil, false
	}

	// Parse source IP
	srcIP, err := netaddr.ParseIP(socketInfo.SrcIP)
	if err != nil {
		klog.V(2).Infof("connectionFromSocketInfo: failed to parse src IP %s: %v", socketInfo.SrcIP, err)
		return nil, false
	}
	src := netaddr.IPPortFrom(srcIP, socketInfo.SrcPort)

	// The socket holds the address the application connected to, before any
	// NAT: a service's ClusterIP, not the pod behind it. The kernel records the
	// translation per local address from conntrack, as the open event's
	// actual destination does. It holds TCP connections only and is keyed by
	// local address alone, so for any other socket it can only hold an
	// earlier TCP connection's, from whatever socket last had the same local
	// port: DNS queries were labelled with that connection's server. The
	// socket's type decides, not the path the event took here, since a UDP
	// socket reaches this through more than one.
	var actualDst netaddr.IPPort
	if socketInfo.Type == ebpftracer.SockStream {
		actualDst, _ = c.registry.actualDestination(src)
	}
	// Same filters and labels as a connection seen opening: without them,
	// traffic to ignored destinations was tracked through this path alone.
	key, srcWorkload, _, ok := c.connectionKey(c.processes[pid], src, dst, actualDst)
	if !ok {
		return nil, true
	}

	return &ActiveConnection{
		DestinationKey: key,
		Pid:            pid,
		Fd:             fd,
		// The kernel's timestamp for this connection, from the event. Without
		// it every later event on the connection failed the timestamp check
		// in onL7RequestWithResult and was dropped.
		Timestamp:   timestamp,
		srcWorkload: srcWorkload,
		dst:         dst,
	}, false
}

// socketDestination returns the destination of an L7 event's socket tuple.
func socketDestination(si *ebpftracer.SocketInfo) (netaddr.IPPort, bool) {
	if si == nil || !si.Valid {
		return netaddr.IPPort{}, false
	}
	ip, err := netaddr.ParseIP(si.DstIP)
	if err != nil {
		return netaddr.IPPort{}, false
	}
	return netaddr.IPPortFrom(ip, si.DstPort), true
}

// isSocket reports whether conn is the socket an L7 event's tuple, read from
// the fd as the event happened, describes. The kernel reuses an fd number as
// soon as its socket is closed, so the entry tracked for a pid and fd can be
// an earlier socket's: L7 events are handled as they come, connection events
// later. It is true when there is nothing to compare, with no tuple or with
// a connection whose address is unknown.
func (conn *ActiveConnection) isSocket(si *ebpftracer.SocketInfo) bool {
	if si == nil || !si.Valid || conn.dst.IP().IsZero() {
		return true
	}
	// The port is enough to tell most reuses apart without parsing the IP.
	if si.DstPort != conn.dst.Port() {
		return false
	}
	dst, ok := socketDestination(si)
	if !ok {
		return true
	}
	return dst.IP().Unmap() == conn.dst.IP().Unmap()
}

// canTrackConnection reports whether pid+fd k may be added to
// connectionsByPidFd. It is a backstop against runaway growth if gc() cannot
// keep up, not a working limit: legitimate entries are bounded by the
// container's open socket fds. Replacing a key already present is always
// allowed, since that frees the previous entry rather than growing the map.
//
// Caller must hold c.lock.
func (c *Container) canTrackConnection(k PidFd) bool {
	if _, exists := c.connectionsByPidFd[k]; exists {
		return true
	}
	return len(c.connectionsByPidFd) < maxConnectionsPerContainer
}

// reclaimStaleConnections frees connectionsByPidFd entries that the
// activeConnections sweep in gc() cannot reach.
//
// That sweep only visits connections registered in activeConnections, but
// createConnectionFromSocketInfo — the fallback used when TCP connection
// tracking misses, which is routine for Go TLS — registers a connection in
// connectionsByPidFd and never in activeConnections. onConnectionClose only
// stamps Closed, it does not delete. Those entries were therefore unreachable by
// every reclamation path and survived until the container died, and because the
// parser sweep treats "present in connectionsByPidFd" as "connection still
// alive", they pinned their HTTP/2 parsers alive too.
//
// Measured across three clusters before this fix: up to 498k live entries
// against 666 open socket fds on the node (~750x), 260MB of a 340MB heap.
//
// Caller must hold c.lock.
func (c *Container) reclaimStaleConnections(now time.Time) {
	for pidFd, conn := range c.connectionsByPidFd {
		if _, alive := c.processes[pidFd.Pid]; !alive {
			delete(c.connectionsByPidFd, pidFd)
			ConnectionsReclaimedTotal.WithLabelValues("dead_pid").Inc()
			continue
		}
		if conn != nil && !conn.Closed.IsZero() && now.Sub(conn.Closed) > gcInterval {
			delete(c.connectionsByPidFd, pidFd)
			ConnectionsReclaimedTotal.WithLabelValues("closed").Inc()
		}
	}
}

func (c *Container) onConnectionClose(e ebpftracer.Event) {
	c.lock.Lock()
	c.closeLLMCapture(e.Pid, e.Fd, e.Timestamp)
	c.inboundStats.closeConnection(PidFd{Pid: e.Pid, Fd: e.Fd}, e.Timestamp)
	conn := c.connectionsByPidFd[PidFd{Pid: e.Pid, Fd: e.Fd}]
	if conn == nil {
		c.lock.Unlock()
		return
	}
	if conn.Timestamp != 0 && conn.Timestamp != e.Timestamp {
		c.lock.Unlock()
		return
	}
	if conn.Closed.IsZero() {
		if e.TrafficStats != nil {
			c.updateConnectionTrafficStats(conn, e.TrafficStats.BytesSent, e.TrafficStats.BytesReceived)
		}
		conn.Closed = time.Now()
	}
	c.lock.Unlock()
}

func (c *Container) updateTrafficStats(u *TrafficStatsUpdate) {
	if u == nil {
		return
	}
	c.lock.Lock()
	defer c.lock.Unlock()
	conn := c.connectionsByPidFd[PidFd{Pid: u.Pid, Fd: u.FD}]
	if conn != nil {
		conn.Protocol = u.Protocol
	}
	c.updateConnectionTrafficStats(conn, u.BytesSent, u.BytesReceived)
}

func (c *Container) updateConnectionTrafficStats(ac *ActiveConnection, sent, received uint64) {
	if ac == nil {
		return
	}
	c.migrateConnectionKeyIfNeeded(ac)
	var sentDelta, recvDelta uint64
	if sent > ac.BytesSent {
		sentDelta = sent - ac.BytesSent
	}
	if received > ac.BytesReceived {
		recvDelta = received - ac.BytesReceived
	}
	ac.BytesSent = sent
	ac.BytesReceived = received
	if sentDelta > 0 || recvDelta > 0 {
		c.tcpMetrics.ObserveTraffic(ac.DestinationKey, ac.srcWorkload, sentDelta, recvDelta)
	}
}

// L7RequestResult indicates the result of processing an L7 request
type L7RequestResult int

const (
	L7RequestProcessed         L7RequestResult = iota // Event was processed successfully
	L7RequestConnNotFound                             // Connection not found - should retry
	L7RequestTimestampMismatch                        // Timestamp mismatch - don't retry
)

func (c *Container) onL7Request(pid uint32, fd uint64, timestamp uint64, r *l7.RequestData) map[netaddr.IP]*common.Domain {
	ip2fqdn, _ := c.onL7RequestWithResult(pid, fd, timestamp, r, nil)
	return ip2fqdn
}

// payloadSizeBucket groups a delivered payload length. The boundaries are the
// ones that matter to the frame parser: 0 and <9 produce no frame at all, and
// 9-16 is a bare frame header with little or no payload attached — the shape a
// reader doing io.ReadFull(header[:9]) then a separate payload read produces.
func payloadSizeBucket(n int) string {
	switch {
	case n == 0:
		return "0"
	case n < 9:
		return "1-8"
	case n < 17:
		return "9-16"
	case n < 257:
		return "17-256"
	case n < 4096:
		return "257-4095"
	}
	return "4096+"
}

// frameDirection labels an HTTP/2 event by which side's frames it carries.
// Other protocols report "-" rather than inventing a direction for them.
func frameDirection(m l7.Method) string {
	switch m {
	case l7.MethodHttp2ClientFrames:
		return "client"
	case l7.MethodHttp2ServerFrames:
		return "server"
	}
	return "-"
}

// protocolLabel renders a protocol for use as a metric label. Protocol.String()
// falls back to "UNKNOWN:<n>" for unrecognised values, which would be unbounded
// cardinality on a label, so those collapse to a single bucket.
func protocolLabel(p l7.Protocol) string {
	s := p.String()
	if strings.HasPrefix(s, "UNKNOWN:") {
		return "unknown"
	}
	return s
}

// enrichDestinationKey checks if the DestinationKey has an IP-based workload name
// and attempts to resolve it to an FQDN using the DNS cache. Returns the original
// key if no resolution is needed or available.
func (c *Container) enrichDestinationKey(key common.DestinationKey) common.DestinationKey {
	ip := key.ActualDestinationIfKnown().IP()
	if !common.IsIpExternal(ip) {
		return key
	}
	if needsFQDN(key.GetDestinationWorkload().Name) {
		if domain := c.registry.getDomain(ip); domain != nil {
			return key.WithResolvedDomain(domain.FQDN)
		}
	}
	return key
}

// migrateConnectionKeyToFQDN updates conn.DestinationKey from IP to the given FQDN.
// Must be called under c.lock.
func (c *Container) migrateConnectionKeyToFQDN(conn *ActiveConnection, fqdn string) {
	newKey := conn.DestinationKey.WithResolvedDomain(fqdn)
	conn.DestinationKey = newKey
}

// migrateConnectionKeyIfNeeded updates conn.DestinationKey from IP to FQDN when
// DNS becomes available.
// Must be called under c.lock.
func (c *Container) migrateConnectionKeyIfNeeded(conn *ActiveConnection) {
	if conn == nil {
		return
	}
	if !needsFQDN(conn.DestinationKey.GetDestinationWorkload().Name) {
		return
	}
	ip := conn.DestinationKey.ActualDestinationIfKnown().IP()
	if !common.IsIpExternal(ip) {
		return
	}
	domain := c.registry.getDomain(ip)
	if domain == nil {
		return
	}
	c.migrateConnectionKeyToFQDN(conn, domain.FQDN)
}

// onL7RequestWithResult processes an L7 request and returns the result along with whether it should be retried
// socketInfo contains connection tuple extracted directly from fd in eBPF (nil if extraction failed)
func (c *Container) onL7RequestWithResult(pid uint32, fd uint64, timestamp uint64, r *l7.RequestData, socketInfo *ebpftracer.SocketInfo) (map[netaddr.IP]*common.Domain, L7RequestResult) {
	c.lock.Lock()
	defer c.lock.Unlock()

	// TLS ClientHello SNI parsing needs only the payload — not the conn entry,
	// not a matching timestamp. The conn lookup and timestamp-equality checks
	// downstream both reject ClientHellos: Go's crypto/tls runs the handshake
	// on goroutines that may not be associated with the fd by tcp_connect yet,
	// and the eBPF event timestamp rarely matches conn.Timestamp. The SNI is
	// what identifies an LLM API connection, before any request is sent.
	if r.Protocol == l7.ProtocolTLSClientHello {
		host, err := l7.ParseSNI(r.Payload)
		if err != nil || host == "" {
			return nil, L7RequestProcessed
		}
		pidFd := PidFd{Pid: pid, Fd: fd}
		conn := c.connectionsByPidFd[pidFd]
		if conn != nil && !conn.isSocket(socketInfo) {
			// An earlier socket on this fd. Naming its address after this
			// ClientHello's host is how a resolver came to be named after
			// whatever host was connected to right after resolving it.
			conn = nil
		}
		destIP := netaddr.IP{}
		if conn != nil {
			destIP = conn.DestinationKey.ActualDestinationIfKnown().IP()
		}
		// The conn lookup fails often enough on Go TLS (see above) that the
		// socket tuple eBPF read off the fd is the only IP we get.
		if destIP.IsZero() && socketInfo != nil && socketInfo.Valid {
			if ip, err := netaddr.ParseIP(socketInfo.DstIP); err == nil {
				destIP = ip
			}
		}
		if provider, ok := llm.ProviderForHost(host); ok && *flags.EnableLLMCapture {
			c.startLLMCapture(pid, fd, timestamp, llm.Tag{Provider: provider, Host: host})
		}

		// Publish SNI as the destination FQDN. The ClientHello is the first
		// thing on the wire, so this lands before any request on the connection
		// — which is the only way to name a destination whose IP we have never
		// seen a DNS answer for. Applications cache DNS themselves, so for a
		// reconnect to a new CDN/anycast edge IP no DNS packet is emitted at
		// all and the Host header arrives too late to help the first request.
		if !destIP.IsZero() && common.IsIpExternal(destIP) && !isIPAddress(host) {
			if conn != nil && needsFQDN(conn.DestinationKey.GetDestinationWorkload().Name) {
				c.migrateConnectionKeyToFQDN(conn, host)
			}
			return map[netaddr.IP]*common.Domain{
				destIP: common.NewDomain(host, []netaddr.IP{destIP}),
			}, L7RequestProcessed
		}
		return nil, L7RequestProcessed
	}

	if c.feedLLMCaptureFromL7(pid, fd, timestamp, r) {
		return nil, L7RequestProcessed
	}
	c.detectLLMEndpoint(pid, fd, timestamp, r, socketInfo)

	conn := c.connectionsByPidFd[PidFd{Pid: pid, Fd: fd}]
	if r.Protocol == l7.ProtocolDNS && socketInfo != nil && socketInfo.Valid &&
		(conn == nil || !conn.isSocket(socketInfo)) {
		// DNS over UDP is never tracked: a UDP socket has no close event, so
		// its entry would outlive it and be taken for the next socket on its
		// fd, usually the connection to the address just resolved. For the
		// same reason an entry on the fd that is not this socket is an
		// earlier socket's. The query takes its connection from its own tuple.
		var filtered bool
		if conn, filtered = c.connectionFromSocketInfo(pid, fd, timestamp, socketInfo); conn == nil {
			if !filtered {
				dropL7Event(c.id, "unknown_connection", pid, fd, r, socketInfo)
			}
			return nil, L7RequestProcessed
		}
	}
	if conn == nil {
		// TCP connection tracking failed - common for Go TLS due to goroutine thread switching
		// Try to create connection from socket info extracted directly from fd in eBPF
		if socketInfo != nil && socketInfo.Valid {
			klog.V(3).Infof("L7_CREATING_CONN_FROM_SOCKET_INFO: pid=%d fd=%d dst=%s:%d container=%s",
				pid, fd, socketInfo.DstIP, socketInfo.DstPort, c.id)
			var filtered bool
			if conn, filtered = c.createConnectionFromSocketInfo(pid, fd, timestamp, socketInfo); filtered {
				// A connection the agent does not track (an ignored
				// destination, loopback, a filtered port).
				return nil, L7RequestProcessed
			}
		}

		if conn == nil {
			// HTTP/2 frames cannot be parsed out of order, which is what a
			// retry would deliver them as.
			if r.Protocol == l7.ProtocolHTTP2 {
				dropL7Event(c.id, unknownConnectionReason(socketInfo), pid, fd, r, socketInfo)
				return nil, L7RequestProcessed
			}
			klog.V(3).Infof("L7_EVENT_CONN_NOT_FOUND: pid=%d fd=%d container=%s num_connections=%d",
				pid, fd, c.id, len(c.connectionsByPidFd))
			return nil, L7RequestConnNotFound
		}
	}
	if timestamp != 0 && conn.Timestamp != timestamp && timestamp > conn.Timestamp {
		// A newer connection on a reused fd whose open event has not been
		// handled yet: L7 events come through a ring buffer that is read at
		// once, connection events through per-CPU buffers read on a timer.
		// The tracked entry is its closed predecessor, so take the
		// connection from the event's own socket tuple instead.
		if prev := conn; socketInfo != nil && socketInfo.Valid {
			fresh, filtered := c.createConnectionFromSocketInfo(pid, fd, timestamp, socketInfo)
			if fresh == nil && !filtered {
				dropL7Event(c.id, "unknown_connection", pid, fd, r, socketInfo)
				return nil, L7RequestProcessed
			}
			prev.Closed = time.Now()
			// Its HTTP/2 parser too: the new connection must not decode its
			// headers against the old one's HPACK table.
			delete(c.googleHTTP2Parsers, PidFd{Pid: pid, Fd: fd})
			if filtered {
				return nil, L7RequestProcessed
			}
			conn = fresh
		} else if r.Protocol != l7.ProtocolHTTP2 {
			// No tuple to go on: retry, the open event is on its way.
			return nil, L7RequestConnNotFound
		}
	}
	if timestamp != 0 && conn.Timestamp != timestamp {
		klog.V(5).Infof("L7_EVENT_TIMESTAMP_MISMATCH: pid=%d fd=%d event_ts=%d conn_ts=%d protocol=%d",
			pid, fd, timestamp, conn.Timestamp, r.Protocol)
		dropL7Event(c.id, "stale_connection", pid, fd, r, socketInfo)
		return nil, L7RequestTimestampMismatch
	}

	// Migrate connection key from IP to FQDN if DNS is now available
	// (fixes race condition where DNS wasn't cached at connection open time)
	c.migrateConnectionKeyIfNeeded(conn)

	// Record whether the kernel had to cut this event's payload short. eBPF caps
	// each event at MAX_PAYLOAD_SIZE and discards the remainder, so PayloadSize
	// exceeding the delivered length means data was lost outright rather than
	// continued in a later event. Tracked per protocol and destination class
	// because the consequence differs sharply: HTTP/1.1 loses trailing headers,
	// HTTP/2 loses frame alignment.
	{
		destClass := "internal"
		if common.IsIpExternal(conn.DestinationKey.ActualDestinationIfKnown().IP()) {
			destClass = "external"
		}
		proto := protocolLabel(r.Protocol)
		L7EventsTotal.WithLabelValues(proto, destClass, frameDirection(r.Method), strconv.FormatBool(r.TLS)).Inc()
		if r.PayloadSize > uint64(len(r.Payload)) {
			L7PayloadTruncatedTotal.WithLabelValues(proto, destClass).Inc()
		}
		// Scoped to HTTP/2: this exists to explain why external HTTP/2 events
		// so rarely yield a parseable frame, and keeps label cardinality small.
		if r.Protocol == l7.ProtocolHTTP2 {
			Http2PayloadSizeTotal.WithLabelValues(
				payloadSizeBucket(len(r.Payload)), destClass, frameDirection(r.Method)).Inc()
		}
	}

	// Check if eBPF traces are disabled (upstream feature)
	ebpfTracesDisabled := false
	for _, p := range c.processes {
		if p.Flags.EbpfTracesDisabled {
			ebpfTracesDisabled = true
			break
		}
	}

	// Create the trace late-bound to conn.DestinationKey. migrateConnectionKeyIfNeeded
	// above resolves the key from the DNS cache, but the Host header (ProtocolHTTP) and
	// the :authority pseudo-header (ProtocolHTTP2) are only parsed further down — after
	// this point and before the span is emitted. Reading the key when the span is
	// emitted rather than here lets those late resolutions reach the span, which is
	// what l7Stats.observe already gets by running after the migration.
	var trace *tracing.Trace
	if !ebpfTracesDisabled {
		trace = c.tracer.NewTraceLateBound(conn.srcWorkload, func() (common.HostPort, common.Workload, common.Workload) {
			return conn.DestinationKey.ActualDestinationIfKnown(),
				conn.DestinationKey.GetDestinationWorkload(),
				conn.DestinationKey.GetActualDestinationWorkload()
		})
	}

	// Protocol reclassification: if previous parse attempts failed repeatedly,
	// the connection was likely misidentified by eBPF heuristics. Use the
	// override to skip further parsing for this connection.
	protocol := r.Protocol
	if conn.protocolOverride != 0 {
		protocol = conn.protocolOverride
	}

	// Process L7 requests and update metrics
	switch protocol {
	case l7.ProtocolDNS:
		status := r.Status.DNS()
		if status == "" {
			return nil, L7RequestProcessed
		}
		t, fqdn, ips := l7.ParseDns(r.Payload)
		if t == "" {
			return nil, L7RequestProcessed
		}
		// To reduce the number of metrics, we ignore AAAA requests with empty results
		if t == "TypeAAAA" && r.Status == 0 && len(ips) == 0 {
			return nil, L7RequestProcessed
		}
		c.l7Stats.observe(r.Protocol, status, t, "", r.Duration, conn.DestinationKey, conn.srcWorkload, r, "")

		ip2fqdn := map[netaddr.IP]*common.Domain{}
		if fqdn != "" {
			d := common.NewDomain(common.NormalizeFQDN(fqdn, t), ips)
			for _, ip := range ips {
				ip2fqdn[ip] = d
			}
		}
		return ip2fqdn, L7RequestProcessed
	case l7.ProtocolHTTP:
		// DNS resolver function - allows HTTP processor to lookup hostnames at request time
		// This fixes the race condition where DNS cache wasn't populated at connection time
		dnsResolver := func(ip netaddr.IP) string {
			if domain := c.registry.getDomain(ip); domain != nil {
				return domain.FQDN
			}
			return ""
		}

		// Use new HTTP processor - parse once, use everywhere
		httpCtx := NewHTTPRequestContext(r, conn, dnsResolver)

		// If DestinationKey still has a raw IP but the HTTP Host header has an FQDN,
		// use it to update the connection key and populate ip_to_fqdn.
		var ip2fqdn map[netaddr.IP]*common.Domain
		if needsFQDN(conn.DestinationKey.GetDestinationWorkload().Name) &&
			httpCtx.Host != "" && !isIPAddress(httpCtx.Host) {
			ip := conn.DestinationKey.ActualDestinationIfKnown().IP()
			if common.IsIpExternal(ip) {
				c.migrateConnectionKeyToFQDN(conn, httpCtx.Host)
				domain := common.NewDomain(httpCtx.Host, []netaddr.IP{ip})
				ip2fqdn = map[netaddr.IP]*common.Domain{ip: domain}
			}
		}

		// --exclude-http-requests-by-path is documented as skipping metrics and
		// traces, but was only ever applied on the HTTP/2 path below, so it
		// silently did nothing for HTTP/1.1. Apply it here too. The FQDN
		// migration above still runs: an excluded path is not a reason to stop
		// learning the destination's name for the requests we do keep.
		if common.HttpFilter.ShouldBeSkipped(httpCtx.Path) {
			if ip2fqdn != nil {
				return ip2fqdn, L7RequestProcessed
			}
			return nil, L7RequestProcessed
		}

		// Update stats with extracted trace ID (uses resolved key if migrated above)
		c.l7Stats.observe(r.Protocol, r.Status.Http(), httpCtx.Method, httpCtx.Path, r.Duration, conn.DestinationKey, conn.srcWorkload, r, httpCtx.TraceID)

		// Create trace with processed context
		if trace != nil {
			trace.HttpRequest(httpCtx.Method, httpCtx.Path, r.Status, r.Duration, r.PayloadSize,
				httpCtx.PayloadBase64, httpCtx.Headers, httpCtx.ResponseBase64, httpCtx.Host)
		}
		if ip2fqdn != nil {
			return ip2fqdn, L7RequestProcessed
		}
	case l7.ProtocolHTTP2:
		// HTTP/2 stats will be updated in the loop below
		// Each HTTP/2 connection has its own HPACK dynamic table, so we use per-fd
		// parsers to avoid header decoding corruption across connections.
		if c.googleHTTP2Parsers == nil {
			c.googleHTTP2Parsers = make(map[PidFd]*l7.Http2Parser)
		}
		pidFd := PidFd{Pid: pid, Fd: fd}
		h2DestClass := "internal"
		if common.IsIpExternal(conn.DestinationKey.ActualDestinationIfKnown().IP()) {
			h2DestClass = "external"
		}
		if c.googleHTTP2Parsers[pidFd] == nil {
			if len(c.googleHTTP2Parsers) >= maxHTTP2ParsersPerContainer {
				Http2ParserCapDropsTotal.WithLabelValues(h2DestClass).Inc()
				return nil, L7RequestProcessed
			}
			p := l7.NewHttp2Parser()
			p.ConnTimestamp = conn.Timestamp
			p.DestClass = h2DestClass
			c.googleHTTP2Parsers[pidFd] = p
		}
		parser := c.googleHTTP2Parsers[pidFd]
		// Parsers are keyed by pid+fd alone, so a recycled fd can hand this
		// connection a parser whose HPACK dynamic table belongs to the previous
		// one. Count that rather than assume it does or does not happen.
		//
		// Only comparable when both sides carry a real timestamp. Events from
		// sockets the kernel never tracked carry none, and neither do
		// connections made from them. Comparing either against a real value
		// would report a reuse that never happened, in both directions.
		// Undercounting is the right failure here, since this counter exists to
		// decide whether the mechanism matters at all.
		if conn.Timestamp != 0 {
			if parser.ConnTimestamp != 0 && parser.ConnTimestamp != conn.Timestamp {
				Http2ParserStaleReuseTotal.WithLabelValues(h2DestClass).Inc()
			}
			parser.ConnTimestamp = conn.Timestamp
			parser.DestClass = h2DestClass
		}
		conn.http2Parser = parser // Keep reference on connection for compatibility
		var missing uint64
		if r.PayloadSize > uint64(len(r.Payload)) {
			missing = r.PayloadSize - uint64(len(r.Payload))
		}
		// Events of this connection the kernel could not deliver (its ring
		// buffer was full) leave a gap the parser cannot see in the bytes.
		if r.LostBefore != 0 {
			parser.Lost(r.LostBefore)
		}
		requests := parser.Parse(r.Method, r.Payload, r.KernelTime, missing)

		// HTTP/2 has the weakest detection heuristic of any protocol here — it
		// accepts arbitrary binary as a frame roughly once every 9k buffers —
		// and eBPF caches the verdict for the connection's lifetime, so one
		// false positive turns every later event on that connection into
		// garbage. trackParseFail already exists for exactly this ("eBPF
		// protocol misidentification where weak heuristics tag a connection
		// permanently") and is wired for Postgres, ClickHouse and Zookeeper,
		// but never was for HTTP/2. A connection yielding no structurally valid
		// frame is either mistagged or unrecoverable; either way, further
		// parsing only produces HPACK noise.
		//
		// Empty payloads are normal and are not counted as failures.
		if len(r.Payload) > 0 {
			if parser.SawValidFrame() {
				conn.parseFailCount = 0
			} else {
				c.trackParseFail(conn, pid, fd, r.Protocol)
			}
		}

		activeCount := parser.ActiveRequestCount()
		if activeCount > 0 {
			klog.V(3).Infof("HTTP2_PARSE_RESULT: pid=%d fd=%d completed=%d active=%d",
				pid, fd, len(requests), activeCount)
		}

		// If DestinationKey still has a raw IP, try to resolve from :authority header
		if needsFQDN(conn.DestinationKey.GetDestinationWorkload().Name) {
			for _, req := range requests {
				authority := stripPort(req.Authority)
				if authority != "" && !isIPAddress(authority) {
					ip := conn.DestinationKey.ActualDestinationIfKnown().IP()
					if common.IsIpExternal(ip) {
						c.migrateConnectionKeyToFQDN(conn, authority)
						domain := common.NewDomain(authority, []netaddr.IP{ip})
						return map[netaddr.IP]*common.Domain{ip: domain}, L7RequestProcessed
					}
					break
				}
			}
		}

		for _, req := range requests {
			klog.V(4).Infof("HTTP2_COMPLETED_REQUEST: pid=%d fd=%d method=%s path=%s status=%d",
				pid, fd, req.Method, req.Path, req.Status)
			if !common.HttpFilter.ShouldBeSkipped(req.Path) {
				status := req.Status.Http()
				if req.GrpcStatus >= 0 {
					status = req.GrpcStatus.GRPC()
				}
				c.l7Stats.observe(r.Protocol, status, "", "", req.Duration, conn.DestinationKey, conn.srcWorkload, r, "")
				if trace != nil {
					trace.Http2Request(req.Method, req.Path, req.Scheme, req.Status, req.GrpcStatus, req.Duration)
				}
			}

		}
	case l7.ProtocolPostgres:
		// Update stats for Postgres
		if r.Method != l7.MethodStatementClose {
			c.l7Stats.observe(r.Protocol, r.Status.String(), "", "", r.Duration, conn.DestinationKey, conn.srcWorkload, r, "")
		}
		if conn.postgresParser == nil {
			conn.postgresParser = l7.NewPostgresParser()
		}
		query := conn.postgresParser.Parse(r.Payload)
		if query == "" && r.Method != l7.MethodStatementClose {
			c.trackParseFail(conn, pid, fd, r.Protocol)
		} else {
			conn.parseFailCount = 0
		}
		if trace != nil {
			trace.PostgresQuery(query, r.Status.Error(), r.Duration)
		}
	case l7.ProtocolMysql:
		// Update stats for MySQL
		if r.Method != l7.MethodStatementClose {
			c.l7Stats.observe(r.Protocol, r.Status.String(), "", "", r.Duration, conn.DestinationKey, conn.srcWorkload, r, "")
		}
		if conn.mysqlParser == nil {
			conn.mysqlParser = l7.NewMysqlParser()
		}
		query := conn.mysqlParser.Parse(r.Payload, r.StatementId)
		if trace != nil {
			trace.MysqlQuery(query, r.Status.Error(), r.Duration)
		}
	case l7.ProtocolMemcached:
		// Update stats for Memcached
		c.l7Stats.observe(r.Protocol, r.Status.String(), "", "", r.Duration, conn.DestinationKey, conn.srcWorkload, r, "")
		cmd, items := l7.ParseMemcached(r.Payload)
		if trace != nil {
			trace.MemcachedQuery(cmd, items, r.Status.Error(), r.Duration)
		}
	case l7.ProtocolRedis:
		// Update stats for Redis
		c.l7Stats.observe(r.Protocol, r.Status.String(), "", "", r.Duration, conn.DestinationKey, conn.srcWorkload, r, "")
		cmd, args := l7.ParseRedis(r.Payload)
		if trace != nil {
			trace.RedisQuery(cmd, args, r.Status.Error(), r.Duration)
		}
	case l7.ProtocolMongo:
		// Update stats for Mongo
		c.l7Stats.observe(r.Protocol, r.Status.String(), "", "", r.Duration, conn.DestinationKey, conn.srcWorkload, r, "")
		query := l7.ParseMongo(r.Payload)
		if trace != nil {
			trace.MongoQuery(query, r.Status.Error(), r.Duration)
		}
	case l7.ProtocolKafka, l7.ProtocolCassandra:
		// Update stats for Kafka/Cassandra
		c.l7Stats.observe(r.Protocol, r.Status.String(), "", "", r.Duration, conn.DestinationKey, conn.srcWorkload, r, "")
	case l7.ProtocolRabbitmq, l7.ProtocolNats:
		// Update stats for RabbitMQ/Nats
		c.l7Stats.observe(r.Protocol, r.Status.String(), r.Method.String(), "", 0, conn.DestinationKey, conn.srcWorkload, r, "")
	case l7.ProtocolDubbo2:
		// Update stats for Dubbo2
		c.l7Stats.observe(r.Protocol, r.Status.String(), "", "", r.Duration, conn.DestinationKey, conn.srcWorkload, r, "")
	case l7.ProtocolClickhouse:
		// Update stats for Clickhouse
		c.l7Stats.observe(r.Protocol, r.Status.String(), "", "", r.Duration, conn.DestinationKey, conn.srcWorkload, r, "")
		query, ok := l7.ParseClickhouse(r.Payload)
		switch {
		case !ok:
			c.trackParseFail(conn, pid, fd, r.Protocol)
		case query != "":
			conn.parseFailCount = 0
		}
		if trace != nil {
			trace.ClickhouseQuery(query, r.Status.Error(), r.Duration)
		}
	case l7.ProtocolZookeeper:
		// Update stats for Zookeeper
		c.l7Stats.observe(r.Protocol, r.Status.Zookeeper(), "", "", r.Duration, conn.DestinationKey, conn.srcWorkload, r, "")
		op, arg := l7.ParseZookeeper(r.Payload)
		if op == "" {
			c.trackParseFail(conn, pid, fd, r.Protocol)
		} else {
			conn.parseFailCount = 0
		}
		if trace != nil {
			trace.ZookeeperRequest(op, arg, r.Status, r.Duration)
		}
	case l7.ProtocolFoundationDB:
		// Update stats for FoundationDB
		c.l7Stats.observe(r.Protocol, r.Status.String(), "", "", r.Duration, conn.DestinationKey, conn.srcWorkload, r, "")
	case protocolReclassified:
		// Deliberately emits nothing. Reaching here means the parser refused this
		// connection's payload repeatedly and we concluded eBPF misidentified it,
		// so we no longer know what protocol it is.
		//
		// The default branch below used to catch this, and passed r.Protocol —
		// the original, wrong protocol — with a literal "unknown" status and zero
		// duration. observe() maps HTTP2 to HTTP, so a Postgres connection
		// misdetected as HTTP/2 kept incrementing container_http_requests_total
		// on every subsequent event for the life of the connection. Measured on
		// dev: 1.24M external "HTTP requests" per hour, 99.7% of them
		// status="unknown", 97% originating from three private IPs that are
		// actually Postgres and an egress proxy. Real external HTTP traffic was
		// buried roughly 400:1.
		//
		// Giving up on a connection has to mean giving up on reporting it.
	default:
		// Genuinely unhandled protocols: count them under their own protocol.
		// r.Protocol is correct here precisely because this is not the
		// reclassification sentinel.
		c.l7Stats.observe(r.Protocol, "unknown", "", "", 0, conn.DestinationKey, conn.srcWorkload, r, "")
	}
	return nil, L7RequestProcessed
}

const (
	parseFailThreshold   = 3
	protocolReclassified = l7.Protocol(0xFF) // sentinel: no protocol matches, hits default case
)

// trackParseFail tracks consecutive parse failures on a connection. After
// parseFailThreshold failures, the connection's protocol is overridden to
// skip further parsing. This handles eBPF protocol misidentification where
// weak heuristics (e.g., 3-byte ClickHouse check) tag a non-matching
// connection permanently.
func (c *Container) trackParseFail(conn *ActiveConnection, pid uint32, fd uint64, proto l7.Protocol) {
	conn.parseFailCount++
	if conn.parseFailCount == parseFailThreshold {
		conn.protocolOverride = protocolReclassified
		// Release the parsers now rather than at connection close. Reclassifying
		// means this connection will never be parsed again, so anything they hold
		// — HPACK decoders, partial frame buffers, prepared-statement maps — is
		// dead weight. gc() only reclaims parsers once the connection is gone,
		// and the connections that get here are the long-lived ones (Postgres,
		// egress proxies), so that could be hours.
		delete(c.googleHTTP2Parsers, PidFd{Pid: pid, Fd: fd})
		conn.http2Parser = nil
		conn.postgresParser = nil
		conn.mysqlParser = nil
		klog.Warningf("reclassified connection pid=%d fd=%d from %s to unknown after %d consecutive parse failures",
			pid, fd, proto, conn.parseFailCount)
	}
}

// refreshActiveConnections snapshots active connections under c.lock and
// pushes the gauge values to TCPMetrics. Called periodically from the
// event handler goroutine (not from Collect).
func (c *Container) refreshActiveConnections() {
	c.lock.RLock()
	counts := map[common.DestinationKey]activeConnAgg{}
	for _, conn := range c.activeConnections {
		if !conn.Closed.IsZero() {
			continue
		}
		enrichedKey := c.enrichDestinationKey(conn.DestinationKey)
		agg, ok := counts[enrichedKey]
		if !ok {
			agg = activeConnAgg{src: conn.srcWorkload}
		}
		agg.count++
		counts[enrichedKey] = agg
	}
	c.lock.RUnlock()

	entries := make([]activeEntry, 0, len(counts))
	for key, agg := range counts {
		entries = append(entries, activeEntry{
			labels: tcpLabels(key, agg.src),
			count:  agg.count,
		})
	}
	c.tcpMetrics.resetAndSetActive(entries)
}

type activeConnAgg struct {
	src   common.Workload
	count int
}

// activeCounterLabelKeys returns the set of labelKey() values for destinations
// that have at least one open connection, and the set of destination strings
// for destinations still in lastConnectionAttempts (for failed-connect eviction).
// Called from the event handler goroutine.
func (c *Container) activeCounterLabelKeys() (activeKeys map[string]struct{}, activeFailedDsts map[string]struct{}) {
	c.lock.RLock()
	defer c.lock.RUnlock()

	activeKeys = make(map[string]struct{})
	for _, conn := range c.activeConnections {
		if !conn.Closed.IsZero() {
			continue
		}
		enrichedKey := c.enrichDestinationKey(conn.DestinationKey)
		labels := tcpLabels(enrichedKey, conn.srcWorkload)
		activeKeys[labelKey(labels)] = struct{}{}
	}

	activeFailedDsts = make(map[string]struct{}, len(c.lastConnectionAttempts))
	for dst := range c.lastConnectionAttempts {
		activeFailedDsts[dst.String()] = struct{}{}
	}

	return activeKeys, activeFailedDsts
}

func (c *Container) onRetransmission(src netaddr.IPPort, dst netaddr.IPPort) bool {
	c.lock.RLock()
	conn, ok := c.activeConnections[ConnectionKey{src: src, dst: dst}]
	c.lock.RUnlock()
	if !ok {
		return false
	}
	c.tcpMetrics.ObserveRetransmission(conn.DestinationKey, conn.srcWorkload)
	return true
}

// updateDelays refreshes the per-process CPU and disk delay counters and
// returns the processes whose pid no longer exists.
func (c *Container) updateDelays() map[uint32]*Process {
	// Get a snapshot of PIDs under read lock to avoid concurrent map access
	c.lock.RLock()
	pids := make([]uint32, 0, len(c.processes))
	procs := make(map[uint32]*Process, len(c.processes))
	for pid, p := range c.processes {
		pids = append(pids, pid)
		procs[pid] = p
	}
	c.lock.RUnlock()

	// Make syscalls without holding the lock to avoid contention
	type pidDelayStats struct {
		pid       uint32
		cpuDelay  time.Duration
		diskDelay time.Duration
	}
	pidStats := make([]pidDelayStats, 0, len(pids))
	var dead map[uint32]*Process
	for _, pid := range pids {
		stats, err := TaskstatsTGID(pid)
		if err != nil {
			// Only a pid that is gone is dead: a failed netlink call for a
			// live process would otherwise close its uprobes.
			if _, statErr := os.Stat(proc.Path(pid)); os.IsNotExist(statErr) {
				if dead == nil {
					dead = map[uint32]*Process{}
				}
				dead[pid] = procs[pid]
			}
			continue
		}
		pidStats = append(pidStats, pidDelayStats{
			pid:       pid,
			cpuDelay:  stats.CPUDelay,
			diskDelay: stats.BlockIODelay,
		})
	}

	// Update delays under write lock
	c.lock.Lock()
	for _, ps := range pidStats {
		d := c.delaysByPid[ps.pid]
		c.delays.cpu += ps.cpuDelay - d.cpu
		c.delays.disk += ps.diskDelay - d.disk
		d.cpu = ps.cpuDelay
		d.disk = ps.diskDelay
		c.delaysByPid[ps.pid] = d
	}
	c.lock.Unlock()
	return dead
}

// youngerThan reports whether the container has existed for less than d,
// counted from its earliest process start or from when the agent found it,
// whichever is earlier, until now or until it became a zombie. Counting from
// discovery keeps a restarted unit, whose startedAt moves to the new
// process, from disappearing for d after every restart.
func (c *Container) youngerThan(d time.Duration) bool {
	c.lock.RLock()
	defer c.lock.RUnlock()
	since := c.startedAt
	if since.IsZero() || c.createdAt.Before(since) {
		since = c.createdAt
	}
	end := time.Now()
	if !c.zombieAt.IsZero() && c.zombieAt.Before(end) {
		end = c.zombieAt
	}
	return end.Sub(since) < d
}

func (c *Container) updateNodejsStats(s NodejsStatsUpdate) {
	c.lock.Lock()
	defer c.lock.Unlock()

	p := c.processes[s.Pid]
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.nodejsPrevStats == nil {
		return
	}
	if delta := s.Stats.EventLoopBlockedTime - p.nodejsPrevStats.EventLoopBlockedTime; delta > 0 {
		if c.nodejsStats == nil {
			c.nodejsStats = &ebpftracer.NodejsStats{}
		}
		c.nodejsStats.EventLoopBlockedTime += delta
	}
	p.nodejsPrevStats = &s.Stats
}

func (c *Container) updatePythonStats(s PythonStatsUpdate) {
	c.lock.Lock()
	defer c.lock.Unlock()

	p := c.processes[s.Pid]
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.pythonPrevStats == nil {
		return
	}
	if delta := s.Stats.ThreadLockWaitTime - p.pythonPrevStats.ThreadLockWaitTime; delta > 0 {
		if c.pythonStats == nil {
			c.pythonStats = &ebpftracer.PythonStats{}
		}
		c.pythonStats.ThreadLockWaitTime += delta
	}
	p.pythonPrevStats = &s.Stats
}

func (c *Container) getMounts() map[string]map[string]*proc.FSStat {
	// c.processes and c.mounts are mutated by the handleEvents goroutine
	// (onFileOpen), so both are read and updated under c.lock.
	c.lock.RLock()
	if len(c.mounts) == 0 {
		c.lock.RUnlock()
		return nil
	}
	pids := make([]uint32, 0, len(c.processes))
	for pid := range c.processes {
		pids = append(pids, pid)
	}
	c.lock.RUnlock()

	// Drop mounts that are gone from the container's mount namespace, so a
	// remounted volume is not reported twice (stale + current entry).
	var current map[string]proc.MountInfo
	for _, pid := range pids {
		if current = proc.GetMountInfo(pid); current != nil {
			break
		}
	}
	c.lock.Lock()
	if len(current) > 0 {
		for mntId := range c.mounts {
			if mi, ok := current[mntId]; ok {
				c.mounts[mntId] = mi
			} else {
				delete(c.mounts, mntId)
			}
		}
	}
	mounts := make([]proc.MountInfo, 0, len(c.mounts))
	for _, mi := range c.mounts {
		mounts = append(mounts, mi)
	}
	c.lock.Unlock()

	res := map[string]map[string]*proc.FSStat{}
	for _, mi := range mounts {
		var stat *proc.FSStat
		for _, pid := range pids {
			s, err := proc.StatFS(proc.Path(pid, "root", mi.MountPoint))
			if err == nil {
				stat = &s
				break
			}
		}
		if stat == nil {
			continue
		}
		if _, ok := res[mi.MajorMinor]; !ok {
			res[mi.MajorMinor] = map[string]*proc.FSStat{}
		}
		res[mi.MajorMinor][mi.MountPoint] = stat
	}
	return res
}

// getListens must be called with c.lock held (at least RLock).
func (c *Container) getListens() map[netaddr.IPPort]int {
	processesCopy := make(map[uint32]*Process, len(c.processes))
	for pid, p := range c.processes {
		processesCopy[pid] = p
	}

	res := map[netaddr.IPPort]int{}
	for addr, byPid := range c.listens {
		open := 0
		isHostNs := false
		ips := map[netaddr.IP]bool{}
		for pid, details := range byPid {
			p := processesCopy[pid]
			if p == nil {
				continue
			}
			if p.isHostNs() {
				isHostNs = true
			}
			if details.ClosedAt.IsZero() {
				open = 1
			}
			for _, ip := range details.NsIPs {
				ips[ip] = true
			}
		}
		if !addr.IP().IsUnspecified() {
			ips = map[netaddr.IP]bool{addr.IP(): true}
		}
		for ip := range ips {
			if ip.IsLoopback() && !isHostNs {
				continue
			}
			res[netaddr.IPPortFrom(ip, addr.Port())] = open
		}
	}
	return res
}

func (c *Container) getProxiedListens() map[string]map[netaddr.IPPort]struct{} {
	if len(c.metadata.hostListens) == 0 {
		return nil
	}

	hasUnspecified := false
	for _, addrs := range c.metadata.hostListens {
		for _, addr := range addrs {
			if addr.IP().IsUnspecified() {
				hasUnspecified = true
				break
			}
		}
	}

	var hostIps []netaddr.IP
	if hasUnspecified {
		if ns, err := proc.GetHostNetNs(); err != nil {
			klog.Warningln(err)
		} else {
			ips, err := proc.GetNsIps(ns)
			_ = ns.Close()
			if err != nil {
				klog.Warningln(err)
			} else {
				hostIps = ips
			}
		}
	}

	res := map[string]map[netaddr.IPPort]struct{}{}
	for proxy, addrs := range c.metadata.hostListens {
		res[proxy] = map[netaddr.IPPort]struct{}{}
		for _, addr := range addrs {
			if addr.IP().IsUnspecified() {
				for _, ip := range hostIps {
					if addr.IP().Is4() && ip.Is4() || addr.IP().Is6() && ip.Is6() {
						res[proxy][netaddr.IPPortFrom(ip, addr.Port())] = struct{}{}
					}
				}
			} else {
				res[proxy][addr] = struct{}{}
			}
		}
	}
	return res
}

func (c *Container) ping() map[netaddr.IP]float64 {
	// Copy pids under read lock — c.processes is mutated by handleEvents goroutine
	c.lock.RLock()
	pids := make([]uint32, 0, len(c.processes))
	for pid := range c.processes {
		pids = append(pids, pid)
	}
	c.lock.RUnlock()

	netNs := netns.None()
	for _, pid := range pids {
		if pid == agentPid {
			netNs = selfNetNs
			break
		}
		ns, err := proc.GetNetNs(pid)
		if err != nil {
			if !common.IsNotExist(err) {
				klog.Warningln(err)
			}
			continue
		}
		netNs = ns
		defer netNs.Close()
		break
	}
	if !netNs.IsOpen() {
		return nil
	}

	ips := map[netaddr.IP]struct{}{}
	c.lock.RLock()
	for _, conn := range c.activeConnections {
		if ip := conn.DestinationKey.ActualDestinationIfKnown().IP(); !ip.IsZero() {
			ips[ip] = struct{}{}
		}
	}
	c.lock.RUnlock()
	if len(ips) == 0 {
		return nil
	}
	targets := make([]netaddr.IP, 0, len(ips))
	for ip := range ips {
		if ip.IsLoopback() {
			continue
		}
		if !ip.Is4() { // pinger doesn't support IPv6 yet
			continue
		}
		targets = append(targets, ip)
	}
	rtt, err := pinger.Ping(netNs, selfNetNs, targets, pingTimeout)
	if err != nil {
		klog.Warningln(err)
		return nil
	}
	return rtt
}

// logsK8sContainer is what the log emitter needs to label a Kubernetes container's
// records, or nil for any other container. Names come from the runtime's pod labels:
// a CronJob container's id carries the job's name, not the pod's.
func (c *Container) logsK8sContainer() *logs.K8sContainer {
	if c.metadata == nil {
		return nil
	}
	pod := c.metadata.labels["io.kubernetes.pod.name"]
	if pod == "" {
		return nil
	}
	namespace := c.metadata.labels["io.kubernetes.pod.namespace"]
	k := &logs.K8sContainer{Namespace: namespace, Pod: pod, Container: c.metadata.labels["io.kubernetes.container.name"]}
	if c.ip_resolver != nil {
		k.Owners = func(cacheOnly bool) ([]common.PodOwner, bool) {
			return c.ip_resolver.ResolvePodOwnerChain(pod, namespace, cacheOnly)
		}
	}
	return k
}

func (c *Container) runLogParser(logPath string) {
	if *flags.DisableLogParsing {
		return
	}

	for _, p := range c.processes {
		if p.Flags.LogMonitoringDisabled {
			klog.InfoS("skipping log monitoring due to NUDGEBEE_LOG_MONITORING=disabled", "cg", c.cgroup.Id)
			return
		}
	}

	containerId := string(c.id)
	sensitiveCfg := logparser.SensitiveConfig{
		Enabled:       !*flags.DisableSensitiveLogParsing,
		SampleRate:    *flags.SensitiveLogSampleRate,
		MinConfidence: *flags.SensitiveLogMinConfidence,
		MaxDetections: *flags.SensitiveLogMaxDetectionsPerContainer,
	}

	if logPath != "" {
		if c.logParsers[logPath] != nil {
			return
		}
		ch := make(chan logparser.LogEntry)
		reader, err := logs.NewTailReader(proc.HostPath(logPath), ch)
		if err != nil {
			klog.Warningln(err)
			return
		}
		parser := logparser.NewParser(ch, nil, logs.OtelLogEmitter(containerId, c.logsK8sContainer(), reader.Source()), multilineCollectorTimeout, *flags.LogPatternsPerContainer, !*flags.DisableJsonLogParsing, logs.PatternExtractionRateLimiter(), sensitiveCfg, logs.ParserOptions()...)
		klog.InfoS("started logparser for container", c.id, "log", logPath)
		klog.InfoS("started varlog logparser", "cg", c.cgroup.Id, "log", logPath)
		c.logParsers[logPath] = &LogParser{parser: parser, stop: reader.Stop}
		return
	}

	switch c.cgroup.ContainerType {
	case cgroup.ContainerTypeSystemdService:
		ch := make(chan logparser.LogEntry)
		if err := JournaldSubscribe(c.metadata.systemd.Unit, ch); err != nil {
			klog.Warningln(err)
			return
		}
		parser := logparser.NewParser(ch, nil, logs.OtelLogEmitter(containerId, c.logsK8sContainer(), nil), multilineCollectorTimeout, *flags.LogPatternsPerContainer, !*flags.DisableJsonLogParsing, logs.PatternExtractionRateLimiter(), sensitiveCfg, logs.ParserOptions()...)
		stop := func() {
			JournaldUnsubscribe(c.metadata.systemd.Unit)
		}
		klog.InfoS("started logparser for container", c.id)
		klog.InfoS("started journald logparser", "cg", c.cgroup.Id)
		c.logParsers["journald"] = &LogParser{parser: parser, stop: stop}

	case cgroup.ContainerTypeDocker, cgroup.ContainerTypeContainerd, cgroup.ContainerTypeCrio:
		if c.metadata.logPath == "" {
			return
		}
		if parser := c.logParsers["stdout/stderr"]; parser != nil {
			parser.Stop()
			delete(c.logParsers, "stdout/stderr")
		}
		ch := make(chan logparser.LogEntry)
		reader, err := logs.NewTailReader(proc.HostPath(c.metadata.logPath), ch)
		if err != nil {
			klog.Warningln(err)
			return
		}
		parser := logparser.NewParser(ch, c.metadata.logDecoder, logs.OtelLogEmitter(containerId, c.logsK8sContainer(), reader.Source()), multilineCollectorTimeout, *flags.LogPatternsPerContainer, !*flags.DisableJsonLogParsing, logs.PatternExtractionRateLimiter(), sensitiveCfg, logs.ParserOptions()...)
		klog.InfoS("started logparser for container", c.id, "log", c.metadata.logPath)
		klog.InfoS("started container logparser", "cg", c.cgroup.Id)
		c.logParsers["stdout/stderr"] = &LogParser{parser: parser, stop: reader.Stop}
	}
}

func (c *Container) gc(now time.Time) {
	c.lock.Lock()
	defer c.lock.Unlock()

	established := map[ConnectionKey]struct{}{}
	listens := map[netaddr.IPPort]string{}
	seenNamespaces := map[string]bool{}
	for _, p := range c.processes {
		if seenNamespaces[p.NetNsId()] {
			continue
		}
		sockets, err := proc.GetSockets(p.Pid)
		if err != nil {
			continue
		}
		for _, s := range sockets {
			if s.Listen {
				// onListenOpen does not track a listen on a filtered port,
				// so revalidateListens would find it missing on every pass:
				// a warning and a read of every process's fds each time.
				if !common.PortFilter.ShouldBeSkipped(s.SAddr.Port()) {
					listens[s.SAddr] = s.Inode
				}
			} else {
				established[ConnectionKey{src: s.SAddr, dst: s.DAddr}] = struct{}{}
			}
		}
		seenNamespaces[p.NetNsId()] = true
	}

	c.revalidateListens(now, listens)

	establishedDst := map[common.HostPort]struct{}{}
	for k, conn := range c.activeConnections {
		pidFd := PidFd{Pid: conn.Pid, Fd: conn.Fd}
		if _, ok := established[k]; !ok {
			delete(c.activeConnections, k)
			if conn == c.connectionsByPidFd[pidFd] {
				delete(c.connectionsByPidFd, pidFd)
			}
			continue
		} else {
			establishedDst[conn.DestinationKey.Destination()] = struct{}{}
		}
		if !conn.Closed.IsZero() && now.Sub(conn.Closed) > gcInterval {
			delete(c.activeConnections, k)
			if conn == c.connectionsByPidFd[pidFd] {
				delete(c.connectionsByPidFd, pidFd)
			}
		}
	}

	// Must run before the parser sweep below, which treats an entry's presence in
	// connectionsByPidFd as proof its connection is still alive.
	c.reclaimStaleConnections(now)

	// Clean up HTTP/2 parsers for closed/dead connections.
	// Parsers hold HPACK decoders, partial frame buffers, and active request maps
	// that accumulate memory over time if not cleaned up.
	// Two cases: (1) connection-tracked parsers — delete when connection is gone,
	// (2) parsers whose connection was never tracked — delete when pid dies.
	if c.googleHTTP2Parsers != nil {
		for pidFd := range c.googleHTTP2Parsers {
			if _, hasConn := c.connectionsByPidFd[pidFd]; hasConn {
				continue // connection still alive
			}
			if _, hasProc := c.processes[pidFd.Pid]; !hasProc {
				delete(c.googleHTTP2Parsers, pidFd) // pid dead — connectionless parser cleanup
				continue
			}
			// Pid is alive but no connection — could be a connectionless parser
			// (still needed) or a closed connection's parser (stale).
			// Check if this parser was created via the connectionless path by
			// seeing if there was ever a tracked connection for this pidFd.
			// If activeConnections had it at some point, it's stale.
			// Use a simple heuristic: if the parser has zero active requests
			// and no partial frame data, it's safe to clean up.
			p := c.googleHTTP2Parsers[pidFd]
			if p.ActiveRequestCount() == 0 && !p.HasPartialData() {
				delete(c.googleHTTP2Parsers, pidFd)
			}
		}
	}

	c.gcLLMCaptures(now)
	c.inboundStats.gc(func(k PidFd, timestamp uint64) bool {
		return c.registry.tracer.IsConnectionOpen(k.Pid, k.Fd, timestamp)
	})

	for dst, at := range c.lastConnectionAttempts {
		_, active := establishedDst[dst]
		if !active && !at.IsZero() && now.Sub(at) > gcInterval {
			delete(c.lastConnectionAttempts, dst)
			c.l7Stats.delete(dst)
		}
	}
}

func (c *Container) revalidateListens(now time.Time, actualListens map[netaddr.IPPort]string) {
	for addr, byPid := range c.listens {
		if _, open := actualListens[addr]; open {
			continue
		}
		klog.Warningln("deleting the outdated listen:", addr)
		for _, details := range byPid {
			if details.ClosedAt.IsZero() {
				details.ClosedAt = now
			}
		}
	}

	missingListens := map[netaddr.IPPort]string{}
	for addr, inode := range actualListens {
		byPids, found := c.listens[addr]
		if !found {
			missingListens[addr] = inode
			continue
		}
		open := false
		for _, details := range byPids {
			if details.ClosedAt.IsZero() {
				open = true
				break
			}
		}
		if !open {
			missingListens[addr] = inode
		}
	}

	if len(missingListens) > 0 {
		inodeToPid := map[string]uint32{}
		for pid := range c.processes {
			fds, err := proc.ReadFds(pid)
			if err != nil {
				klog.Warningln(err)
				continue
			}
			for _, fd := range fds {
				if fd.SocketInode != "" {
					inodeToPid[fd.SocketInode] = pid
				}
			}
		}
		for addr, inode := range missingListens {
			pid, found := inodeToPid[inode]
			if !found {
				continue
			}
			klog.Warningln("missing listen found:", addr, pid)
			c.onListenOpen(pid, addr, true)
		}
	}

	for addr, pids := range c.listens {
		for pid, details := range pids {
			if !details.ClosedAt.IsZero() && now.Sub(details.ClosedAt) > gcInterval {
				delete(c.listens[addr], pid)
			}
		}
		if len(c.listens[addr]) == 0 {
			delete(c.listens, addr)
		}
	}
}

// libssl is not always mapped by a process's first connection: .NET dlopen()s
// it on first TLS use, and `sh -c '...; exec curl'` keeps the pid across the
// exec. A miss is retried while the process has connections (new connects and
// the periodic active-connection walk) instead of being final.
const (
	openSslMaxChecks       = 5
	openSslRecheckInterval = 10 * time.Second
)

// tlsExeRecheckInterval bounds how often a process's executable is re-read to
// catch an exec whose event was lost (see recheckTlsAfterExec).
const tlsExeRecheckInterval = 10 * time.Second

// ensureProcess returns the process, registering it if its start event has
// not been handled yet. Socket and exec events often come first: they arrive
// on other buffers or CPUs. Waiting for the start event dropped the
// connection (onConnectionOpen ignores unknown pids) and left a short-lived
// process's first TLS calls, often all of them, unprobed.
func (c *Container) ensureProcess(pid uint32) *Process {
	c.lock.RLock()
	p := c.processes[pid]
	c.lock.RUnlock()
	if p != nil {
		return p
	}
	return c.onProcessStart(pid)
}

// attachTlsUprobes is called for every new connection or listening socket
// (newSocket) and periodically for processes with open connections.
func (c *Container) attachTlsUprobes(tracer *ebpftracer.Tracer, pid uint32, newSocket bool) {
	p := c.processes[pid]
	if p == nil {
		if newSocket {
			// ensureProcess could not register it: the process is gone.
			countTLSAttach("-", "not_registered")
		}
		return
	}
	c.recheckTlsAfterExec(p)
	if !p.openSslUprobesChecked && time.Since(p.openSslLastCheck) >= openSslRecheckInterval {
		p.openSslLastCheck = time.Now()
		p.openSslChecks++
		links, result := tracer.AttachOpenSslUprobes(pid)
		countTLSAttach("openssl", result)
		p.addUprobes(links)
		p.tlsAttached = p.tlsAttached || len(links) > 0
		p.openSslUprobesChecked = len(links) > 0 || p.openSslChecks >= openSslMaxChecks
	}
	c.attachGoTls(tracer, p)
}

// attachGoTls probes the process's Go TLS functions, once per program image.
func (c *Container) attachGoTls(tracer *ebpftracer.Tracer, p *Process) {
	if p.goTlsUprobesChecked {
		return
	}
	p.tlsExe, _ = exeIdentityOf(p.Pid)
	p.tlsExeName, _ = os.Readlink(proc.Path(p.Pid, "exe"))
	p.tlsExeCheckedAt = time.Now()
	links, isGolangApp, result := tracer.AttachGoTlsUprobes(p.Pid)
	countTLSAttach("go", result)
	p.setGolang(isGolangApp)
	p.addUprobes(links)
	p.tlsAttached = p.tlsAttached || len(links) > 0
	p.goTlsUprobesChecked = true
}

// onProcessExec handles a process replacing its image. Its Go TLS probes are
// attached now rather than at its first connection, which a short-lived
// program often makes before its connect event is handled. OpenSSL is left
// to the first connection: the dynamic loader maps the libraries after the
// exec, so they are not there yet.
func (c *Container) onProcessExec(tracer *ebpftracer.Tracer, pid uint32) {
	p := c.ensureProcess(pid)
	if p == nil {
		return
	}
	if p.goTlsUprobesChecked {
		exe, err := exeIdentityOf(pid)
		if err != nil || exe == p.tlsExe {
			// Gone, or a connection was handled first and already probed
			// this image.
			return
		}
		c.resetTlsForNewImage(p)
	}
	c.attachGoTls(tracer, p)
}

// recheckTlsAfterExec catches an exec whose event was lost (onProcessExec
// handles the rest): a process that runs a different binary than the one it
// was probed for is probed again.
func (c *Container) recheckTlsAfterExec(p *Process) {
	if !p.goTlsUprobesChecked || time.Since(p.tlsExeCheckedAt) < tlsExeRecheckInterval {
		return
	}
	p.tlsExeCheckedAt = time.Now()
	exe, err := exeIdentityOf(p.Pid)
	if err != nil || exe == p.tlsExe {
		return
	}
	c.resetTlsForNewImage(p)
}

// resetTlsForNewImage forgets what was probed for the process's previous
// image: those probes point into a binary the process no longer runs.
func (c *Container) resetTlsForNewImage(p *Process) {
	p.dropUprobes()
	if p.golang() {
		c.registry.tracer.ReleaseGoTLSOffsets(p.Pid)
	}
	p.tlsAttached = false
	p.goTlsUprobesChecked = false
	p.openSslUprobesChecked = false
	p.openSslChecks = 0
	p.openSslLastCheck = time.Time{}
}

func countTLSAttach(lib string, result ebpftracer.TLSAttachResult) {
	if result != ebpftracer.TLSAttachNotApplicable {
		TLSAttachTotal.WithLabelValues(lib, string(result)).Inc()
	}
}

func resolveFd(info *proc.FdInfo) (mntId string, logPath string) {
	if info == nil {
		return
	}
	switch {
	case info.Flags&os.O_WRONLY == 0 && info.Flags&os.O_RDWR == 0,
		!strings.HasPrefix(info.Dest, "/"),
		strings.HasPrefix(info.Dest, "/proc/"),
		strings.HasPrefix(info.Dest, "/dev/"),
		strings.HasPrefix(info.Dest, "/sys/"),
		strings.HasSuffix(info.Dest, "(deleted)"):
		return
	}
	mntId = info.MntId

	if info.Flags&os.O_WRONLY != 0 {
		cleaned := filepath.Clean(info.Dest)
		if strings.HasPrefix(cleaned, "/var/log/") &&
			!strings.HasPrefix(cleaned, "/var/log/pods/") &&
			!strings.HasPrefix(cleaned, "/var/log/containers/") &&
			!strings.HasPrefix(cleaned, "/var/log/journal/") {
			logPath = cleaned
		}
	}
	return
}

func (c *Container) counter(desc *prometheus.Desc, value float64, labelValues ...string) prometheus.Metric {
	allLabels := make([]string, 0, len(c.constLabels)+len(labelValues))
	allLabels = append(allLabels, c.constLabels...)
	allLabels = append(allLabels, labelValues...)
	return prometheus.MustNewConstMetric(desc, prometheus.CounterValue, value, allLabels...)
}

func (c *Container) gauge(desc *prometheus.Desc, value float64, labelValues ...string) prometheus.Metric {
	allLabels := make([]string, 0, len(c.constLabels)+len(labelValues))
	allLabels = append(allLabels, c.constLabels...)
	allLabels = append(allLabels, labelValues...)
	return prometheus.MustNewConstMetric(desc, prometheus.GaugeValue, value, allLabels...)
}

// sampleValue renders a log sample stored in c.logSamples as a metric label.
//
// The map only ever holds strings, but this is a metric-collection path that
// runs on every scrape: a type confusion here should degrade the label, not
// take the agent down.
func sampleString(v interface{}) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

// logFilesScanInterval bounds how often findLogFiles runs for a process: one
// that opens its log for every write (PHP's error_log, a shell's >>) would
// otherwise have all its fds read on every write.
const logFilesScanInterval = 10 * time.Second

func (c *Container) logFilesScanDue(pid uint32) bool {
	c.lock.Lock()
	defer c.lock.Unlock()
	p := c.processes[pid]
	if p == nil {
		return true
	}
	now := time.Now()
	if now.Sub(p.logFilesScannedAt) < logFilesScanInterval {
		return false
	}
	p.logFilesScannedAt = now
	return true
}

func findLogFiles(pid uint32) []string {
	fds, err := proc.ReadFds(pid)
	if err != nil {
		return nil
	}
	var res []string
	for _, fd := range fds {
		if !strings.HasPrefix(fd.Dest, "/var/log/") {
			continue
		}
		if _, logPath := resolveFd(proc.GetFdInfo(pid, fd.Fd)); logPath != "" {
			res = append(res, logPath)
		}
	}
	return res
}
