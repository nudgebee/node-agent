package logs

import (
	"sync"
	"time"

	"github.com/coreos/go-systemd/v22/sdjournal"
	"github.com/coroot/coroot-node-agent/flags"
	"github.com/nudgebee/logparser"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/sdk/resource"
	semconv "go.opentelemetry.io/otel/semconv/v1.18.0"
)

const (
	// nodeServiceName is the service.name of node log records, and logSourceKey the
	// record attribute that names which of the sources below wrote them.
	nodeServiceName = "/node"
	logSourceKey    = attribute.Key("log.source")

	kernelLogSource = "kernel"

	nodeLogMultilineTimeout = time.Second
)

var nodeLogUnits = map[string]string{
	"kubelet.service":     "kubelet",
	"containerd.service":  "containerd",
	"crio.service":        "crio",
	"docker.service":      "docker",
	"k3s.service":         "k3s",
	"k3s-agent.service":   "k3s",
	"rke2-server.service": "rke2",
	"rke2-agent.service":  "rke2",
}

// nodeLogSource returns the node log source a journal entry is from, "" for none.
func nodeLogSource(fields map[string]string) string {
	if fields[sdjournal.SD_JOURNAL_FIELD_TRANSPORT] == "kernel" {
		return kernelLogSource
	}
	return nodeLogUnits[fields[sdjournal.SD_JOURNAL_FIELD_SYSTEMD_UNIT]]
}

type nodeLogPipeline struct {
	ch     chan logparser.LogEntry
	parser *logparser.Parser
}

// nodeLogs parses the logs of the kernel, the kubelet and the container runtime:
// one parser per source, made when its first entry arrives.
type nodeLogs struct {
	lock      sync.Mutex
	pipelines map[string]*nodeLogPipeline
}

func newNodeLogs() *nodeLogs {
	return &nodeLogs{pipelines: map[string]*nodeLogPipeline{}}
}

func (n *nodeLogs) send(source string, e logparser.LogEntry) {
	n.lock.Lock()
	p := n.pipelines[source]
	if p == nil {
		opts := ParserOptions()
		if source == kernelLogSource {
			opts = append(opts, logparser.WithWholeMessages())
		}
		ch := make(chan logparser.LogEntry)
		p = &nodeLogPipeline{
			ch:     ch,
			parser: logparser.NewParser(ch, nil, nodeLogEmitter(source), nodeLogMultilineTimeout, *flags.LogPatternsPerContainer, !*flags.DisableJsonLogParsing, PatternExtractionRateLimiter(), logparser.SensitiveConfig{}, opts...),
		}
		n.pipelines[source] = p
	}
	n.lock.Unlock()
	p.ch <- e
}

func (n *nodeLogs) counters() map[string][]logparser.LogCounter {
	n.lock.Lock()
	defer n.lock.Unlock()
	res := make(map[string][]logparser.LogCounter, len(n.pipelines))
	for source, p := range n.pipelines {
		res[source] = p.parser.GetCounters()
	}
	return res
}

// nodeLogEmitter exports the messages of a node log source, or returns nil if there
// is nowhere to export them to. The records get the node's host.name and host.id
// from the logger provider's resource, and on a Kubernetes node its k8s.node.name.
func nodeLogEmitter(source string) logparser.OnMsgCallbackF {
	if otelLogger == nil {
		return nil
	}
	attrs := []attribute.KeyValue{semconv.ServiceName(nodeServiceName)}
	if onKubernetes {
		attrs = append(attrs, semconv.K8SNodeName(nodeName))
	}
	res := resource.NewSchemaless(attrs...)
	return recordEmitter(func(time.Time) *resource.Resource { return res }, nil, logSourceKey.String(source))
}
