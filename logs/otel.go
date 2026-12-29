package logs

import (
	"context"
	"encoding/binary"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	otel "github.com/agoda-com/opentelemetry-logs-go"
	"github.com/agoda-com/opentelemetry-logs-go/exporters/otlp/otlplogs"
	"github.com/agoda-com/opentelemetry-logs-go/exporters/otlp/otlplogs/otlplogshttp"
	otelLogs "github.com/agoda-com/opentelemetry-logs-go/logs"
	sdk "github.com/agoda-com/opentelemetry-logs-go/sdk/logs"
	"github.com/coroot/coroot-node-agent/common"
	"github.com/coroot/coroot-node-agent/flags"
	"github.com/nudgebee/logparser"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/sdk/resource"
	semconv "go.opentelemetry.io/otel/semconv/v1.18.0"
	"go.opentelemetry.io/otel/trace"
	"golang.org/x/time/rate"
	"k8s.io/klog/v2"
)

var (
	otelLogger otelLogs.Logger
	retrying   *retryingExporter
	// nodeName is set on every Kubernetes container's records as k8s.node.name, and
	// on the node logs if onKubernetes.
	nodeName     string
	onKubernetes bool
)

// ownerRefresh is how often a container whose pod's owners are not all known looks
// them up again. They can resolve late: the resolver may not have indexed the pod
// yet, or a CronJob's pod may be known before its Job.
const ownerRefresh = time.Minute

// K8sContainer labels a Kubernetes container's records with the attributes log
// queries filter on: k8s.namespace.name, k8s.pod.name, k8s.container.name,
// k8s.node.name and k8s.<kind>.name of the pod's owners.
type K8sContainer struct {
	Namespace string
	Pod       string
	Container string
	// Owners returns the pod's owners, its controller first; nil means none can be
	// known. complete means a later call returns nothing more. With cacheOnly it
	// must not wait for the API server.
	Owners func(cacheOnly bool) (owners []common.PodOwner, complete bool)

	owners         []common.PodOwner
	ownersComplete bool
	ownersAt       time.Time
	res            *resource.Resource
}

// ownerAttrKeys are the owner kinds with a semantic-convention attribute that log
// queries read as the workload. Any other owner (ReplicaSet, Rollout, an
// operator's custom object) sets none; with no owner in this list, queries fall
// back to the pod name.
var ownerAttrKeys = map[string]attribute.Key{
	"Deployment":  semconv.K8SDeploymentNameKey,
	"StatefulSet": semconv.K8SStatefulSetNameKey,
	"DaemonSet":   semconv.K8SDaemonSetNameKey,
	"CronJob":     semconv.K8SCronJobNameKey,
	"Job":         semconv.K8SJobNameKey,
}

// lookUpOwners asks for the pod's owners until the answer is complete, which is
// then final: owners don't change while a container runs, and a finished Job's pod
// can be gone before its last lines are sent. An incomplete answer only ever adds
// owners.
func (k *K8sContainer) lookUpOwners(cacheOnly bool) {
	if k.Owners == nil || k.ownersComplete {
		return
	}
	owners, complete := k.Owners(cacheOnly)
	if complete || len(owners) > len(k.owners) {
		k.owners, k.res = owners, nil
	}
	k.ownersComplete = complete
}

// resource is the resource of a record emitted at now: base plus the Kubernetes
// attributes. It is built once, and again only when more owners become known.
// Called from the container's parser goroutine only.
func (k *K8sContainer) resource(base []attribute.KeyValue, now time.Time) *resource.Resource {
	if now.Sub(k.ownersAt) >= ownerRefresh {
		k.lookUpOwners(false)
		k.ownersAt = now
	}
	if k.res != nil {
		return k.res
	}
	attrs := append(slices.Clip(base),
		semconv.K8SNamespaceName(k.Namespace),
		semconv.K8SPodName(k.Pod),
		semconv.K8SContainerName(k.Container),
	)
	if nodeName != "" {
		attrs = append(attrs, semconv.K8SNodeName(nodeName))
	}
	// From the top down: the last value of a repeated key is kept, so of two owners
	// of one kind (a circular chain) the one nearest the pod is.
	for _, owner := range slices.Backward(k.owners) {
		if key, ok := ownerAttrKeys[owner.Kind]; ok && owner.Name != "" {
			attrs = append(attrs, key.String(owner.Name))
		}
	}
	k.res = resource.NewSchemaless(attrs...)
	return k.res
}

// PatternExtractionRateLimiter caps, per log source, how many warning and
// error messages per second get a log pattern extracted (nil: unlimited).
func PatternExtractionRateLimiter() *rate.Limiter {
	limit := *flags.LogPatternExtractionLimit
	if limit <= 0 {
		return nil
	}
	// At least 1: with a burst of 0 the limiter rejects every event, so a
	// limit below 0.1/s would turn pattern extraction off entirely.
	return rate.NewLimiter(rate.Limit(limit), max(1, int(limit*10)))
}

// setNode sets the node name of exported records: the host name if none is configured.
func setNode(hostname string, kubernetes bool) {
	nodeName = *flags.NodeName
	if nodeName == "" {
		nodeName = hostname
	}
	onKubernetes = kubernetes
}

func Init(machineId, hostname, version string, kubernetes bool) {
	endpointUrl := *flags.LogsEndpoint
	if endpointUrl == nil {
		klog.Infoln("no OpenTelemetry logs collector endpoint configured")
		return
	}
	klog.Infoln("OpenTelemetry logs collector endpoint:", endpointUrl.String())
	setNode(hostname, kubernetes)
	if file := *flags.LogsPositionsFile; file != "" {
		p, err := loadPositions(file, *flags.LogsMaxPositionAge)
		if err != nil {
			klog.Warningln(err)
		}
		if p != nil {
			savedPositions = p
			klog.Infoln("log positions file:", file)
			go savePositionsEvery(positionsSaveInterval)
		}
	}
	loggerProvider := startDelivery(newExporter(endpointUrl), resource.NewWithAttributes(
		semconv.SchemaURL,
		semconv.ServiceName("nudgebee-node-agent"),
		semconv.HostName(hostname),
		semconv.HostID(machineId),
	))
	otel.SetLoggerProvider(loggerProvider)
	otelLogger = loggerProvider.Logger("nudgebee-node-agent", otelLogs.WithInstrumentationVersion(version))
}

// newExporter sends records to the OTLP/HTTP logs endpoint u.
func newExporter(u *url.URL) sdk.LogRecordExporter {
	path := u.Path
	if path == "" {
		path = "/"
	}
	opts := []otlplogshttp.Option{
		otlplogshttp.WithEndpoint(u.Host),
		otlplogshttp.WithURLPath(path),
		otlplogshttp.WithHeaders(common.AuthHeaders()),
		// The exporter sends each record with its own copy of its container's
		// resource, which compresses well.
		otlplogshttp.WithCompression(otlplogshttp.GzipCompression),
		// 429 and 503 (the collector shedding load) are retried for as long as they last.
		otlplogshttp.WithRetry(otlplogshttp.RetryConfig{
			Enabled:         true,
			InitialInterval: time.Second,
			MaxInterval:     maxRetryInterval,
			MaxElapsedTime:  0,
		}),
	}
	if u.Scheme != "https" {
		opts = append(opts, otlplogshttp.WithInsecure())
	} else {
		opts = append(opts, otlplogshttp.WithTLSClientConfig(common.TlsConfig()))
	}
	exporter, _ := otlplogs.NewExporter(context.Background(), otlplogs.WithClient(otlplogshttp.NewClient(opts...)))
	return exporter
}

// startDelivery tracks the delivery of every record exported through exporter (see
// delivery) and returns the provider to emit them with.
func startDelivery(exporter sdk.LogRecordExporter, res *resource.Resource) *sdk.LoggerProvider {
	dlv = newDelivery()
	retrying = newRetryingExporter(exporter, dlv)
	return sdk.NewLoggerProvider(
		sdk.WithBatcher(retrying,
			sdk.WithMaxQueueSize(queueSize),
			sdk.WithBlocking(),
			// retrying retries until delivered; Shutdown stops it.
			sdk.WithExportTimeout(0),
		),
		sdk.WithResource(res),
	)
}

const positionsSaveInterval = 10 * time.Second

func savePositionsEvery(interval time.Duration) {
	for range time.Tick(interval) {
		if err := savedPositions.save(); err != nil {
			klog.Warningln("failed to save log positions:", err)
		}
	}
}

// flushGrace lets every parser pass on the message it is still collecting once its
// reader stops: a multiline message is passed on 1-2 s after its last line, and a
// split line's parts are joined for up to as long again. Anything still held after
// it is read again on the next start.
var flushGrace = 4 * time.Second

// Shutdown stops reading log files, waits up to timeout for the records already
// read to be delivered, and saves how far each file was delivered. Lines read but
// not delivered by then are read again on the next start.
func Shutdown(timeout time.Duration) {
	if dlv == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	start := time.Now()
	dlv.stopReading()
	select {
	case <-time.After(flushGrace):
	case <-ctx.Done():
	}
	if dlv.drain(ctx) {
		klog.Infof("delivered all read log records in %s", time.Since(start).Round(time.Millisecond))
	} else {
		klog.Warningf("%d log records were not delivered within %s; their lines are read again on the next start", dlv.pendingCount(), timeout)
	}
	if err := savedPositions.save(); err != nil {
		klog.Warningln("failed to save log positions:", err)
	}
	retrying.stop()
}

const (
	traceIdKey = "traceid"
	spanIdKey  = "spanid"
)

var (
	traceIdKeys = []string{traceIdKey, "trace_id", "trace-id", "trace.id"}
	spanIdKeys  = []string{spanIdKey, "span_id", "span-id", "span.id"}
)

func normalizeTraceContextKey(k string) string {
	k = strings.ToLower(k)
	switch k {
	case "@tr":
		return traceIdKey
	case "@sp":
		return spanIdKey
	}
	if strings.Contains(k, "parent") { // e.g. parent_span_id is not the record's span id
		return ""
	}
	for _, s := range traceIdKeys {
		if k == s || strings.HasSuffix(k, "."+s) {
			return traceIdKey
		}
	}
	for _, s := range spanIdKeys {
		if k == s || strings.HasSuffix(k, "."+s) {
			return spanIdKey
		}
	}
	return ""
}

const patternHashKey = "pattern.hash"

// logIostreamKey is the semantic-convention record attribute for the stream a line
// was written to ("stdout" / "stderr").
const logIostreamKey = attribute.Key("log.iostream")

// ParserOptions are the options every container's log parser is made with. A JSON line
// is exported as it was written, so a query can read its fields under their own names,
// as it would from Loki.
func ParserOptions() []logparser.Option {
	if *flags.LogsJsonFieldsAsAttributes {
		return nil
	}
	return []logparser.Option{logparser.WithRawBody()}
}

// logRecordAttrs returns a record's attributes and the trace context its line carries.
// The line's own fields stay in its body, and are attributes too only with
// logs-json-fields-as-attributes.
func logRecordAttrs(patternHash string, attributes map[string]string) ([]attribute.KeyValue, *trace.TraceID, *trace.SpanID) {
	var traceId *trace.TraceID
	var spanId *trace.SpanID
	var spanIdAttr string
	// By default the body is the raw line, so its fields are not copied here:
	// only the pattern hash, and log.iostream, which the caller appends.
	keep := *flags.LogsJsonFieldsAsAttributes
	n := 2
	if keep {
		n = len(attributes) + 2
	}
	attrs := make([]attribute.KeyValue, 0, n)
	attrs = append(attrs, attribute.Key(patternHashKey).String(patternHash))
	for k, v := range attributes {
		if k == patternHashKey { // the agent's own; a duplicate key would hide it
			continue
		}
		switch normalizeTraceContextKey(k) {
		case traceIdKey:
			if traceId == nil {
				if id, ok := parseTraceId(k, v); ok {
					traceId = &id
					continue
				}
			}
		case spanIdKey:
			if spanId == nil {
				if id, ok := parseSpanId(k, v); ok {
					spanId, spanIdAttr = &id, k
					continue
				}
			}
		}
		if keep {
			attrs = append(attrs, attribute.Key(k).String(v))
		}
	}
	if spanId != nil && traceId == nil { // a span id means nothing without its trace
		if keep {
			attrs = append(attrs, attribute.Key(spanIdAttr).String(attributes[spanIdAttr]))
		}
		spanId = nil
	}
	return attrs, traceId, spanId
}

// parseTraceId parses a trace id. Datadog's log injection writes dd.trace_id
// as a decimal 64-bit number unless 128-bit ids are logged, as 32 hex
// characters; the decimal form is the lower half of the OpenTelemetry id.
func parseTraceId(k, v string) (trace.TraceID, bool) {
	if isDatadogKey(k) {
		if n, err := strconv.ParseUint(v, 10, 64); err == nil {
			var id trace.TraceID
			binary.BigEndian.PutUint64(id[8:], n)
			return id, n != 0
		}
	}
	id, err := trace.TraceIDFromHex(strings.ToLower(v))
	return id, err == nil
}

// parseSpanId parses a span id, which Datadog's log injection (dd.span_id)
// writes as a decimal number and everything else as hex.
func parseSpanId(k, v string) (trace.SpanID, bool) {
	if isDatadogKey(k) {
		n, err := strconv.ParseUint(v, 10, 64)
		if err != nil || n == 0 {
			return trace.SpanID{}, false
		}
		var id trace.SpanID
		binary.BigEndian.PutUint64(id[:], n)
		return id, true
	}
	id, err := trace.SpanIDFromHex(strings.ToLower(v))
	return id, err == nil
}

func isDatadogKey(k string) bool {
	return strings.HasPrefix(strings.ToLower(k), "dd.")
}

// OtelLogEmitter exports a container's messages. A record's time is the line's own
// (the container runtime's, when the source records it); ObservedTimestamp is when
// the agent emits it, at most a multiline timeout or so after reading it. k8s labels
// a Kubernetes container's records; nil for others. src is the file the messages are
// read from, whose position advances as their records are delivered; nil for other
// sources (journald).
func OtelLogEmitter(containerId string, k8s *K8sContainer, src *Source) logparser.OnMsgCallbackF {
	if otelLogger == nil {
		return nil
	}
	base := []attribute.KeyValue{
		semconv.ServiceName(common.ContainerIdToOtelServiceName(containerId)),
		semconv.ContainerID(containerId),
	}
	if k8s != nil {
		// Now rather than at the first record, which comes at least a second after its
		// line: a short Job and its pod can be deleted by then. Only from the cache,
		// because the registry's lock is held here. The first record asks again if
		// this did not find everything.
		k8s.lookUpOwners(true)
	}
	// Outside Kubernetes, every record has the same resource.
	res := resource.NewSchemaless(base...)
	return recordEmitter(func(now time.Time) *resource.Resource {
		if k8s != nil {
			return k8s.resource(base, now)
		}
		return res
	}, src)
}

// recordEmitter exports messages with the resource resourceAt returns for the time
// they are emitted at, and extra as attributes of every record. src is as in
// OtelLogEmitter.
func recordEmitter(resourceAt func(now time.Time) *resource.Resource, src *Source, extra ...attribute.KeyValue) logparser.OnMsgCallbackF {
	return func(ts time.Time, level logparser.Level, patternHash string, msg string, attributes map[string]string, stream string, offset int64) {
		body := stripANSI(msg)
		// The parser reads the line as written, so a coloured level word
		// (ESC[31mERROR ESC[0m) is not one to it. The stored line has no colour:
		// guess again from that, so the record's severity says what the line shows.
		if level == logparser.LevelUnknown && body != msg {
			level = logparser.GuessLevel(body)
		}
		severityText := level.String()
		severityNumber := otelLogs.UNSPECIFIED
		switch level {
		case logparser.LevelCritical:
			severityNumber = otelLogs.FATAL
		case logparser.LevelError:
			severityNumber = otelLogs.ERROR
		case logparser.LevelWarning:
			severityNumber = otelLogs.WARN
		case logparser.LevelInfo:
			severityNumber = otelLogs.INFO
		case logparser.LevelDebug:
			severityNumber = otelLogs.DEBUG
		}

		attrs, traceId, spanId := logRecordAttrs(patternHash, attributes)
		if stream != "" {
			// The runtime's stream replaces a parsed field of the same name, since a
			// duplicate key would leave either one read.
			attrs = slices.DeleteFunc(attrs, func(a attribute.KeyValue) bool { return a.Key == logIostreamKey })
			attrs = append(attrs, logIostreamKey.String(stream))
		}
		attrs = append(attrs, extra...)

		now := time.Now()

		record := otelLogs.NewLogRecord(otelLogs.LogRecordConfig{
			Timestamp:         &ts,
			ObservedTimestamp: now,
			TraceId:           traceId,
			SpanId:            spanId,
			SeverityText:      &severityText,
			SeverityNumber:    &severityNumber,
			Body:              &body,
			Resource:          resourceAt(now), // schemaless, so merging it into the provider's never fails and drops the record
			Attributes:        &attrs,
		})
		if dlv == nil {
			otelLogger.Emit(record)
			return
		}
		dlv.emit(src, offset, len(msg), func() { otelLogger.Emit(record) })
	}
}

// ansiEscape matches a terminal escape sequence: a CSI one such as the colour
// codes ESC[2m … ESC[0m that coloured loggers write, an OSC one (a hyperlink or
// a window title), or a two-byte one (ESC and one of @ to Z, \ ] ^ _).
var ansiEscape = regexp.MustCompile(`\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\\]^_])`)

// stripANSI removes terminal escape sequences from a log message, which the
// log screens would otherwise show as raw text ([2m…[0m). The text they wrap
// stays.
func stripANSI(msg string) string {
	if !strings.Contains(msg, "\x1b") {
		return msg
	}
	return ansiEscape.ReplaceAllString(msg, "")
}
