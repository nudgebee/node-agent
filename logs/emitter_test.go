package logs

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	otel "github.com/agoda-com/opentelemetry-logs-go"
	otelLogs "github.com/agoda-com/opentelemetry-logs-go/logs"
	sdk "github.com/agoda-com/opentelemetry-logs-go/sdk/logs"
	"github.com/coroot/coroot-node-agent/common"
	"github.com/coroot/coroot-node-agent/flags"
	"github.com/nudgebee/logparser"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/attribute"
)

type memExporter struct{ records []sdk.ReadableLogRecord }

func (e *memExporter) Export(_ context.Context, records []sdk.ReadableLogRecord) error {
	e.records = append(e.records, records...)
	return nil
}

func (e *memExporter) Shutdown(context.Context) error { return nil }

func withMemExporter(t *testing.T, node string) *memExporter {
	t.Helper()
	exp := &memExporter{}
	provider := sdk.NewLoggerProvider(sdk.WithSyncer(exp))
	prevLogger, prevNode := otelLogger, nodeName
	otelLogger, nodeName = provider.Logger("test"), node
	t.Cleanup(func() { otelLogger, nodeName = prevLogger, prevNode })
	return exp
}

// A Kubernetes container's records carry the attributes log queries filter on, the
// line's own time, and its stream.
func TestOtelLogEmitterKubernetesRecord(t *testing.T) {
	withJSONFieldsAsAttributes(t)
	exp := withMemExporter(t, "node-a")
	ownerCalls := 0
	k8s := &K8sContainer{
		Namespace: "shop", Pod: "checkout-7d9f8b6c4-x2x9q", Container: "app",
		Owners: func(bool) ([]common.PodOwner, bool) {
			ownerCalls++
			return []common.PodOwner{{Kind: "ReplicaSet", Name: "checkout-7d9f8b6c4"}, {Kind: "Deployment", Name: "checkout"}}, true
		},
	}
	emit := OtelLogEmitter("/k8s/shop/checkout-7d9f8b6c4-x2x9q/app", k8s, nil)
	require.NotNil(t, emit)

	lineTime := time.Date(2026, 10, 19, 10, 0, 0, 0, time.UTC)
	emit(lineTime, logparser.LevelError, "h1", "connection refused", map[string]string{"order": "1"}, "stderr", 0)
	require.Len(t, exp.records, 1)
	r := exp.records[0]

	require.NotNil(t, r.Timestamp())
	assert.Equal(t, lineTime, *r.Timestamp(), "the line's own time")
	assert.True(t, r.ObservedTimestamp().After(lineTime), "when the agent emitted it")

	res := attrMap(r.Resource().Attributes())
	assert.Equal(t, []string{"shop"}, res["k8s.namespace.name"])
	assert.Equal(t, []string{"checkout-7d9f8b6c4-x2x9q"}, res["k8s.pod.name"])
	assert.Equal(t, []string{"app"}, res["k8s.container.name"])
	assert.Equal(t, []string{"node-a"}, res["k8s.node.name"])
	assert.Equal(t, []string{"checkout"}, res["k8s.deployment.name"])
	assert.Equal(t, []string{"/k8s/shop/checkout"}, res["service.name"], "the agent's service name, as on its traces")
	assert.Equal(t, []string{"/k8s/shop/checkout-7d9f8b6c4-x2x9q/app"}, res["container.id"])

	attrs := attrMap(*r.Attributes())
	assert.Equal(t, []string{"stderr"}, attrs["log.iostream"])
	assert.Equal(t, []string{"1"}, attrs["order"])

	// A parsed field named log.iostream gives way to the runtime's stream.
	emit(lineTime, logparser.LevelInfo, "h2", "ok", map[string]string{"log.iostream": "app-value"}, "stdout", 0)
	require.Len(t, exp.records, 2)
	assert.Equal(t, []string{"stdout"}, attrMap(*exp.records[1].Attributes())["log.iostream"])
	assert.Equal(t, res, attrMap(exp.records[1].Resource().Attributes()), "the container's resource, reused")
	assert.Equal(t, 1, ownerCalls)
}

// Init's exporter gzips its requests, since every record carries a copy of its
// container's resource.
func TestInitGzipsRequests(t *testing.T) {
	encodings := make(chan string, 8)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		encodings <- r.Header.Get("Content-Encoding")
	}))
	defer srv.Close()
	endpoint, err := url.Parse(srv.URL + "/v1/logs")
	require.NoError(t, err)
	prevEndpoint, prevLogger, prevNode := *flags.LogsEndpoint, otelLogger, nodeName
	prevDlv, prevRetrying := dlv, retrying
	*flags.LogsEndpoint = endpoint
	t.Cleanup(func() {
		*flags.LogsEndpoint, otelLogger, nodeName = prevEndpoint, prevLogger, prevNode
		dlv, retrying = prevDlv, prevRetrying
	})

	Init("machine-id", "host-a", "test", false)
	provider, ok := otel.GetLoggerProvider().(*sdk.LoggerProvider)
	require.True(t, ok)
	t.Cleanup(func() { _ = provider.Shutdown(context.Background()) })
	OtelLogEmitter("/system.slice/k3s.service", nil, nil)(time.Now(), logparser.LevelInfo, "", "started", nil, "", 0)
	require.NoError(t, provider.ForceFlush(context.Background()))

	select {
	case encoding := <-encodings:
		assert.Equal(t, "gzip", encoding)
	case <-time.After(5 * time.Second):
		t.Fatal("no export request")
	}
}

// A JSON line without a level key is exported without a severity, however its keys
// are named: an access log's "error":"" on a request that succeeded is not an error.
// A level key, or a level word in a plain-text line, still sets one.
func TestParsedRecordSeverity(t *testing.T) {
	exp := withMemExporter(t, "node-a")
	emit := OtelLogEmitter("/system.slice/web.service", nil, nil)
	emitted := make(chan struct{}, 8)
	ch := make(chan logparser.LogEntry, 8)
	parser := logparser.NewParser(ch, nil, func(ts time.Time, level logparser.Level, hash, msg string, attrs map[string]string, stream string, offset int64) {
		emit(ts, level, hash, msg, attrs, stream, offset)
		emitted <- struct{}{}
	}, 10*time.Millisecond, 100, true, nil, logparser.SensitiveConfig{}, ParserOptions()...)
	t.Cleanup(parser.Stop)

	lines := []string{
		`{"method":"GET","uri":"/healthz","status":200,"error":""}`,
		`{"level":"error","msg":"db down"}`,
		`ERROR: connection refused`,
	}
	for _, line := range lines {
		ch <- logparser.LogEntry{Timestamp: time.Now(), Content: line, Level: logparser.LevelUnknown}
	}
	for range lines {
		select {
		case <-emitted:
		case <-time.After(5 * time.Second):
			t.Fatal("record not emitted")
		}
	}

	got := map[string]otelLogs.SeverityNumber{}
	for _, r := range exp.records {
		body, ok := r.Body().(string)
		require.True(t, ok)
		got[body] = *r.SeverityNumber()
	}
	assert.Equal(t, map[string]otelLogs.SeverityNumber{
		`{"method":"GET","uri":"/healthz","status":200,"error":""}`: otelLogs.UNSPECIFIED,
		`{"level":"error","msg":"db down"}`:                         otelLogs.ERROR,
		`ERROR: connection refused`:                                 otelLogs.ERROR,
	}, got)
}

// Containers outside Kubernetes keep the records they had, plus the stream.
func TestOtelLogEmitterOtherContainer(t *testing.T) {
	exp := withMemExporter(t, "node-a")
	emit := OtelLogEmitter("/system.slice/k3s.service", nil, nil)
	emit(time.Now(), logparser.LevelInfo, "", "started", nil, "", 0)
	emit(time.Now(), logparser.LevelInfo, "", "ready", nil, "", 0)
	require.Len(t, exp.records, 2)

	res := attrMap(exp.records[0].Resource().Attributes())
	assert.NotContains(t, res, "k8s.pod.name")
	assert.NotContains(t, res, "k8s.node.name")
	assert.Equal(t, []string{"/system.slice/k3s.service"}, res["service.name"])
	assert.Equal(t, []string{"/system.slice/k3s.service"}, res["container.id"])
	assert.NotContains(t, attrMap(*exp.records[0].Attributes()), "log.iostream")
	assert.Equal(t, res, attrMap(exp.records[1].Resource().Attributes()), "the same resource for every record")
}

// A coloured logger's escape codes are taken out of the body, which the log
// screens would otherwise show as raw [2m…[0m; the text they wrap stays.
func TestOtelLogEmitterStripsANSI(t *testing.T) {
	exp := withMemExporter(t, "node-a")
	emit := OtelLogEmitter("/system.slice/shipping.service", nil, nil)
	for _, msg := range []string{
		"\x1b[2m2026-12-15T13:12:00Z\x1b[0m \x1b[32mINFO\x1b[0m shipped order 42",
		"\x1b]8;;https://example.com\x1b\\link\x1b]8;;\x1b\\ done",
		"no colour [2m here",
	} {
		emit(time.Now(), logparser.LevelInfo, "", msg, nil, "", 0)
	}
	require.Len(t, exp.records, 3)
	var bodies []string
	for _, r := range exp.records {
		bodies = append(bodies, r.Body().(string))
	}
	assert.Equal(t, []string{
		"2026-12-15T13:12:00Z INFO shipped order 42",
		"link done",
		"no colour [2m here",
	}, bodies)
}

// A coloured line the parser left unknown takes the level its stored, uncoloured text
// shows. A level the parser found, and a line without colour, are kept.
func TestOtelLogEmitterLevelAfterANSIStrip(t *testing.T) {
	for _, c := range []struct {
		name     string
		level    logparser.Level
		msg      string
		text     string
		severity otelLogs.SeverityNumber
	}{
		{"coloured error word", logparser.LevelUnknown, "\x1b[31mERROR\x1b[0m boom", "error", otelLogs.ERROR},
		{"coloured warning word", logparser.LevelUnknown, "2026-12-23T03:31:03Z \x1b[33mWRN\x1b[0m slow request", "warning", otelLogs.WARN},
		{"coloured, no level word", logparser.LevelUnknown, "\x1b[2mGET /health 200\x1b[0m", "unknown", otelLogs.UNSPECIFIED},
		{"no colour", logparser.LevelUnknown, "request failed: ERROR boom", "unknown", otelLogs.UNSPECIFIED},
		{"level from the parser", logparser.LevelInfo, "\x1b[32mINFO\x1b[0m ERROR count is 0", "info", otelLogs.INFO},
	} {
		t.Run(c.name, func(t *testing.T) {
			exp := withMemExporter(t, "node-a")
			OtelLogEmitter("/system.slice/shipping.service", nil, nil)(time.Now(), c.level, "", c.msg, nil, "", 0)
			require.Len(t, exp.records, 1)
			r := exp.records[0]
			require.NotNil(t, r.SeverityText())
			require.NotNil(t, r.SeverityNumber())
			assert.Equal(t, c.text, *r.SeverityText())
			assert.Equal(t, c.severity, *r.SeverityNumber())
		})
	}
}

type ownersAnswer struct {
	owners   []common.PodOwner
	complete bool
}

// ownersInTurn gives each lookup the next answer, then the last one again, and
// records whether each was limited to the cache.
func ownersInTurn(cacheOnly *[]bool, answers ...ownersAnswer) func(bool) ([]common.PodOwner, bool) {
	return func(c bool) ([]common.PodOwner, bool) {
		a := answers[min(len(*cacheOnly), len(answers)-1)]
		*cacheOnly = append(*cacheOnly, c)
		return a.owners, a.complete
	}
}

// The owners are looked up when the parser starts, from the cache only: a Job and
// its pod can be deleted before the first record. A complete answer is final, so
// the last lines keep the Job's name once nothing can be looked up any more.
func TestOtelLogEmitterLooksUpOwnersFirst(t *testing.T) {
	exp := withMemExporter(t, "node-a")
	var lookups []bool
	k := &K8sContainer{Namespace: "shop", Pod: "shortjob-01-dr85h", Container: "c", Owners: ownersInTurn(&lookups,
		ownersAnswer{[]common.PodOwner{{Kind: "Job", Name: "shortjob-01"}}, true},
		ownersAnswer{nil, false}, // the pod is gone
	)}
	emit := OtelLogEmitter("/k8s/shop/shortjob-01-dr85h/c", k, nil)
	assert.Equal(t, []bool{true}, lookups, "before any record, from the cache")

	emit(time.Now(), logparser.LevelInfo, "", "done", nil, "", 0)
	k.resource(nil, time.Now().Add(time.Hour))
	assert.Equal(t, []bool{true}, lookups, "a complete answer is final")

	require.Len(t, exp.records, 1)
	res := attrMap(exp.records[0].Resource().Attributes())
	assert.Equal(t, []string{"shortjob-01"}, res["k8s.job.name"])
	assert.Equal(t, []string{"shortjob-01-dr85h"}, res["k8s.pod.name"])
}

// An incomplete answer is asked again at the first record, then every
// ownerRefresh. It adds owners and never takes one away.
func TestK8sContainerOwnersAreLookedUpAgain(t *testing.T) {
	job := common.PodOwner{Kind: "Job", Name: "nightly-29836288"}
	cronJob := common.PodOwner{Kind: "CronJob", Name: "nightly"}
	var lookups []bool
	k := &K8sContainer{Namespace: "shop", Pod: "nightly-29836288-x2x9q", Container: "c", Owners: ownersInTurn(&lookups,
		ownersAnswer{nil, false}, // the pod is not in the cache
		ownersAnswer{[]common.PodOwner{job}, false},
		ownersAnswer{nil, false},
		ownersAnswer{[]common.PodOwner{job, cronJob}, false},
		ownersAnswer{[]common.PodOwner{job, cronJob}, true},
	)}
	base := []attribute.KeyValue{attribute.String("container.id", "/k8s/shop/nightly-29836288-x2x9q/c")}
	t0 := time.Date(2026, 10, 19, 10, 0, 0, 0, time.UTC)
	k.lookUpOwners(true)

	first := k.resource(base, t0)
	assert.Equal(t, []bool{true, false}, lookups, "the first record asks again, with the API server")
	res := attrMap(first.Attributes())
	assert.Equal(t, []string{"nightly-29836288"}, res["k8s.job.name"])
	assert.NotContains(t, res, "k8s.cronjob.name")

	assert.Same(t, first, k.resource(base, t0.Add(30*time.Second)))
	assert.Len(t, lookups, 2, "not before ownerRefresh")
	assert.Same(t, first, k.resource(base, t0.Add(ownerRefresh)), "finding nothing keeps the Job")
	assert.Len(t, lookups, 3)

	more := k.resource(base, t0.Add(2*ownerRefresh))
	res = attrMap(more.Attributes())
	assert.Equal(t, []string{"nightly-29836288"}, res["k8s.job.name"])
	assert.Equal(t, []string{"nightly"}, res["k8s.cronjob.name"])
	assert.Equal(t, []string{"nightly-29836288-x2x9q"}, res["k8s.pod.name"])
	assert.Equal(t, []string{"/k8s/shop/nightly-29836288-x2x9q/c"}, res["container.id"])

	k.resource(base, t0.Add(3*ownerRefresh))
	k.resource(base, t0.Add(4*ownerRefresh))
	assert.Len(t, lookups, 5, "complete: not looked up again")
}

// Every owner with an attribute log queries read sets it, whatever owns it in
// turn; other kinds set none. Of two owners of one kind, the nearest to the pod is
// sent.
func TestK8sContainerOwnerAttributes(t *testing.T) {
	for _, c := range []struct {
		owners []common.PodOwner
		want   map[string][]string
	}{
		{[]common.PodOwner{{Kind: "Job", Name: "j"}}, map[string][]string{"k8s.job.name": {"j"}}},
		{[]common.PodOwner{{Kind: "DaemonSet", Name: "d"}}, map[string][]string{"k8s.daemonset.name": {"d"}}},
		{[]common.PodOwner{{Kind: "Job", Name: "j-1"}, {Kind: "CronJob", Name: "j"}}, map[string][]string{"k8s.job.name": {"j-1"}, "k8s.cronjob.name": {"j"}}},
		{[]common.PodOwner{{Kind: "StatefulSet", Name: "search-es"}, {Kind: "Elasticsearch", Name: "search"}}, map[string][]string{"k8s.statefulset.name": {"search-es"}}},
		{[]common.PodOwner{{Kind: "ReplicaSet", Name: "web-7d9f8b6c4"}, {Kind: "Deployment", Name: "web"}}, map[string][]string{"k8s.deployment.name": {"web"}}},
		{[]common.PodOwner{{Kind: "ReplicaSet", Name: "a"}, {Kind: "Deployment", Name: "b"}, {Kind: "Deployment", Name: "c"}}, map[string][]string{"k8s.deployment.name": {"b"}}},
		{[]common.PodOwner{{Kind: "ReplicaSet", Name: "web-7d9f8b6c4"}, {Kind: "Rollout", Name: "web"}}, map[string][]string{}},
		{[]common.PodOwner{{Kind: "Job"}}, map[string][]string{}},
		{nil, map[string][]string{}},
	} {
		k := &K8sContainer{Owners: func(bool) ([]common.PodOwner, bool) { return c.owners, true }}
		got := map[string][]string{}
		for key, v := range attrMap(k.resource(nil, time.Now()).Attributes()) {
			if key != "k8s.namespace.name" && key != "k8s.pod.name" && key != "k8s.container.name" && key != "k8s.node.name" {
				got[key] = v
			}
		}
		assert.Equal(t, c.want, got, "%v", c.owners)
	}
}
