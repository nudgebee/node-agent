package logs

import (
	"context"
	"slices"
	"sync"
	"testing"
	"time"

	sdk "github.com/agoda-com/opentelemetry-logs-go/sdk/logs"
	"github.com/coreos/go-systemd/v22/sdjournal"
	"github.com/coroot/coroot-node-agent/flags"
	"github.com/nudgebee/logparser"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// recordExporter keeps the records it exports.
type recordExporter struct {
	mu      sync.Mutex
	records []sdk.ReadableLogRecord
}

func (e *recordExporter) Export(_ context.Context, records []sdk.ReadableLogRecord) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.records = append(e.records, records...)
	return nil
}

func (e *recordExporter) Shutdown(context.Context) error { return nil }

func (e *recordExporter) got() []sdk.ReadableLogRecord {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Clone(e.records)
}

func journalFields(transport, unit, priority string) map[string]string {
	return map[string]string{
		sdjournal.SD_JOURNAL_FIELD_TRANSPORT:    transport,
		sdjournal.SD_JOURNAL_FIELD_SYSTEMD_UNIT: unit,
		sdjournal.SD_JOURNAL_FIELD_PRIORITY:     priority,
	}
}

func newTestJournaldReader() *JournaldReader {
	return &JournaldReader{subscribers: map[string]journaldSubscriber{}, node: newNodeLogs()}
}

func dispatchLine(r *JournaldReader, fields map[string]string, line string) {
	r.dispatch(fields, logparser.LogEntry{Timestamp: time.Now(), Content: line, Level: entryLevel(fields)})
}

func TestNodeLogSource(t *testing.T) {
	assert.Equal(t, "kernel", nodeLogSource(journalFields("kernel", "", "3")))
	assert.Equal(t, "kubelet", nodeLogSource(journalFields("stdout", "kubelet.service", "6")))
	assert.Equal(t, "k3s", nodeLogSource(journalFields("stdout", "k3s-agent.service", "6")))
	assert.Empty(t, nodeLogSource(journalFields("stdout", "nginx.service", "6")))
	assert.Empty(t, nodeLogSource(journalFields("syslog", "", "6")))
}

func TestEntryLevel(t *testing.T) {
	assert.Equal(t, logparser.LevelError, entryLevel(journalFields("kernel", "", "3")))
	assert.Equal(t, logparser.LevelInfo, entryLevel(journalFields("kernel", "", "6")))
	assert.Equal(t, logparser.LevelUnknown, entryLevel(journalFields("stdout", "kubelet.service", "6")), "journald's default")
	assert.Equal(t, logparser.LevelWarning, entryLevel(journalFields("stdout", "kubelet.service", "4")), "set by the line's <4> prefix")
}

// Kernel, kubelet and runtime messages are exported under the node's service name,
// with the severity they were logged with, and counted by source.
func TestNodeLogs(t *testing.T) {
	exp := &recordExporter{}
	withDelivery(t, exp, "")
	prev := *flags.NodeName
	*flags.NodeName = "node-a"
	t.Cleanup(func() { *flags.NodeName = prev })

	r := newTestJournaldReader()
	dispatchLine(r, journalFields("kernel", "", "3"), "INFO: task kworker/1:2:4242 blocked for more than 120 seconds.")
	dispatchLine(r, journalFields("stdout", "kubelet.service", "6"), `E1228 10:00:00.000000    1234 kubelet.go:2345] "Error syncing pod"`)
	dispatchLine(r, journalFields("stdout", "nginx.service", "6"), "not a node log")

	require.Eventually(t, func() bool { return len(exp.got()) == 2 }, 10*time.Second, 20*time.Millisecond)

	bySource := map[string]sdk.ReadableLogRecord{}
	for _, rec := range exp.got() {
		res := attrMap(rec.Resource().Attributes())
		assert.Equal(t, []string{"/node"}, res["service.name"])
		assert.Equal(t, []string{"node-a"}, res["k8s.node.name"])
		assert.Equal(t, "error", *rec.SeverityText())
		source := attrMap(*rec.Attributes())["log.source"]
		require.Len(t, source, 1)
		bySource[source[0]] = rec
	}
	assert.Contains(t, bodyOf(bySource["kernel"]), "blocked for more than 120 seconds")
	assert.Contains(t, bodyOf(bySource["kubelet"]), "Error syncing pod")

	counters := r.NodeLogCounters()
	assert.Len(t, counters, 2)
	for _, source := range []string{"kernel", "kubelet"} {
		require.Len(t, counters[source], 1)
		assert.Equal(t, logparser.LevelError, counters[source][0].Level)
		assert.Equal(t, 1, counters[source][0].Messages)
	}
}

// A unit tracked as a container has its logs exported as that container's only.
func TestNodeLogsSkipTrackedUnits(t *testing.T) {
	r := newTestJournaldReader()
	ch := make(chan logparser.LogEntry, 1)
	require.NoError(t, r.Subscribe("containerd.service", ch))
	dispatchLine(r, journalFields("stdout", "containerd.service", "6"), "first")
	assert.Equal(t, "first", (<-ch).Content)
	assert.Empty(t, r.NodeLogCounters())

	r.Unsubscribe("containerd.service")
	dispatchLine(r, journalFields("stdout", "containerd.service", "6"), "second")
	assert.Contains(t, r.NodeLogCounters(), "containerd")
}

func TestNodeLogsDisabled(t *testing.T) {
	r := newTestJournaldReader()
	r.node = nil
	dispatchLine(r, journalFields("kernel", "", "3"), "message")
	assert.Nil(t, r.NodeLogCounters())
}

// One reader serves every unit and the node logs, so a subscriber that stops while an
// entry is being passed to it must not block the reader.
func TestUnsubscribeReleasesReader(t *testing.T) {
	r := newTestJournaldReader()
	require.NoError(t, r.Subscribe("nginx.service", make(chan logparser.LogEntry)))
	done := make(chan struct{})
	go func() {
		dispatchLine(r, journalFields("stdout", "nginx.service", "6"), "never received")
		close(done)
	}()
	select {
	case <-done:
		t.Fatal("the entry was dropped while the subscriber was still there")
	case <-time.After(50 * time.Millisecond):
	}
	r.Unsubscribe("nginx.service")
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the reader is still blocked")
	}
}
