package logs

import (
	"os"
	"testing"
	"time"

	"github.com/coroot/coroot-node-agent/flags"
	"github.com/nudgebee/logparser"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v2"
)

// withJSONFieldsAsAttributes restores the records sent before JSON lines were exported
// whole.
func withJSONFieldsAsAttributes(t *testing.T) {
	t.Helper()
	prev := *flags.LogsJsonFieldsAsAttributes
	*flags.LogsJsonFieldsAsAttributes = true
	t.Cleanup(func() { *flags.LogsJsonFieldsAsAttributes = prev })
}

// record is what one line is exported as.
type record struct {
	body     string
	severity int
	attrs    map[string][]string
	traceId  string
	spanId   string
}

// exportLines passes lines through a parser made as a container's is, and the emitter.
func exportLines(t *testing.T, lines ...string) []record {
	t.Helper()
	exp := withMemExporter(t, "node-a")
	emit := OtelLogEmitter("/system.slice/web.service", nil, nil)
	emitted := make(chan struct{}, len(lines))
	ch := make(chan logparser.LogEntry, len(lines))
	parser := logparser.NewParser(ch, nil, func(ts time.Time, level logparser.Level, hash, msg string, attrs map[string]string, stream string, offset int64) {
		emit(ts, level, hash, msg, attrs, stream, offset)
		emitted <- struct{}{}
	}, 10*time.Millisecond, 100, true, nil, logparser.SensitiveConfig{}, ParserOptions()...)
	t.Cleanup(parser.Stop)
	var out []record
	for _, line := range lines {
		ch <- logparser.LogEntry{Timestamp: time.Now(), Content: line, Level: logparser.LevelUnknown, Stream: "stdout"}
		select {
		case <-emitted:
		case <-time.After(5 * time.Second):
			t.Fatalf("not emitted: %s", line)
		}
		r := exp.records[len(exp.records)-1]
		got := record{body: r.Body().(string), severity: int(*r.SeverityNumber()), attrs: attrMap(*r.Attributes())}
		if r.TraceId() != nil {
			got.traceId = r.TraceId().String()
		}
		if r.SpanId() != nil {
			got.spanId = r.SpanId().String()
		}
		out = append(out, got)
	}
	return out
}

// testdata/json_lines.yaml is a copy of the api-server's
// (observability/providers/otel_clickhouse/testdata in nudgebee-enterprise), whose tests
// store each line as the record it lists and compare `| json` queries with Loki's.
// This checks that the agent does send that record.
func TestJSONLinesAreExportedWhole(t *testing.T) {
	b, err := os.ReadFile("testdata/json_lines.yaml")
	require.NoError(t, err)
	var f struct {
		Lines []struct {
			ID       string `yaml:"id"`
			Line     string `yaml:"line"`
			Severity int    `yaml:"severity_number"`
		} `yaml:"lines"`
	}
	require.NoError(t, yaml.Unmarshal(b, &f))
	checked := 0
	for _, l := range f.Lines {
		if l.Line == "" { // another sender's record
			continue
		}
		checked++
		r := exportLines(t, l.Line)[0]
		assert.Equal(t, l.Line, r.body, l.ID)
		assert.Equal(t, l.Severity, r.severity, l.ID)
		assert.ElementsMatch(t, []string{"pattern.hash", "log.iostream"}, keys(r.attrs), l.ID)
	}
	assert.Greater(t, checked, 10)
}

func keys(m map[string][]string) []string {
	var ks []string
	for k := range m {
		ks = append(ks, k)
	}
	return ks
}

// The trace context is still read from the line's fields, and stays in its body too.
func TestJSONLineTraceContext(t *testing.T) {
	const traced = `{"level":"error","msg":"db down","trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","span_id":"00f067aa0ba902b7","user":"alice"}`
	r := exportLines(t, traced)[0]
	assert.Equal(t, traced, r.body)
	assert.Equal(t, "4bf92f3577b34da6a3ce929d0e0e4736", r.traceId)
	assert.Equal(t, "00f067aa0ba902b7", r.spanId)
	assert.NotContains(t, r.attrs, "user")

	withJSONFieldsAsAttributes(t)
	r = exportLines(t, traced)[0]
	assert.Equal(t, "db down", r.body)
	assert.Equal(t, "4bf92f3577b34da6a3ce929d0e0e4736", r.traceId)
	assert.Equal(t, []string{"alice"}, r.attrs["user"])
}
