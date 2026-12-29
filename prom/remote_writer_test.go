package prom

import (
	"fmt"
	"strings"
	"testing"

	"github.com/prometheus/prometheus/prompb"
	"github.com/stretchr/testify/assert"
)

func TestSplitWriteRequest(t *testing.T) {
	const maxSize = 10_000
	wr := &prompb.WriteRequest{Metadata: []prompb.MetricMetadata{{MetricFamilyName: "m"}}}
	for i := range 1000 {
		wr.Timeseries = append(wr.Timeseries, prompb.TimeSeries{
			Labels:  []prompb.Label{{Name: "__name__", Value: "m"}, {Name: "id", Value: fmt.Sprint(i)}},
			Samples: []prompb.Sample{{Value: float64(i), Timestamp: 1}},
		})
	}
	// larger than maxSize on its own
	wr.Timeseries[500].Labels[1].Value = strings.Repeat("x", 2*maxSize)

	parts := splitWriteRequest(wr, maxSize)
	assert.Greater(t, len(parts), 3)
	var got []prompb.TimeSeries
	for i, p := range parts {
		if len(p.Timeseries) > 1 {
			// each series takes a few bytes more than its own size
			assert.Less(t, p.Size(), maxSize+4*len(p.Timeseries))
		}
		assert.NotEmpty(t, p.Timeseries)
		assert.Equal(t, i == 0, len(p.Metadata) > 0)
		got = append(got, p.Timeseries...)
	}
	assert.Equal(t, wr.Timeseries, got)

	assert.Equal(t, []*prompb.WriteRequest{wr}, splitWriteRequest(wr, wr.Size()))
}
