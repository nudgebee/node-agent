package prom

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"sort"
	"strings"
	"time"

	statuspb "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/coroot/coroot-node-agent/common"
	"github.com/coroot/coroot-node-agent/flags"
	"github.com/golang/snappy"
	"github.com/jpillora/backoff"
	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	"github.com/prometheus/common/model"
	"github.com/prometheus/prometheus/prompb"
	"github.com/prometheus/prometheus/util/fmtutil"
	"k8s.io/klog/v2"
)

const RemoteWriteTimeout = 30 * time.Second

// Receivers refuse a request over their size limit (32 MiB uncompressed in Prometheus and
// VictoriaMetrics), and a refused request is dropped, so a large scrape goes as several.
const maxWriteRequestSize = 16 << 20

// Values of --metrics-protocol.
const (
	protocolPrometheus = "prometheus"
	protocolOTLP       = "otlp"
)

type Agent struct {
	reg    *prometheus.Registry
	url    *url.URL
	labels map[string]string

	httpClient http.Client

	spoolDir     string
	maxSpoolSize int64

	protocol string
}

// StartAgent starts remote-writing reg. identityExtras are per-machine inputs
// (see HostIdentityExtras) that keep clones of one image apart in the store.
func StartAgent(reg *prometheus.Registry, machineId, systemUuid string, identityExtras []string) error {
	if *flags.MetricsEndpoint == nil {
		return nil
	}
	protocol := *flags.MetricsProtocol
	klog.Infof("metrics endpoint: %s (protocol: %s)", (*flags.MetricsEndpoint).Redacted(), protocol)

	up := prometheus.NewGauge(prometheus.GaugeOpts{Name: "up"})
	up.Set(1)
	reg.MustRegister(up)

	if *flags.LegacyInstanceID {
		identityExtras = nil
	}
	instance := InstanceID(machineId, systemUuid, identityExtras...)
	klog.Infoln("metrics instance:", instance)

	a := &Agent{
		reg: reg,
		url: *flags.MetricsEndpoint,
		labels: map[string]string{
			model.InstanceLabel: instance,
			model.JobLabel:      "nudgebee-node-agent",
		},
		httpClient: http.Client{
			Timeout: RemoteWriteTimeout,
			Transport: &http.Transport{
				TLSClientConfig: common.TlsConfig(),
			},
		},
		spoolDir:     path.Join(*flags.WalDir, spoolDirName(protocol)),
		maxSpoolSize: int64(*flags.MaxSpoolSize),
		protocol:     protocol,
	}
	if _, err := os.Stat(*flags.WalDir); os.IsNotExist(err) {
		if err = os.Mkdir(*flags.WalDir, 0750); err != nil {
			return err
		}
	}
	if _, err := os.Stat(a.spoolDir); os.IsNotExist(err) {
		if err = os.Mkdir(a.spoolDir, 0750); err != nil {
			return err
		}
	}
	go a.sendLoop()
	go a.scrapeLoop()
	return nil
}

// spoolDirName keeps each protocol's payloads apart: after a switch, files left
// from the other one would be posted with the wrong headers and encoding.
func spoolDirName(protocol string) string {
	if protocol == protocolOTLP {
		return "spool-otlp"
	}
	return "spool"
}

func (a *Agent) scrapeLoop() {
	if err := a.scrape(); err != nil {
		klog.Warningln("failed to scrape metrics:", err)
	}
	ticker := time.NewTicker(*flags.ScrapeInterval)
	for range ticker.C {
		if err := a.scrape(); err != nil {
			klog.Warningln("failed to scrape metrics:", err)
		}
	}
}

func (a *Agent) sendLoop() {
	b := backoff.Backoff{Factor: 2, Min: 5 * time.Second, Max: time.Minute}
	for {
		fName, err := a.getOldestSpoolFile()
		if err != nil || fName == "" {
			if err != nil {
				klog.Warningln("failed to get oldest spool file:", err)
			}
			time.Sleep(5 * time.Second)
			continue
		}
		if fi, statErr := os.Stat(fName); statErr == nil && fi.Size() == 0 {
			klog.Warningln("discarding empty spool file:", fName)
			_ = os.Remove(fName)
			continue
		}

		err = a.send(fName)
		if err == nil {
			if rmErr := os.Remove(fName); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
				klog.Warningln("failed to remove sent spool file:", rmErr)
			}
			b.Reset()
			continue
		}

		// truncateSpoolIfNeeded (scrape goroutine) removed the file after it
		// was listed: move on to the next one instead of backing off.
		if errors.Is(err, os.ErrNotExist) {
			continue
		}

		if errors.Is(err, errRejectedByCollector) {
			klog.Warningf("dropping spool file %s: %s", fName, err)
			_ = os.Remove(fName)
			b.Reset()
			continue
		}

		dur := b.Duration()
		klog.Warningf(
			"failed to send metrics to %s, next attempt in %s: %s",
			a.url, dur.String(), err,
		)
		time.Sleep(dur)
	}
}

var errRejectedByCollector = errors.New("rejected by the collector")

func (a *Agent) send(fPath string) error {
	// Read into memory so the request has an explicit Content-Length; streaming an *os.File
	// makes net/http use chunked encoding, which some middleboxes reset (seen as EOF).
	payload, err := os.ReadFile(fPath)
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, a.url.String(), bytes.NewReader(payload))
	if err != nil {
		return err
	}
	for k, v := range common.AuthHeaders() {
		req.Header.Set(k, v)
	}
	req.Header.Set("User-Agent", "nudgebee-node-agent")
	req.Header.Set("Content-Type", "application/x-protobuf")
	if a.protocol == protocolOTLP {
		req.Header.Set("Content-Encoding", "gzip")
	} else {
		req.Header.Set("Content-Encoding", "snappy")
		req.Header.Set("X-Prometheus-Remote-Write-Version", "0.1.0")
	}
	t := time.Now()
	resp, err := a.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		reason := a.responseSummary(resp.Body)
		if resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusRequestEntityTooLarge {
			return fmt.Errorf("%w: %s %s", errRejectedByCollector, resp.Status, reason)
		}
		return fmt.Errorf("%s %s", resp.Status, reason)
	}
	if a.protocol == protocolOTLP {
		logRejectedPoints(resp.Body)
	}
	klog.Infof("sent metrics in %s", time.Since(t).Truncate(time.Millisecond))
	return nil
}

// responseSummary is the start of an error response, which says why it was
// refused. An OTLP receiver sends it as a protobuf Status.
func (a *Agent) responseSummary(body io.Reader) string {
	data, err := io.ReadAll(io.LimitReader(body, 64*1024))
	if err != nil {
		return ""
	}
	if a.protocol == protocolOTLP {
		st := &statuspb.Status{}
		if proto.Unmarshal(data, st) == nil && st.GetMessage() != "" {
			data = []byte(st.GetMessage())
		}
	}
	data = data[:min(len(data), 512)]
	return strings.TrimSpace(strings.ToValidUTF8(string(data), ""))
}

func (a *Agent) scrape() error {
	timestamp := time.Now().UnixNano() / int64(time.Millisecond)

	mfs, err := a.reg.Gather()
	if err != nil {
		return err
	}
	payloads, err := a.encode(mfs, timestamp)
	if err != nil {
		return err
	}
	for i, payload := range payloads {
		if err := a.writeToSpool(timestamp, i, payload); err != nil {
			return err
		}
	}
	return nil
}

func (a *Agent) encode(mfs []*dto.MetricFamily, timestamp int64) ([][]byte, error) {
	if a.protocol == protocolOTLP {
		return encodeOTLP(mfs, timestamp, a.labels)
	}
	var payloads [][]byte
	for _, wr := range splitWriteRequest(buildWriteRequest(mfs, timestamp, a.labels), maxWriteRequestSize) {
		decompressed, err := wr.Marshal()
		if err != nil {
			return nil, err
		}
		payloads = append(payloads, snappy.Encode(nil, decompressed))
	}
	return payloads, nil
}

// splitWriteRequest packs the series of wr into requests of about maxSize uncompressed
// bytes.
func splitWriteRequest(wr *prompb.WriteRequest, maxSize int) []*prompb.WriteRequest {
	if wr.Size() <= maxSize {
		return []*prompb.WriteRequest{wr}
	}
	var parts []*prompb.WriteRequest
	part := &prompb.WriteRequest{Metadata: wr.Metadata}
	size := part.Size()
	for _, ts := range wr.Timeseries {
		s := ts.Size()
		if size+s > maxSize && len(part.Timeseries) > 0 {
			parts = append(parts, part)
			part = &prompb.WriteRequest{}
			size = 0
		}
		part.Timeseries = append(part.Timeseries, ts)
		size += s
	}
	return append(parts, part)
}

func (a *Agent) writeToSpool(timestamp int64, part int, payload []byte) error {
	if len(payload) == 0 {
		return nil
	}
	if err := a.truncateSpoolIfNeeded(); err != nil {
		return err
	}
	fileName := fmt.Sprintf("spool-%d.done", timestamp)
	if part > 0 {
		fileName = fmt.Sprintf("spool-%d-%d.done", timestamp, part)
	}
	f, err := os.CreateTemp(a.spoolDir, fileName)
	if err != nil {
		return err
	}
	defer func() {
		_ = f.Close()
		_ = os.Remove(f.Name())
	}()
	if _, err = f.Write(payload); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = os.Rename(f.Name(), path.Join(a.spoolDir, fileName)); err != nil {
		return err
	}
	return nil
}

func (a *Agent) truncateSpoolIfNeeded() error {
	files, err := a.listSpoolFiles()
	if err != nil {
		return err
	}
	if len(files) <= 1 {
		return nil
	}
	totalSize := int64(0)
	for _, f := range files {
		st, err := os.Stat(f)
		if err != nil {
			// sendLoop removed it after sending: failing here would drop
			// the payload being spooled.
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return err
		}
		totalSize += st.Size()
	}
	if totalSize > a.maxSpoolSize {
		klog.Warningln("spool size exceeded, removing the oldest file:", files[0])
		if err = os.Remove(files[0]); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

func (a *Agent) listSpoolFiles() ([]string, error) {
	entities, err := os.ReadDir(a.spoolDir)
	if err != nil {
		return nil, err
	}
	files := make([]string, 0, len(entities))
	for _, e := range entities {
		name := e.Name()
		if strings.HasPrefix(name, "spool-") && strings.HasSuffix(name, ".done") {
			files = append(files, path.Join(a.spoolDir, name))
		}
	}
	sort.Strings(files)
	return files, nil
}

func (a *Agent) getOldestSpoolFile() (string, error) {
	files, err := a.listSpoolFiles()
	if err != nil {
		return "", err
	}
	if len(files) == 0 {
		return "", nil
	}
	return files[0], nil
}

func makeLabelsMap(m *dto.Metric, metricName string, extraLabels map[string]string) map[string]string {
	labels := make(map[string]string, len(m.Label)+len(extraLabels)+2) //1 for name, 1 for possible le
	labels[model.MetricNameLabel] = metricName
	for key, value := range extraLabels {
		labels[key] = value
	}
	for _, label := range m.Label {
		labels[label.GetName()] = label.GetValue()
	}
	return labels
}

func makeLabels(labelsMap map[string]string, metricNameSuffix, bucket string) []prompb.Label {
	l := len(labelsMap)
	if bucket != "" {
		l++
	}
	sortedLabelNames := make([]string, 0, l)
	for label := range labelsMap {
		sortedLabelNames = append(sortedLabelNames, label)
	}
	if bucket != "" {
		sortedLabelNames = append(sortedLabelNames, model.BucketLabel)
	}
	sort.Strings(sortedLabelNames)
	labels := make([]prompb.Label, len(sortedLabelNames))

	var name, value string
	var i int
	for i, name = range sortedLabelNames {
		value = labelsMap[name]
		switch name {
		case model.MetricNameLabel:
			if metricNameSuffix != "" {
				value += metricNameSuffix
			}
		case model.BucketLabel:
			value = bucket
		}
		labels[i].Name = name
		labels[i].Value = value
	}
	return labels
}

func buildWriteRequest(mfs []*dto.MetricFamily, timestamp int64, extraLabels map[string]string) *prompb.WriteRequest {
	wr := &prompb.WriteRequest{}
	for _, mf := range mfs {
		if len(mf.Metric) == 0 {
			continue
		}
		mtype := fmtutil.MetricMetadataTypeValue[mf.Type.String()]
		mName := mf.GetName()
		metadata := prompb.MetricMetadata{
			MetricFamilyName: mName,
			Type:             prompb.MetricMetadata_MetricType(mtype),
			Help:             mf.GetHelp(),
		}
		wr.Metadata = append(wr.Metadata, metadata)

		for _, metric := range mf.Metric {
			addTimeseries(wr, metric, makeLabelsMap(metric, mName, extraLabels), timestamp)
		}
	}
	return wr
}

func addTimeseries(wr *prompb.WriteRequest, m *dto.Metric, labels map[string]string, timestamp int64) {
	switch {
	case m.Gauge != nil:
		wr.Timeseries = append(wr.Timeseries, prompb.TimeSeries{
			Samples: []prompb.Sample{{
				Timestamp: timestamp,
				Value:     m.GetGauge().GetValue(),
			}},
			Labels: makeLabels(labels, "", ""),
		})
	case m.Counter != nil:
		wr.Timeseries = append(wr.Timeseries, prompb.TimeSeries{
			Samples: []prompb.Sample{{
				Timestamp: timestamp,
				Value:     m.GetCounter().GetValue(),
			}},
			Labels: makeLabels(labels, "", ""),
		})
	case m.Histogram != nil:
		for _, b := range m.GetHistogram().Bucket {
			wr.Timeseries = append(wr.Timeseries, prompb.TimeSeries{
				Samples: []prompb.Sample{{Timestamp: timestamp, Value: float64(b.GetCumulativeCount())}},
				Labels:  makeLabels(labels, "_bucket", fmt.Sprint(b.GetUpperBound())),
			})
		}
		wr.Timeseries = append(wr.Timeseries, prompb.TimeSeries{
			Samples: []prompb.Sample{{Timestamp: timestamp, Value: float64(m.Histogram.GetSampleCount())}},
			Labels:  makeLabels(labels, "_bucket", "+Inf"),
		})
		wr.Timeseries = append(wr.Timeseries, prompb.TimeSeries{
			Samples: []prompb.Sample{{Timestamp: timestamp, Value: m.GetHistogram().GetSampleSum()}},
			Labels:  makeLabels(labels, "_sum", ""),
		})
		wr.Timeseries = append(wr.Timeseries, prompb.TimeSeries{
			Samples: []prompb.Sample{{Timestamp: timestamp, Value: float64(m.GetHistogram().GetSampleCount())}},
			Labels:  makeLabels(labels, "_count", ""),
		})
	}
}
