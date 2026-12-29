package logs

import (
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-systemd/v22/sdjournal"
	"github.com/coroot/coroot-node-agent/flags"
	"github.com/nudgebee/logparser"
	"k8s.io/klog/v2"
)

const (
	journaldPollTimeout = 100 * time.Millisecond
)

type journaldSubscriber struct {
	ch   chan<- logparser.LogEntry
	done chan struct{} // closed once nothing receives from ch any more
}

type JournaldReader struct {
	journal     *sdjournal.Journal
	subscribers map[string]journaldSubscriber
	node        *nodeLogs // nil if disabled
	until       chan time.Time
	lock        sync.Mutex
}

func NewJournaldReader(journalPaths ...string) (*JournaldReader, error) {
	r := &JournaldReader{
		until:       make(chan time.Time),
		subscribers: map[string]journaldSubscriber{},
	}
	if !*flags.DisableLogParsing && !*flags.DisableNodeLogs {
		r.node = newNodeLogs()
	}
	var err error
	for _, journalPath := range journalPaths {
		if r.journal, err = sdjournal.NewJournalFromDir(journalPath); err != nil {
			klog.Errorf("failed to get journal at %s: %s", journalPath, err)
			continue
		}
		usage, err := r.journal.GetUsage()
		if err != nil {
			klog.Errorf("failed to read journal disk space usage at %s: %s", journalPath, err)
			continue
		}
		if usage == 0 {
			klog.Errorf("journal at %s is empty", journalPath)
			r.journal = nil
			continue
		}
		if err = r.journal.SeekRealtimeUsec(uint64(time.Now().Add(time.Millisecond).UnixNano() / 1000)); err != nil {
			return nil, err
		}
		//klog.Infof("systemd journal found in %s", journalPath)
		break
	}
	if r.journal == nil {
		return nil, fmt.Errorf("systemd journal not found in %s", strings.Join(journalPaths, ","))
	}
	go r.follow()
	return r, nil
}

func (r *JournaldReader) follow() {
	for {
		c, err := r.journal.Next()
		if err != nil {
			klog.Errorln("failed to read journal:", err)
			return
		}
		if c <= 0 {
			t := time.Now()
			ret := r.journal.Wait(journaldPollTimeout)
			if ret <= 0 && time.Since(t) < journaldPollTimeout { // inotify can't work due to system limits
				time.Sleep(journaldPollTimeout)
			}
			continue
		}
		e, err := r.journal.GetEntry()
		if err != nil {
			klog.Errorf("failed to read entry from journal")
			return
		}
		msg := e.Fields[sdjournal.SD_JOURNAL_FIELD_MESSAGE]
		if msg == "" {
			continue
		}
		r.dispatch(e.Fields, logparser.LogEntry{
			Timestamp: time.UnixMicro(int64(e.RealtimeTimestamp)),
			Content:   msg,
			Level:     entryLevel(e.Fields),
		})
	}
}

// dispatch passes an entry on to the unit's subscriber, if it is tracked as a
// container, and to the node logs otherwise, so that nothing is exported twice.
func (r *JournaldReader) dispatch(fields map[string]string, le logparser.LogEntry) {
	r.lock.Lock()
	s, ok := r.subscribers[fields[sdjournal.SD_JOURNAL_FIELD_SYSTEMD_UNIT]]
	r.lock.Unlock()
	if ok {
		select {
		case s.ch <- le:
		case <-s.done:
		}
		return
	}
	if r.node == nil {
		return
	}
	if source := nodeLogSource(fields); source != "" {
		r.node.send(source, le)
	}
}

// entryLevel returns the level an entry was logged with. journald gives every line a
// service writes to stdout or stderr priority 6 (info) unless the line itself says
// otherwise, so for those it is unknown, and guessed from the line.
func entryLevel(fields map[string]string) logparser.Level {
	priority := fields[sdjournal.SD_JOURNAL_FIELD_PRIORITY]
	if fields[sdjournal.SD_JOURNAL_FIELD_TRANSPORT] == "stdout" && priority == "6" {
		return logparser.LevelUnknown
	}
	return logparser.LevelByPriority(priority)
}

func (r *JournaldReader) Subscribe(unit string, ch chan<- logparser.LogEntry) error {
	r.lock.Lock()
	defer r.lock.Unlock()
	if _, ok := r.subscribers[unit]; ok {
		return fmt.Errorf(`duplicate subscriber for unit %s`, unit)
	}
	r.subscribers[unit] = journaldSubscriber{ch: ch, done: make(chan struct{})}
	return nil
}

func (r *JournaldReader) Unsubscribe(unit string) {
	r.lock.Lock()
	defer r.lock.Unlock()
	s, ok := r.subscribers[unit]
	if !ok {
		klog.Warning("unknown subscriber for unit", unit)
		return
	}
	close(s.done)
	delete(r.subscribers, unit)
}

// NodeLogCounters returns how many messages each node log source has logged, by
// level and pattern.
func (r *JournaldReader) NodeLogCounters() map[string][]logparser.LogCounter {
	if r.node == nil {
		return nil
	}
	return r.node.counters()
}

func (r *JournaldReader) Close() {
	_ = r.journal.Close()
}
