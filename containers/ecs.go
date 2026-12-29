package containers

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"k8s.io/klog/v2"
)

const (
	ecsLabelCluster              = "com.amazonaws.ecs.cluster"
	ecsLabelContainerName        = "com.amazonaws.ecs.container-name"
	ecsLabelTaskArn              = "com.amazonaws.ecs.task-arn"
	ecsLabelTaskDefinitionFamily = "com.amazonaws.ecs.task-definition-family"

	ecsPauseContainerName = "~internal~ecs~pause"

	ecsMetadataURIEnv        = "ECS_CONTAINER_METADATA_URI_V4"
	ecsMetadataHost          = "169.254.170.2"
	ecsMetadataTimeout       = 2 * time.Second
	ecsMetadataRetryInterval = 30 * time.Second
	// ecsMetadataMaxFailures is how many times in a row the endpoint may fail
	// before containers are named after their task definition instead.
	ecsMetadataMaxFailures = 3
)

// Used from the registry's event loop only.
var (
	ecsMetadataClient = &http.Client{
		Timeout:   ecsMetadataTimeout,
		Transport: &http.Transport{DisableKeepAlives: true}, // no proxy: the address is link-local
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	ecsMetadataRetryAfter time.Time
	ecsMetadataFailures   int
)

var errECSServiceUnknown = errors.New("the ECS service is not known yet")

// ecsMetadataWaiting reports whether containers have to wait for the next attempt to
// reach the metadata endpoint.
func ecsMetadataWaiting() bool {
	return ecsMetadataFailures < ecsMetadataMaxFailures && time.Now().Before(ecsMetadataRetryAfter)
}

// ecsPending holds the processes of the containers that wait for their name, by
// cgroup id. Their events are dropped until then. Used from the registry's event loop only.
type ecsPending map[string]map[uint32]struct{}

func (p ecsPending) add(cgroupId string, pid uint32) {
	if p[cgroupId] == nil {
		p[cgroupId] = map[uint32]struct{}{}
	}
	p[cgroupId][pid] = struct{}{}
}

// wait reports whether the process has to wait because its container does. It saves
// inspecting the container on every event.
func (p ecsPending) wait(cgroupId string, pid uint32) bool {
	if p[cgroupId] == nil || !ecsMetadataWaiting() {
		return false
	}
	p.add(cgroupId, pid)
	return true
}

func (p ecsPending) remove(pid uint32) {
	for _, pids := range p {
		delete(pids, pid)
	}
}

// takeDue removes and returns the processes to report again, if the wait is over.
func (p ecsPending) takeDue() []uint32 {
	if len(p) == 0 || ecsMetadataWaiting() {
		return nil
	}
	var res []uint32
	for cgroupId, pids := range p {
		for pid := range pids {
			res = append(res, pid)
		}
		delete(p, cgroupId)
	}
	return res
}

// rescanECSPending has the processes of waiting containers reported again once the
// metadata endpoint may be asked again: an idle process would not cause another event,
// and the sockets it already has open would be missing. If the endpoint fails again,
// the containers go back to waiting.
func (r *Registry) rescanECSPending() {
	if !r.tracer.Ready() {
		return
	}
	pids := r.ecsPending.takeDue()
	if len(pids) == 0 {
		return
	}
	go func() { // the event loop has to keep reading the channel
		if err := r.tracer.Scan(pids, r.events); err != nil {
			klog.Warningln("failed to scan the processes of ECS containers:", err)
		}
	}()
}

// ecsEnrichMetadata sets the name of the ECS service the container's task belongs
// to, which its labels don't have. It returns errECSServiceUnknown if the container
// must not be named now, as its id would change later.
func ecsEnrichMetadata(md *ContainerMetadata) error {
	if md.labels[ecsLabelTaskArn] == "" || md.labels[ecsLabelContainerName] == ecsPauseContainerName {
		return nil
	}
	uri := md.env[ecsMetadataURIEnv]
	// The variable comes from the container: an image must not be able to make the
	// agent send requests anywhere else.
	if u, err := url.Parse(uri); err != nil || u.Scheme != "http" || u.Host != ecsMetadataHost {
		return nil
	}
	if ecsMetadataWaiting() {
		return errECSServiceUnknown
	}
	if time.Now().Before(ecsMetadataRetryAfter) { // failed too often to wait for it
		return nil
	}
	service, err := ecsServiceName(uri)
	if err != nil {
		ecsMetadataRetryAfter = time.Now().Add(ecsMetadataRetryInterval)
		ecsMetadataFailures++
		if ecsMetadataFailures >= ecsMetadataMaxFailures {
			klog.Warningf("failed to get ECS task metadata %d times in a row, using task definition names instead of service names: %s", ecsMetadataFailures, err)
			return nil
		}
		klog.Warningf("failed to get ECS task metadata, next attempt in %s: %s", ecsMetadataRetryInterval, err)
		return errECSServiceUnknown
	}
	ecsMetadataFailures = 0
	md.ecsService = service
	return nil
}

// ecsServiceName returns the service of the task the metadata uri belongs to, or
// "" if the task has none or the endpoint does not know the task.
func ecsServiceName(uri string) (string, error) {
	resp, err := ecsMetadataClient.Get(uri + "/task")
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusOK:
	case resp.StatusCode >= 400 && resp.StatusCode < 500 && resp.StatusCode != http.StatusTooManyRequests:
		klog.Warningf("no ECS task metadata at %s: %s", uri, resp.Status)
		return "", nil
	default:
		return "", fmt.Errorf("unexpected status %s", resp.Status)
	}
	var task struct {
		ServiceName string `json:"ServiceName"`
	}
	if err = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&task); err != nil {
		return "", fmt.Errorf("failed to decode the response: %w", err)
	}
	return task.ServiceName, nil
}

// ecsContainerId returns /ecs/<cluster>/<service>/<task-id>/<container>, with the
// task definition family in place of the service for a task that has none.
func ecsContainerId(md *ContainerMetadata) ContainerID {
	taskArn := md.labels[ecsLabelTaskArn] // arn:aws:ecs:<region>:<account>:task/<cluster>/<task-id>
	name := md.labels[ecsLabelContainerName]
	if name == ecsPauseContainerName {
		return ""
	}
	// The cluster is a name or an ARN, as configured on the instance.
	cluster := afterLastSlash(md.labels[ecsLabelCluster])
	taskId := afterLastSlash(taskArn)
	service := md.ecsService
	if service == "" {
		service = md.labels[ecsLabelTaskDefinitionFamily]
	}
	if cluster == "" || service == "" || taskId == "" || name == "" {
		return ""
	}
	return ContainerID(fmt.Sprintf("/ecs/%s/%s/%s/%s", cluster, service, taskId, name))
}

func afterLastSlash(s string) string {
	return s[strings.LastIndex(s, "/")+1:]
}
