package common

import (
	"errors"
	"testing"

	"github.com/coroot/coroot-node-agent/flags"
	"github.com/stretchr/testify/assert"
	v1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

func enableEphemeralAggregation(t *testing.T) {
	t.Helper()
	orig := flags.AggregateEphemeralWorkloads
	enabled := true
	flags.AggregateEphemeralWorkloads = &enabled
	t.Cleanup(func() { flags.AggregateEphemeralWorkloads = orig })
}

// ownerObject is one object of an owner chain. A chain lists the pod's controller
// first; uncached means the informers have not delivered the object.
type ownerObject struct {
	kind, name string
	uncached   bool
}

// chainResolver holds the pod web-pod in namespace shop and its owners.
func chainResolver(labels map[string]string, chain []ownerObject) (*K8sIPResolver, *MinimalPod) {
	r := &K8sIPResolver{}
	pod := &MinimalPod{UID: "pod-uid", Name: "web-pod", Namespace: "shop", Labels: labels}
	refs := make([]metav1.OwnerReference, len(chain))
	for i, o := range chain {
		refs[i] = controllerRef(o.name, types.UID(o.kind+"/"+o.name), o.kind)
	}
	if len(refs) > 0 {
		pod.OwnerReferences = refs[:1]
	}
	// From the top down, so a chain that names its first owner again last is circular.
	for i := len(chain) - 1; i >= 0; i-- {
		o := chain[i]
		if o.uncached {
			continue
		}
		info := MinimalOwnerInfo{}
		if i+1 < len(refs) {
			info.OwnerReferences = refs[i+1 : i+2]
		}
		switch o.kind {
		case "ReplicaSet":
			r.snapshot.ReplicaSets.Store(refs[i].UID, info)
		case "Deployment":
			r.snapshot.Deployments.Store(refs[i].UID, info)
		case "StatefulSet":
			r.snapshot.StatefulSets.Store(refs[i].UID, info)
		case "DaemonSet":
			r.snapshot.DaemonSets.Store(refs[i].UID, info)
		case "Job":
			r.snapshot.Jobs.Store(refs[i].UID, info)
		case "CronJob":
			r.snapshot.CronJobs.Store(refs[i].UID, info)
		}
	}
	r.snapshot.Pods.Store(pod.UID, *pod)
	r.snapshot.PodNameIndex.Store("shop/web-pod", pod.UID)
	return r, pod
}

// podOwnerCases are the owner chains a pod can have. name and kind are its
// identity in metrics, with AGGREGATE_EPHEMERAL_WORKLOADS on as by default; owners
// is the same chain as logs get it, under the owners' own names. cached also says
// whether owners is complete.
var podOwnerCases = []struct {
	title  string
	labels map[string]string
	chain  []ownerObject
	name   string
	kind   string
	cached bool
	owners []PodOwner
}{
	{
		title: "Job",
		chain: []ownerObject{{kind: "Job", name: "shortjob-01"}},
		name:  "shop-ephemeral", kind: "Job", cached: true,
		owners: []PodOwner{{"Job", "shortjob-01"}},
	},
	{
		title:  "Job with an app label",
		labels: map[string]string{"app": "reports"},
		chain:  []ownerObject{{kind: "Job", name: "shortjob-01"}},
		name:   "reports", kind: "Job", cached: true,
		owners: []PodOwner{{"Job", "shortjob-01"}},
	},
	{
		title: "Job not in the cache",
		chain: []ownerObject{{kind: "Job", name: "nightly-29836288", uncached: true}},
		name:  "shop-ephemeral", kind: "Job", cached: false,
		owners: []PodOwner{{"Job", "nightly-29836288"}},
	},
	{
		title: "CronJob",
		chain: []ownerObject{{kind: "Job", name: "nightly-29836288"}, {kind: "CronJob", name: "nightly"}},
		name:  "nightly", kind: "CronJob", cached: true,
		owners: []PodOwner{{"Job", "nightly-29836288"}, {"CronJob", "nightly"}},
	},
	{
		title: "CronJob not in the cache",
		chain: []ownerObject{{kind: "Job", name: "nightly-29836288"}, {kind: "CronJob", name: "nightly", uncached: true}},
		name:  "nightly", kind: "CronJob", cached: false,
		owners: []PodOwner{{"Job", "nightly-29836288"}, {"CronJob", "nightly"}},
	},
	{
		title: "Job of a custom object",
		chain: []ownerObject{{kind: "Job", name: "scan-1"}, {kind: "ScanReport", name: "scan"}},
		name:  "scan", kind: "ScanReport", cached: true,
		owners: []PodOwner{{"Job", "scan-1"}, {"ScanReport", "scan"}},
	},
	{
		title: "StatefulSet",
		chain: []ownerObject{{kind: "StatefulSet", name: "db"}},
		name:  "db", kind: "StatefulSet", cached: true,
		owners: []PodOwner{{"StatefulSet", "db"}},
	},
	{
		title: "StatefulSet of a custom object",
		chain: []ownerObject{{kind: "StatefulSet", name: "search-es-default"}, {kind: "Elasticsearch", name: "search"}},
		name:  "search", kind: "Elasticsearch", cached: true,
		owners: []PodOwner{{"StatefulSet", "search-es-default"}, {"Elasticsearch", "search"}},
	},
	{
		title: "DaemonSet of a custom object",
		chain: []ownerObject{{kind: "DaemonSet", name: "agent-node"}, {kind: "OpenTelemetryCollector", name: "agent"}},
		name:  "agent", kind: "OpenTelemetryCollector", cached: true,
		owners: []PodOwner{{"DaemonSet", "agent-node"}, {"OpenTelemetryCollector", "agent"}},
	},
	{
		title: "Deployment",
		chain: []ownerObject{{kind: "ReplicaSet", name: "web-7d9f8b6c4"}, {kind: "Deployment", name: "web"}},
		name:  "web", kind: "Deployment", cached: true,
		owners: []PodOwner{{"ReplicaSet", "web-7d9f8b6c4"}, {"Deployment", "web"}},
	},
	{
		title: "Deployment of a custom object",
		chain: []ownerObject{{kind: "ReplicaSet", name: "vmagent-x-7d9f8b6c4"}, {kind: "Deployment", name: "vmagent-x"}, {kind: "VMAgent", name: "x"}},
		name:  "x", kind: "VMAgent", cached: true,
		owners: []PodOwner{{"ReplicaSet", "vmagent-x-7d9f8b6c4"}, {"Deployment", "vmagent-x"}, {"VMAgent", "x"}},
	},
	{
		title: "ReplicaSet not in the cache",
		chain: []ownerObject{{kind: "ReplicaSet", name: "web-7d9f8b6c4", uncached: true}},
		name:  "web", kind: "Deployment", cached: false,
		owners: []PodOwner{{"Deployment", "web"}},
	},
	{
		title: "ReplicaSet left by a deleted Deployment",
		chain: []ownerObject{{kind: "ReplicaSet", name: "web-7d9f8b6c4"}},
		name:  "web", kind: "Deployment", cached: true,
		owners: []PodOwner{{"Deployment", "web"}},
	},
	{
		title: "ReplicaSet of its own",
		chain: []ownerObject{{kind: "ReplicaSet", name: "standalone-rs"}},
		name:  "standalone-rs", kind: "ReplicaSet", cached: true,
		owners: []PodOwner{{"ReplicaSet", "standalone-rs"}},
	},
	{
		title: "Rollout",
		chain: []ownerObject{{kind: "ReplicaSet", name: "web-7d9f8b6c4"}, {kind: "Rollout", name: "web"}},
		name:  "web", kind: "Rollout", cached: true,
		owners: []PodOwner{{"ReplicaSet", "web-7d9f8b6c4"}, {"Rollout", "web"}},
	},
	{
		title: "Rollout whose ReplicaSet is not in the cache",
		chain: []ownerObject{{kind: "ReplicaSet", name: "web-7d9f8b6c4", uncached: true}, {kind: "Rollout", name: "web"}},
		name:  "web", kind: "Deployment", cached: false,
		owners: []PodOwner{{"Deployment", "web"}},
	},
	{
		title: "bare pod",
		name:  "shop-ephemeral", kind: "pod", cached: true,
	},
	{
		// Ten climbs from ReplicaSet a end on a again.
		title: "circular chain",
		chain: []ownerObject{{kind: "ReplicaSet", name: "a"}, {kind: "Deployment", name: "b"}, {kind: "ReplicaSet", name: "a"}},
		name:  "a", kind: "ReplicaSet", cached: true,
		owners: []PodOwner{{"ReplicaSet", "a"}, {"Deployment", "b"}, {"ReplicaSet", "a"}, {"Deployment", "b"}, {"ReplicaSet", "a"}, {"Deployment", "b"}, {"ReplicaSet", "a"}, {"Deployment", "b"}, {"ReplicaSet", "a"}, {"Deployment", "b"}, {"ReplicaSet", "a"}},
	},
}

func TestPodOwnerChains(t *testing.T) {
	enableEphemeralAggregation(t)
	for _, c := range podOwnerCases {
		t.Run(c.title, func(t *testing.T) {
			r, pod := chainResolver(c.labels, c.chain)
			assert.Equal(t, Workload{Name: c.name, Namespace: "shop", Kind: c.kind}, r.resolvePodDescriptor(pod))
			_, cached := r.snapshot.PodDescriptors.Load(pod.UID)
			assert.Equal(t, c.cached, cached, "memoized")

			owners, complete := r.ResolvePodOwnerChain(pod.Name, pod.Namespace, true)
			assert.Equal(t, c.owners, owners)
			assert.Equal(t, c.cached, complete, "complete")
		})
	}
}

func TestResolvePodOwner(t *testing.T) {
	enableEphemeralAggregation(t)

	t.Run("pod in the cache", func(t *testing.T) {
		r, _ := chainResolver(nil, []ownerObject{{kind: "StatefulSet", name: "db"}})
		assert.Equal(t, Workload{Name: "db", Namespace: "shop", Kind: "StatefulSet"}, r.ResolvePodOwner("web-pod", "shop"))
	})

	t.Run("pod only on the API server", func(t *testing.T) {
		r, _ := chainResolver(nil, []ownerObject{{kind: "StatefulSet", name: "db"}})
		r.clientset = fake.NewSimpleClientset(&v1.Pod{ObjectMeta: metav1.ObjectMeta{
			UID: "late-uid", Name: "late", Namespace: "shop",
			OwnerReferences: []metav1.OwnerReference{controllerRef("db", "StatefulSet/db", "StatefulSet")},
		}, Spec: v1.PodSpec{NodeName: "node-a"}})
		assert.Equal(t, Workload{Name: "db", Namespace: "shop", Kind: "StatefulSet", Instance: "node-a"}, r.ResolvePodOwner("late", "shop"))
	})

	t.Run("pod indexed but not stored", func(t *testing.T) {
		r := &K8sIPResolver{clientset: fake.NewSimpleClientset()}
		r.snapshot.PodNameIndex.Store("shop/web-pod", types.UID("gone"))
		assert.Equal(t, Workload{Name: "web-pod", Namespace: "shop", Kind: "pod"}, r.ResolvePodOwner("web-pod", "shop"))
	})

	// The pod's own name, not an aggregated one, and the lowercase kind.
	t.Run("pod not found", func(t *testing.T) {
		r := &K8sIPResolver{clientset: fake.NewSimpleClientset()}
		assert.Equal(t, Workload{Name: "web-pod", Namespace: "shop", Kind: "pod"}, r.ResolvePodOwner("web-pod", "shop"))
	})

	t.Run("API server error", func(t *testing.T) {
		clientset := fake.NewSimpleClientset()
		clientset.PrependReactor("get", "pods", func(k8stesting.Action) (bool, runtime.Object, error) {
			return true, nil, errors.New("timeout")
		})
		r := &K8sIPResolver{clientset: clientset}
		assert.Equal(t, Workload{Name: "web-pod", Namespace: "shop", Kind: "pod"}, r.ResolvePodOwner("web-pod", "shop"))
	})

	t.Run("wrong type in PodNameIndex", func(t *testing.T) {
		r := &K8sIPResolver{}
		r.snapshot.PodNameIndex.Store("shop/web-pod", "not a UID")
		assert.Equal(t, Workload{}, r.ResolvePodOwner("web-pod", "shop"))
	})

	t.Run("wrong type in Pods", func(t *testing.T) {
		r := &K8sIPResolver{}
		r.snapshot.PodNameIndex.Store("shop/web-pod", types.UID("pod-uid"))
		r.snapshot.Pods.Store(types.UID("pod-uid"), "not a pod")
		assert.Equal(t, Workload{}, r.ResolvePodOwner("web-pod", "shop"))
	})
}

func TestResolvePodOwnerChainPodNotCached(t *testing.T) {
	r, _ := chainResolver(nil, []ownerObject{{kind: "Job", name: "shortjob-01"}})
	clientset := fake.NewSimpleClientset(&v1.Pod{ObjectMeta: metav1.ObjectMeta{
		UID: "late-uid", Name: "late", Namespace: "shop",
		OwnerReferences: []metav1.OwnerReference{controllerRef("shortjob-01", "Job/shortjob-01", "Job")},
	}})
	r.clientset = clientset

	owners, complete := r.ResolvePodOwnerChain("late", "shop", true)
	assert.Nil(t, owners)
	assert.False(t, complete)
	assert.Empty(t, clientset.Actions(), "cacheOnly makes no API call")

	owners, complete = r.ResolvePodOwnerChain("late", "shop", false)
	assert.Equal(t, []PodOwner{{"Job", "shortjob-01"}}, owners)
	assert.True(t, complete)

	owners, complete = r.ResolvePodOwnerChain("deleted", "shop", false)
	assert.Nil(t, owners)
	assert.False(t, complete)
}
