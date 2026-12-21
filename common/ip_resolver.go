package common

import (
	"context"
	"errors"
	"fmt"
	"log"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/coroot/coroot-node-agent/flags"
	lrucache "github.com/hashicorp/golang-lru/v2"
	"inet.af/netaddr"
	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	v1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/cache"
	"k8s.io/klog/v2"
)

const MAX_RESOLVED_DNS = 10000 // arbitrary limit
const MAX_PODS_LIMIT = 30000   // arbitrary limit

// MinimalPod holds only the essential fields from a v1.Pod object
// to reduce the memory footprint of the cache by ~90%.
type MinimalPod struct {
	UID             types.UID
	Name            string
	Namespace       string
	Labels          map[string]string
	NodeName        string
	PodIPs          []v1.PodIP
	OwnerReferences []metav1.OwnerReference
}

// MinimalOwnerInfo holds only OwnerReferences for resources in the owner chain
// (ReplicaSets, DaemonSets, StatefulSets, Jobs, Deployments, CronJobs).
type MinimalOwnerInfo struct {
	OwnerReferences []metav1.OwnerReference
}

type MinimalService struct {
	Name       string
	Namespace  string
	Selector   map[string]string
	ClusterIPs []string
}

type MinimalNode struct {
	Name      string
	Labels    map[string]string
	Addresses []v1.NodeAddress
}

type clusterSnapshot struct {
	Pods           sync.Map // map[types.UID]MinimalPod
	Nodes          sync.Map // map[types.UID]MinimalNode
	ReplicaSets    sync.Map // map[types.UID]MinimalOwnerInfo
	DaemonSets     sync.Map // map[types.UID]MinimalOwnerInfo
	StatefulSets   sync.Map // map[types.UID]MinimalOwnerInfo
	Jobs           sync.Map // map[types.UID]MinimalOwnerInfo
	Services       sync.Map // map[types.UID]MinimalService
	Deployments    sync.Map // map[types.UID]MinimalOwnerInfo
	CronJobs       sync.Map // map[types.UID]MinimalOwnerInfo
	PodDescriptors sync.Map // map[types.UID]Workload
	PodNameIndex   sync.Map // map["namespace/name"]types.UID
}

type K8sIPResolver struct {
	clientset        kubernetes.Interface
	snapshot         clusterSnapshot
	ipsMap           sync.Map
	ipsMapMu         sync.Mutex // protects check-then-act on ipsMap
	stopSignal       chan struct{}
	shouldResolveDns bool
	dnsResolvedIps   *lrucache.Cache[string, string]
	podIpsMap        *lrucache.Cache[string, Workload]
	instanceMetaMap  sync.Map
}

type Workload struct {
	Name      string
	Namespace string
	Kind      string
	Region    string
	Zone      string
	Instance  string
}

// PodOwner is one owner of a pod, under its own name. Workload is the identity
// metrics use, which may be aggregated or a custom object's.
type PodOwner struct {
	Kind string
	Name string
}

type InstanceMeta struct {
	Region   string
	Zone     string
	Instance string
}

func NewK8sIPResolver(clientset kubernetes.Interface, resolveDns bool) (*K8sIPResolver, error) {
	var dnsCache *lrucache.Cache[string, string]
	var err error
	dnsCache, err = lrucache.New[string, string](MAX_RESOLVED_DNS)
	if err != nil {
		return nil, err
	}

	var podCache *lrucache.Cache[string, Workload]
	podCache, err = lrucache.New[string, Workload](MAX_PODS_LIMIT)
	if err != nil {
		return nil, err
	}

	return &K8sIPResolver{
		clientset:        clientset,
		snapshot:         clusterSnapshot{},
		ipsMap:           sync.Map{},
		stopSignal:       make(chan struct{}),
		shouldResolveDns: resolveDns,
		dnsResolvedIps:   dnsCache,
		podIpsMap:        podCache,
		instanceMetaMap:  sync.Map{},
	}, nil
}

// LoopbackWorkload is the identity used for 127.0.0.0/8 and ::1.
//
// Loopback is the least external destination there is — IsIpExternal already
// says so — but the resolvers cannot map it to a pod, service or node, so it
// used to fall through to the "external" placeholder. That put self-directed
// traffic (health probes in the host netns, where loopback is deliberately not
// skipped) into every external-destination view as a 127.0.0.1 -> 127.0.0.1
// self-loop.
func LoopbackWorkload() Workload {
	return Workload{Name: "localhost", Namespace: "localhost", Kind: "localhost"}
}

func isLoopbackIP(ip string) bool {
	parsed, err := netaddr.ParseIP(StripPort(ip))
	return err == nil && parsed.IsLoopback()
}

func (resolver *K8sIPResolver) ResolveActualIP(ip string) Workload {
	if val, ok := resolver.podIpsMap.Get(ip); ok {
		return val
	}
	// Checked only after the lookups miss, so resolvable addresses never pay for
	// the parse on this hot path. Loopback is never in those maps, so it always
	// reaches here.
	if isLoopbackIP(ip) {
		return LoopbackWorkload()
	}
	host := ip

	if resolver.shouldResolveDns {
		val, ok := resolver.dnsResolvedIps.Get(ip)
		if ok {
			host = val
		}
		// Note: Removed net.LookupAddr() - only use eBPF-captured DNS data for accuracy
	}
	return Workload{
		Name:      host,
		Namespace: "external",
		Kind:      "external",
		Zone:      "",
		Region:    "",
		Instance:  "",
	}
}

func (resolver *K8sIPResolver) ResolveIP(ip string) Workload {
	if val, ok := resolver.ipsMap.Load(ip); ok {
		entry, ok := val.(Workload)
		if ok {
			return entry
		}
		log.Printf("type confusion in ipsMap")
	}

	if val, ok := resolver.podIpsMap.Get(ip); ok {
		return val
	}
	// See ResolveActualIP: checked after the lookups so resolvable addresses
	// never pay for the parse.
	if isLoopbackIP(ip) {
		return LoopbackWorkload()
	}
	host := ip

	if resolver.shouldResolveDns {
		val, ok := resolver.dnsResolvedIps.Get(ip)
		if ok {
			host = val
		}
		// Note: Removed net.LookupAddr() - only use eBPF-captured DNS data for accuracy
	}
	return Workload{
		Name:      host,
		Namespace: "external",
		Kind:      "external",
		Zone:      "",
		Region:    "",
		Instance:  "",
	}
}

// ResolveSource resolves the source of a connection by its IP, which maps a
// pod's address to its owning workload. The container argument is unused:
// in a cluster the address is the more specific identity (a hostNetwork pod
// resolves to its node, not to the container).
func (resolver *K8sIPResolver) ResolveSource(ip string, _ Workload) Workload {
	return resolver.ResolveIP(ip)
}

func (resolver *K8sIPResolver) CacheDNS(ip string, dns string) Workload {
	resolver.dnsResolvedIps.Add(ip, dns)
	return Workload{
		Name:      dns,
		Namespace: "external",
		Kind:      "external",
		Zone:      "",
		Region:    "",
		Instance:  "",
	}
}

func (resolver *K8sIPResolver) StopWatching() {
	close(resolver.stopSignal)
}

// stripPod removes all fields from a Pod that the resolver doesn't need,
// reducing the informer cache footprint by ~90% per pod object.
func stripPod(obj interface{}) (interface{}, error) {
	pod, ok := obj.(*v1.Pod)
	if !ok {
		return obj, nil
	}
	pod.ManagedFields = nil
	pod.Annotations = nil
	pod.Finalizers = nil
	pod.Spec.Containers = nil
	pod.Spec.InitContainers = nil
	pod.Spec.Volumes = nil
	pod.Spec.EphemeralContainers = nil
	pod.Spec.ImagePullSecrets = nil
	pod.Spec.Tolerations = nil
	pod.Spec.Affinity = nil
	pod.Spec.TopologySpreadConstraints = nil
	pod.Status.Conditions = nil
	pod.Status.ContainerStatuses = nil
	pod.Status.InitContainerStatuses = nil
	pod.Status.EphemeralContainerStatuses = nil
	return pod, nil
}

// stripNode removes unneeded fields from a Node object.
func stripNode(obj interface{}) (interface{}, error) {
	node, ok := obj.(*v1.Node)
	if !ok {
		return obj, nil
	}
	node.ManagedFields = nil
	node.Annotations = nil
	node.Spec = v1.NodeSpec{}
	node.Status.Conditions = nil
	node.Status.Images = nil
	node.Status.VolumesAttached = nil
	node.Status.VolumesInUse = nil
	node.Status.Capacity = nil
	node.Status.Allocatable = nil
	return node, nil
}

// stripService removes unneeded fields from a Service object.
func stripService(obj interface{}) (interface{}, error) {
	svc, ok := obj.(*v1.Service)
	if !ok {
		return obj, nil
	}
	svc.ManagedFields = nil
	svc.Annotations = nil
	// Keep: Name, Namespace, Spec.Selector, Spec.ClusterIPs
	svc.Spec.Ports = nil
	svc.Status = v1.ServiceStatus{}
	return svc, nil
}

// stripOwnerOnly removes everything except ObjectMeta (for UID and OwnerReferences)
// from resources where we only need the ownership chain (ReplicaSet, Deployment, etc.).
func stripOwnerOnly(obj interface{}) (interface{}, error) {
	type objectMetaAccessor interface {
		GetObjectMeta() metav1.Object
	}
	if accessor, ok := obj.(objectMetaAccessor); ok {
		meta := accessor.GetObjectMeta()
		meta.SetManagedFields(nil)
		meta.SetAnnotations(nil)
		meta.SetLabels(nil)
	}
	// Type-specific spec/status clearing
	switch o := obj.(type) {
	case *appsv1.ReplicaSet:
		o.Spec = appsv1.ReplicaSetSpec{}
		o.Status = appsv1.ReplicaSetStatus{}
		// Restore OwnerReferences (cleared spec removes nothing we need, they're in ObjectMeta)
	case *appsv1.Deployment:
		o.Spec = appsv1.DeploymentSpec{}
		o.Status = appsv1.DeploymentStatus{}
	case *appsv1.DaemonSet:
		o.Spec = appsv1.DaemonSetSpec{}
		o.Status = appsv1.DaemonSetStatus{}
	case *appsv1.StatefulSet:
		o.Spec = appsv1.StatefulSetSpec{}
		o.Status = appsv1.StatefulSetStatus{}
	case *batchv1.Job:
		o.Spec = batchv1.JobSpec{}
		o.Status = batchv1.JobStatus{}
	case *batchv1.CronJob:
		o.Spec = batchv1.CronJobSpec{}
		o.Status = batchv1.CronJobStatus{}
	}
	return obj, nil
}

func (resolver *K8sIPResolver) StartWatching() error {
	factory := informers.NewSharedInformerFactory(resolver.clientset, time.Minute*10)
	// Define individual informers
	podInformer := factory.Core().V1().Pods().Informer()
	nodeInformer := factory.Core().V1().Nodes().Informer()
	replicaSetInformer := factory.Apps().V1().ReplicaSets().Informer()
	daemonSetInformer := factory.Apps().V1().DaemonSets().Informer()
	statefulSetInformer := factory.Apps().V1().StatefulSets().Informer()
	jobInformer := factory.Batch().V1().Jobs().Informer()
	cronJobInformer := factory.Batch().V1().CronJobs().Informer()
	serviceInformer := factory.Core().V1().Services().Informer()
	deploymentInformer := factory.Apps().V1().Deployments().Informer()

	// Strip unneeded fields from objects before they enter the informer cache.
	// The informer stores full K8s objects internally, but we only need minimal
	// fields. This reduces memory by ~80% for the informer cache (the biggest
	// contributor on clusters with hundreds of pods/replicasets).
	podInformer.SetTransform(stripPod)
	nodeInformer.SetTransform(stripNode)
	replicaSetInformer.SetTransform(stripOwnerOnly)
	daemonSetInformer.SetTransform(stripOwnerOnly)
	statefulSetInformer.SetTransform(stripOwnerOnly)
	jobInformer.SetTransform(stripOwnerOnly)
	cronJobInformer.SetTransform(stripOwnerOnly)
	serviceInformer.SetTransform(stripService)
	deploymentInformer.SetTransform(stripOwnerOnly)

	resolver.addPodHandlers(podInformer)
	resolver.addNodeHandlers(nodeInformer)
	resolver.addReplicaSetHandlers(replicaSetInformer)
	resolver.addDaemonSetHandlers(daemonSetInformer)
	resolver.addStatefulSetHandlers(statefulSetInformer)
	resolver.addJobHandlers(jobInformer)
	resolver.addCronJobHandlers(cronJobInformer)
	resolver.addServiceHandlers(serviceInformer)
	resolver.addDeploymentHandlers(deploymentInformer)

	// Start informers and wait for initial list+watch sync.
	// The event handlers populate resolver.snapshot.* as objects arrive.
	factory.Start(resolver.stopSignal)
	synced := factory.WaitForCacheSync(resolver.stopSignal)
	for informerType, ok := range synced {
		if !ok {
			return fmt.Errorf("informer sync failed for %v", informerType)
		}
	}

	// Re-process IP mappings in the correct priority order
	// (services → nodes → pods) to handle IP collisions deterministically.
	log.Printf("Informer cache synced, building IP mappings")
	resolver.updateIpMapping()
	log.Printf("IP mappings built")

	return nil
}

func (resolve *K8sIPResolver) addReplicaSetHandlers(replicaSetInformer cache.SharedIndexInformer) {
	replicaSetInformer.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc: func(obj interface{}) {
			rs, ok := objectAs[*appsv1.ReplicaSet](obj)
			if !ok {
				return
			}
			resolve.snapshot.ReplicaSets.Store(rs.UID, MinimalOwnerInfo{
				OwnerReferences: rs.OwnerReferences,
			})
		},
		UpdateFunc: func(oldObj, newObj interface{}) {
			rs, ok := objectAs[*appsv1.ReplicaSet](newObj)
			if !ok {
				return
			}
			resolve.snapshot.ReplicaSets.Store(rs.UID, MinimalOwnerInfo{
				OwnerReferences: rs.OwnerReferences,
			})
		},
		DeleteFunc: func(obj interface{}) {
			rs, ok := deletedObject[*appsv1.ReplicaSet](obj)
			if !ok {
				return
			}
			resolve.snapshot.ReplicaSets.Delete(rs.UID)
		},
	})
}

// deletedObject extracts the deleted object from an informer DeleteFunc payload.
//
// client-go does not always deliver the object itself on a delete. When the
// watch is interrupted and the final delete event is missed, the informer
// resyncs and delivers a cache.DeletedFinalStateUnknown tombstone wrapping the
// last known state. Asserting the payload directly panics on that tombstone,
// and because these handlers run on the shared informer's goroutine the panic
// reaches k8s.io/apimachinery's runtime handler, which is fatal — the whole
// agent exits and the pod restarts.
//
// Reported from a customer cluster where node-agent crashlooped 15 times:
//
//	panic: interface conversion: interface {} is cache.DeletedFinalStateUnknown, not *v1.Pod
//
// A tombstone whose payload is the wrong type, or nil, is not recoverable — the
// caller skips that delete rather than dying.
func deletedObject[T any](obj interface{}) (T, bool) {
	if o, ok := obj.(T); ok {
		return o, true
	}
	if tombstone, ok := obj.(cache.DeletedFinalStateUnknown); ok {
		if o, ok := tombstone.Obj.(T); ok {
			return o, true
		}
	}
	var zero T
	klog.V(2).Infof("ignoring delete event with unexpected payload %T", obj)
	return zero, false
}

// objectAs asserts an add/update informer payload to T without panicking.
//
// Add and update never carry a tombstone, so unlike deletedObject there is
// nothing to unwrap — but the assertion is still on the shared informer's
// goroutine, where a panic reaches apimachinery's runtime handler and kills the
// process. The informers here also register transform functions (stripPod,
// stripNode, stripService) that return the object unchanged when their own
// assertion fails, so an unexpected type can reach a handler rather than being
// filtered out.
//
// Skipping the event is the right failure mode: the resolver loses one object
// until the next resync, instead of taking the agent down.
func objectAs[T any](obj interface{}) (T, bool) {
	if o, ok := obj.(T); ok {
		return o, true
	}
	var zero T
	klog.V(2).Infof("ignoring event with unexpected payload %T", obj)
	return zero, false
}

func (resolve *K8sIPResolver) addDaemonSetHandlers(daemonSetInformer cache.SharedIndexInformer) {
	daemonSetInformer.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc: func(obj interface{}) {
			ds, ok := objectAs[*appsv1.DaemonSet](obj)
			if !ok {
				return
			}
			resolve.snapshot.DaemonSets.Store(ds.UID, MinimalOwnerInfo{
				OwnerReferences: ds.OwnerReferences,
			})
		},
		UpdateFunc: func(oldObj, newObj interface{}) {
			ds, ok := objectAs[*appsv1.DaemonSet](newObj)
			if !ok {
				return
			}
			resolve.snapshot.DaemonSets.Store(ds.UID, MinimalOwnerInfo{
				OwnerReferences: ds.OwnerReferences,
			})
		},
		DeleteFunc: func(obj interface{}) {
			ds, ok := deletedObject[*appsv1.DaemonSet](obj)
			if !ok {
				return
			}
			resolve.snapshot.DaemonSets.Delete(ds.UID)
		},
	})
}

func (resolve *K8sIPResolver) addStatefulSetHandlers(statefulSetInformer cache.SharedIndexInformer) {
	statefulSetInformer.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc: func(obj interface{}) {
			ss, ok := objectAs[*appsv1.StatefulSet](obj)
			if !ok {
				return
			}
			resolve.snapshot.StatefulSets.Store(ss.UID, MinimalOwnerInfo{
				OwnerReferences: ss.OwnerReferences,
			})
		},
		UpdateFunc: func(oldObj, newObj interface{}) {
			ss, ok := objectAs[*appsv1.StatefulSet](newObj)
			if !ok {
				return
			}
			resolve.snapshot.StatefulSets.Store(ss.UID, MinimalOwnerInfo{
				OwnerReferences: ss.OwnerReferences,
			})
		},
		DeleteFunc: func(obj interface{}) {
			ss, ok := deletedObject[*appsv1.StatefulSet](obj)
			if !ok {
				return
			}
			resolve.snapshot.StatefulSets.Delete(ss.UID)
		},
	})
}

func (resolve *K8sIPResolver) addJobHandlers(jobInformer cache.SharedIndexInformer) {
	jobInformer.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc: func(obj interface{}) {
			job, ok := objectAs[*batchv1.Job](obj)
			if !ok {
				return
			}
			resolve.snapshot.Jobs.Store(job.UID, MinimalOwnerInfo{
				OwnerReferences: job.OwnerReferences,
			})
		},
		UpdateFunc: func(oldObj, newObj interface{}) {
			job, ok := objectAs[*batchv1.Job](newObj)
			if !ok {
				return
			}
			resolve.snapshot.Jobs.Store(job.UID, MinimalOwnerInfo{
				OwnerReferences: job.OwnerReferences,
			})
		},
		DeleteFunc: func(obj interface{}) {
			job, ok := deletedObject[*batchv1.Job](obj)
			if !ok {
				return
			}
			resolve.snapshot.Jobs.Delete(job.UID)
		},
	})
}

func (resolve *K8sIPResolver) addCronJobHandlers(cronJobInformer cache.SharedIndexInformer) {
	cronJobInformer.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc: func(obj interface{}) {
			cronJob, ok := objectAs[*batchv1.CronJob](obj)
			if !ok {
				return
			}
			resolve.snapshot.CronJobs.Store(cronJob.UID, MinimalOwnerInfo{
				OwnerReferences: cronJob.OwnerReferences,
			})
		},
		UpdateFunc: func(oldObj, newObj interface{}) {
			cronJob, ok := objectAs[*batchv1.CronJob](newObj)
			if !ok {
				return
			}
			resolve.snapshot.CronJobs.Store(cronJob.UID, MinimalOwnerInfo{
				OwnerReferences: cronJob.OwnerReferences,
			})
		},
		DeleteFunc: func(obj interface{}) {
			cronJob, ok := deletedObject[*batchv1.CronJob](obj)
			if !ok {
				return
			}
			resolve.snapshot.CronJobs.Delete(cronJob.UID)
		},
	})
}

func (resolve *K8sIPResolver) addServiceHandlers(serviceInformer cache.SharedIndexInformer) {
	serviceInformer.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc: func(obj interface{}) {
			service, ok := objectAs[*v1.Service](obj)
			if !ok {
				return
			}
			minSvc := MinimalService{
				Name:       service.Name,
				Namespace:  service.Namespace,
				Selector:   service.Spec.Selector,
				ClusterIPs: service.Spec.ClusterIPs,
			}
			resolve.snapshot.Services.Store(service.UID, minSvc)
			workload := resolve.resolveServiceWorkload(&minSvc)
			for _, clusterIp := range minSvc.ClusterIPs {
				if clusterIp != "None" {
					resolve.storeWorkloadsIP(clusterIp, &workload)
				}
			}
		},
		UpdateFunc: func(oldObj, newObj interface{}) {
			oldService, ok := objectAs[*v1.Service](oldObj)
			if !ok {
				return
			}
			service, ok := objectAs[*v1.Service](newObj)
			if !ok {
				return
			}
			minSvc := MinimalService{
				Name:       service.Name,
				Namespace:  service.Namespace,
				Selector:   service.Spec.Selector,
				ClusterIPs: service.Spec.ClusterIPs,
			}
			resolve.snapshot.Services.Store(service.UID, minSvc)
			// Delete old ClusterIPs that are no longer present
			newIPs := make(map[string]bool, len(service.Spec.ClusterIPs))
			for _, ip := range service.Spec.ClusterIPs {
				newIPs[ip] = true
			}
			for _, oldIP := range oldService.Spec.ClusterIPs {
				if oldIP != "None" && !newIPs[oldIP] {
					resolve.ipsMap.Delete(oldIP)
				}
			}
			workload := resolve.resolveServiceWorkload(&minSvc)
			for _, clusterIp := range minSvc.ClusterIPs {
				if clusterIp != "None" {
					resolve.storeWorkloadsIP(clusterIp, &workload)
				}
			}
		},
		DeleteFunc: func(obj interface{}) {
			service, ok := deletedObject[*v1.Service](obj)
			if !ok {
				return
			}
			resolve.snapshot.Services.Delete(service.UID)
			for _, clusterIp := range service.Spec.ClusterIPs {
				if clusterIp != "None" {
					resolve.ipsMap.Delete(clusterIp)
				}
			}
		},
	})
}

func (resolve *K8sIPResolver) addDeploymentHandlers(deploymentInformer cache.SharedIndexInformer) {
	deploymentInformer.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc: func(obj interface{}) {
			deployment, ok := objectAs[*appsv1.Deployment](obj)
			if !ok {
				return
			}
			resolve.snapshot.Deployments.Store(deployment.UID, MinimalOwnerInfo{
				OwnerReferences: deployment.OwnerReferences,
			})
		},
		UpdateFunc: func(oldObj, newObj interface{}) {
			deployment, ok := objectAs[*appsv1.Deployment](newObj)
			if !ok {
				return
			}
			resolve.snapshot.Deployments.Store(deployment.UID, MinimalOwnerInfo{
				OwnerReferences: deployment.OwnerReferences,
			})
		},
		DeleteFunc: func(obj interface{}) {
			deployment, ok := deletedObject[*appsv1.Deployment](obj)
			if !ok {
				return
			}
			resolve.snapshot.Deployments.Delete(deployment.UID)
		},
	})
}

func (resolver *K8sIPResolver) addPodHandlers(podInformer cache.SharedIndexInformer) {
	podInformer.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc: func(obj interface{}) {
			pod, ok := objectAs[*v1.Pod](obj)
			if !ok {
				return
			}
			resolver.handlePodAdd(pod)
		},
		UpdateFunc: func(oldObj, newObj interface{}) {
			oldPod, ok := objectAs[*v1.Pod](oldObj)
			if !ok {
				return
			}
			newPod, ok := objectAs[*v1.Pod](newObj)
			if !ok {
				return
			}
			// Clean old IPs that are no longer present
			newIPs := make(map[string]bool, len(newPod.Status.PodIPs))
			for _, ip := range newPod.Status.PodIPs {
				newIPs[ip.IP] = true
			}
			for _, oldIP := range oldPod.Status.PodIPs {
				if !newIPs[oldIP.IP] {
					resolver.podIpsMap.Remove(oldIP.IP)
				}
			}
			resolver.handlePodAdd(newPod)
		},
		DeleteFunc: func(obj interface{}) {
			pod, ok := deletedObject[*v1.Pod](obj)
			if !ok {
				return
			}
			resolver.snapshot.Pods.Delete(pod.UID)
			resolver.snapshot.PodDescriptors.Delete(pod.UID)
			resolver.snapshot.PodNameIndex.Delete(pod.Namespace + "/" + pod.Name)
			for _, podIp := range pod.Status.PodIPs {
				resolver.podIpsMap.Remove(podIp.IP)
			}
		},
	})
}

func (resolver *K8sIPResolver) handlePodAdd(pod *v1.Pod) bool {
	minPod := MinimalPod{
		UID:             pod.UID,
		Name:            pod.Name,
		Namespace:       pod.Namespace,
		Labels:          pod.Labels,
		NodeName:        pod.Spec.NodeName,
		PodIPs:          pod.Status.PodIPs,
		OwnerReferences: pod.ObjectMeta.OwnerReferences,
	}
	resolver.snapshot.Pods.Store(pod.UID, minPod)
	resolver.snapshot.PodNameIndex.Store(pod.Namespace+"/"+pod.Name, pod.UID)
	entry := resolver.resolvePodDescriptor(&minPod)
	instanceMeta, ok := resolver.instanceMetaMap.Load(pod.Spec.NodeName)
	region := ""
	zone := ""
	if ok {
		instanceMeta, ok := instanceMeta.(InstanceMeta)
		if ok {
			region = instanceMeta.Region
			zone = instanceMeta.Zone
		} else {
			klog.V(5).Infof("type confusion in instance meta for node %s", pod.Spec.NodeName)
		}
	}
	for _, podIp := range pod.Status.PodIPs {
		resolver.storeWorkloadsIP(podIp.IP, &entry)
		podWorkload := Workload{
			Name:      pod.Name,
			Namespace: pod.Namespace,
			Kind:      "pod",
			Region:    region,
			Zone:      zone,
			Instance:  pod.Spec.NodeName,
		}
		resolver.storePodsIP(podIp.IP, &podWorkload)
	}
	return false
}

func (resolver *K8sIPResolver) addNodeHandlers(nodeInformer cache.SharedIndexInformer) {
	nodeInformer.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc: func(obj interface{}) {
			node, ok := objectAs[*v1.Node](obj)
			if !ok {
				return
			}
			shouldReturn := resolver.handleNodeEvent(node)
			if shouldReturn {
				return
			}
		},
		UpdateFunc: func(oldObj, newObj interface{}) {
			node, ok := objectAs[*v1.Node](newObj)
			if !ok {
				return
			}
			shouldReturn := resolver.handleNodeEvent(node)
			if shouldReturn {
				return
			}
		},
		DeleteFunc: func(obj interface{}) {
			node, ok := deletedObject[*v1.Node](obj)
			if !ok {
				return
			}
			resolver.snapshot.Nodes.Delete(node.UID)
			resolver.instanceMetaMap.Delete(node.Name)
		},
	})
}

func (resolver *K8sIPResolver) handleNodeEvent(node *v1.Node) bool {
	resolver.snapshot.Nodes.Store(node.UID, MinimalNode{
		Name:      node.Name,
		Labels:    node.Labels,
		Addresses: node.Status.Addresses,
	})
	region := node.Labels["topology.kubernetes.io/region"]
	zone := node.Labels["topology.kubernetes.io/zone"]
	meta := InstanceMeta{
		Region:   region,
		Zone:     zone,
		Instance: node.Name,
	}
	resolver.instanceMetaMap.Store(node.Name, meta)
	for _, nodeAddress := range node.Status.Addresses {
		resolver.storeWorkloadsIP(nodeAddress.Address, &Workload{
			Name:      node.Name,
			Namespace: "node",
			Kind:      "node",
			Region:    region,
			Zone:      zone,
			Instance:  node.Name,
		})
	}
	return false
}

// add mapping from ip to resolved host to an existing map,
// based on the given cluster snapshot
func (resolver *K8sIPResolver) updateIpMapping() {
	// because IP collisions may occur and lead to overwrites in the map, the order is important
	// we go from less "favorable" to more "favorable" -
	// services -> running pods -> nodes

	resolver.snapshot.Services.Range(func(key any, val any) bool {
		svc, ok := val.(MinimalService)
		if !ok {
			log.Printf("Type confusion in services map")
			return true // continue
		}
		workload := resolver.resolveServiceWorkload(&svc)
		for _, clusterIp := range svc.ClusterIPs {
			if clusterIp != "None" {
				resolver.storeWorkloadsIP(clusterIp, &workload)
			}
		}
		return true
	})

	resolver.snapshot.Nodes.Range(func(key any, value any) bool {
		node, ok := value.(MinimalNode)
		if !ok {
			log.Printf("Type confusion in nodes map")
			return true // continue
		}
		for _, nodeAddress := range node.Addresses {
			// extract region and zone from attributes
			region := node.Labels["topology.kubernetes.io/region"]
			zone := node.Labels["topology.kubernetes.io/zone"]
			meta := InstanceMeta{
				Region:   region,
				Zone:     zone,
				Instance: node.Name,
			}
			resolver.instanceMetaMap.Store(node.Name, meta)
			workload := Workload{
				Name:      node.Name,
				Namespace: "node",
				Kind:      "node",
				Region:    region,
				Zone:      zone,
				Instance:  node.Name,
			}
			resolver.storeWorkloadsIP(nodeAddress.Address, &workload)
		}
		return true
	})

	resolver.snapshot.Pods.Range(func(key, value any) bool {
		pod, ok := value.(MinimalPod)
		if !ok {
			log.Printf("Type confusion in pods map")
			return true // continue
		}
		entry := resolver.resolvePodDescriptor(&pod)
		for _, podIp := range pod.PodIPs {
			// if ip is already in the map, override only if current pod is running
			resolver.storeWorkloadsIP(podIp.IP, &entry)
			instanceMeta, ok := resolver.instanceMetaMap.Load(pod.NodeName)
			region := ""
			zone := ""
			if ok {
				instanceMeta, ok := instanceMeta.(InstanceMeta)
				if ok {
					region = instanceMeta.Region
					zone = instanceMeta.Zone
				} else {
					klog.V(5).Infof("type confusion in instance meta for node %s", pod.NodeName)
				}
			} else {
				log.Printf("Missing instance meta for node %s", pod.NodeName)
			}
			podWorkload := Workload{
				Name:      pod.Name,
				Namespace: pod.Namespace,
				Kind:      "pod",
				Region:    region,
				Zone:      zone,
				Instance:  pod.NodeName,
			}
			resolver.storePodsIP(podIp.IP, &podWorkload)
		}
		return true
	})
}

func (resolver *K8sIPResolver) storeWorkloadsIP(ip string, newWorkload *Workload) {
	// we want to override existing workload, unless the existing workload is a node and the new one isn't
	resolver.ipsMapMu.Lock()
	val, ok := resolver.ipsMap.Load(ip)
	if ok {
		existingWorkload, ok := val.(Workload)
		if ok {
			if existingWorkload.Kind == "node" && newWorkload.Kind != "node" {
				resolver.ipsMapMu.Unlock()
				return
			}
		}
	}
	resolver.ipsMap.Store(ip, *newWorkload)
	resolver.ipsMapMu.Unlock()
}

func (resolver *K8sIPResolver) storePodsIP(ip string, newWorkload *Workload) {
	resolver.podIpsMap.Add(ip, *newWorkload)
}

func (resolver *K8sIPResolver) resolveServiceWorkload(svc *MinimalService) Workload {
	workload := Workload{
		Name:      svc.Name,
		Namespace: svc.Namespace,
		Kind:      "Service",
	}
	if len(svc.Selector) == 0 {
		return workload
	}
	resolver.snapshot.Pods.Range(func(key any, value any) bool {
		pod, ok := value.(MinimalPod)
		if !ok || pod.Namespace != svc.Namespace || pod.Labels == nil {
			return true // continue
		}
		if labelsMatch(pod.Labels, svc.Selector) {
			owner := resolver.ResolvePodOwner(pod.Name, pod.Namespace)
			workload.Name = owner.Name
			workload.Kind = owner.Kind
			workload.Region = owner.Region
			workload.Zone = owner.Zone
			return false // stop iteration
		}
		return true // continue
	})
	return workload
}

func labelsMatch(labels, selector map[string]string) bool {
	for k, v := range selector {
		if labels[k] != v {
			return false
		}
	}
	return true
}

func getControllerOwnerRef(refs []metav1.OwnerReference) *metav1.OwnerReference {
	for i := range refs {
		if refs[i].Controller != nil && *refs[i].Controller {
			ref := refs[i]
			return &ref
		}
	}
	return nil
}

// maxOwnerChainDepth bounds the Pod -> ... -> top-level-controller climb.
// Genuine Kubernetes chains are at most two hops (Pod -> ReplicaSet ->
// Deployment, Pod -> Job -> CronJob); the headroom covers nested custom
// controllers while still terminating on a circular ownerReference.
const maxOwnerChainDepth = 10

// errOwnerNotCached means the owner object exists in the cluster but is not in
// our informer snapshot yet (informers still syncing), or was garbage-collected
// while its pods linger. This is TRANSIENT: the same lookup may succeed later,
// so callers must not memoize an identity derived from this failure.
//
// errUnsupportedOwnerKind means the owner is a kind we do not track (e.g. a
// custom controller like Argo Rollouts). This is TERMINAL: retrying will never
// help, so the identity we already have is the best available and is safe to
// cache.
var (
	errOwnerNotCached       = errors.New("owner not in informer cache")
	errUnsupportedOwnerKind = errors.New("unsupported owner kind")
)

func (resolver *K8sIPResolver) getControllerOfOwner(owner *metav1.OwnerReference) (*metav1.OwnerReference, error) {
	var m *sync.Map
	switch owner.Kind {
	case "ReplicaSet":
		m = &resolver.snapshot.ReplicaSets
	case "DaemonSet":
		m = &resolver.snapshot.DaemonSets
	case "StatefulSet":
		m = &resolver.snapshot.StatefulSets
	case "Job":
		m = &resolver.snapshot.Jobs
	case "Deployment":
		m = &resolver.snapshot.Deployments
	case "CronJob":
		m = &resolver.snapshot.CronJobs
	default:
		return nil, fmt.Errorf("%w: %s", errUnsupportedOwnerKind, owner.Kind)
	}
	val, ok := m.Load(owner.UID)
	if !ok {
		return nil, fmt.Errorf("%w: %s %s", errOwnerNotCached, owner.Kind, owner.UID)
	}
	info, ok := val.(MinimalOwnerInfo)
	if !ok {
		klog.V(5).Infof("type confusion in owner cache for %s %s", owner.Kind, owner.UID)
		return nil, fmt.Errorf("%w: %s %s", errOwnerNotCached, owner.Kind, owner.UID)
	}
	return getControllerOwnerRef(info.OwnerReferences), nil
}

// podTemplateHashRe matches the suffix the Deployment controller appends when
// it names a ReplicaSet: the pod-template-hash. Kubernetes encodes that hash
// with an alphanumeric alphabet that excludes vowels (to avoid generating
// words), giving 6-11 character segments in practice.
var podTemplateHashRe = regexp.MustCompile(`^[bcdfghjklmnpqrstvwxz2456789]{6,11}$`)

// stripPodTemplateHash turns a Deployment-generated ReplicaSet name
// ("llm-server-779f867dc9") into its Deployment name ("llm-server").
//
// It returns ok=false when the name does not carry a pod-template-hash suffix
// — a ReplicaSet created directly rather than by a Deployment ("my-app") — so
// that a bare ReplicaSet is never silently renamed to a Deployment that does
// not exist. A Deployment whose own name ends in a hash-shaped segment is
// unaffected: only the final segment is removed, e.g.
// "foo-2456789-7d9f8bcdfg" -> "foo-2456789".
func stripPodTemplateHash(name string) (string, bool) {
	i := strings.LastIndex(name, "-")
	if i <= 0 || i == len(name)-1 {
		return name, false
	}
	if !podTemplateHashRe.MatchString(name[i+1:]) {
		return name, false
	}
	return name[:i], true
}

// workloadIdentityLabels defines the priority order for finding a stable
// workload identity from pod labels when no higher-level controller exists.
var workloadIdentityLabels = []string{
	"app.kubernetes.io/name",
	"app",
	"app.kubernetes.io/component",
	"component",
}

// resolveEphemeralWorkloadName returns a stable workload name for bare pods
// and standalone Jobs by checking standard Kubernetes labels. Falls back to
// "<namespace>-ephemeral" to prevent cardinality explosion from unique pod names.
func resolveEphemeralWorkloadName(labels map[string]string, namespace string) string {
	for _, key := range workloadIdentityLabels {
		if val, ok := labels[key]; ok && val != "" {
			return val
		}
	}
	return namespace + "-ephemeral"
}

// labelDerivedOwner names the label that carries a stable workload name, and
// the kind to publish with it.
type labelDerivedOwner struct {
	nameLabel string
	kind      string
}

// labelDerivedOwners covers custom controllers whose direct pod owner is
// created per pod, so publishing it would mint a new workload for every pod.
// The informer cache cannot climb these chains (the owners are CRDs we hold no
// informer or RBAC for), so the stable workload name is read from a label the
// controller stamps on every pod it creates.
var labelDerivedOwners = map[schema.GroupKind]labelDerivedOwner{
	// GitHub Actions Runner Controller (gha-runner-scale-set): Pod ->
	// EphemeralRunner (one per job) -> EphemeralRunnerSet (renamed whenever the
	// runner spec changes) -> AutoscalingRunnerSet.
	{Group: "actions.github.com", Kind: "EphemeralRunner"}: {
		nameLabel: "actions.github.com/scale-set-name",
		kind:      "AutoscalingRunnerSet",
	},
}

// resolveLabelDerivedOwner returns the stable workload for a pod whose
// controller is listed in labelDerivedOwners. ok is false when the owner is not
// listed or the pod lacks the label, leaving the caller's resolution intact.
func resolveLabelDerivedOwner(owner metav1.OwnerReference, labels map[string]string) (name, kind string, ok bool) {
	gv, err := schema.ParseGroupVersion(owner.APIVersion)
	if err != nil {
		return "", "", false
	}
	derived, ok := labelDerivedOwners[schema.GroupKind{Group: gv.Group, Kind: owner.Kind}]
	if !ok {
		return "", "", false
	}
	name = labels[derived.nameLabel]
	if name == "" {
		return "", "", false
	}
	return name, derived.kind, true
}

// ownerChain climbs from a pod's controller to its topmost owner (Pod ->
// ReplicaSet -> Deployment) and returns every owner on the way, the controller
// first. complete is false when the climb stopped at an owner the informers have
// not delivered yet: a later call may then return more.
func (resolver *K8sIPResolver) ownerChain(pod *MinimalPod, controller *metav1.OwnerReference) (chain []PodOwner, complete bool) {
	complete = true
	current := controller
	chain = append(chain, PodOwner{Kind: current.Kind, Name: current.Name})
	// The climb is depth-bounded. OwnerReferences are client-settable, so a
	// circular chain (buggy controller, hand-edited ownerRef) would otherwise
	// loop forever and wedge the collector goroutine, stalling every metric this
	// resolver feeds. Real chains are at most two hops (Pod -> ReplicaSet ->
	// Deployment, Pod -> Job -> CronJob).
	for depth := 0; ; depth++ {
		if depth >= maxOwnerChainDepth {
			// Exhausting the bound means the chain is malformed. Treat it as
			// terminal rather than transient: re-walking it on every scrape would
			// burn CPU forever, and retrying cannot fix a cycle. Keep the owners
			// resolved so far.
			klog.Warningf("owner chain for pod %s/%s exceeded max depth %d at %s/%s — possible circular ownerReferences",
				pod.Namespace, pod.Name, maxOwnerChainDepth, current.Kind, current.Name)
			break
		}
		next, err := resolver.getControllerOfOwner(current)
		if err != nil {
			if errors.Is(err, errOwnerNotCached) {
				complete = false
			}
			klog.V(5).Infof("couldn't retrieve owner of %s/%s (%s): %v", pod.Namespace, current.Name, current.Kind, err)
			break
		}
		if next == nil {
			// Reached the top of the chain.
			break
		}
		chain = append(chain, PodOwner{Kind: next.Kind, Name: next.Name})
		current = next
	}

	// Fallback for a ReplicaSet at the top: its owning Deployment was not in the
	// cache, so derive the Deployment name from the ReplicaSet's pod-template
	// hash suffix rather than publishing a name that churns on every rollout.
	// Only applied to the `<name>-<hash>` form that Deployments generate; a bare
	// ReplicaSet (created directly, no hash suffix) is left untouched.
	top := &chain[len(chain)-1]
	if top.Kind == "ReplicaSet" {
		if stripped, ok := stripPodTemplateHash(top.Name); ok {
			*top = PodOwner{Kind: "Deployment", Name: stripped}
		}
	}
	return chain, complete
}

func (resolver *K8sIPResolver) resolvePodDescriptor(pod *MinimalPod) Workload {
	existing, ok := resolver.snapshot.PodDescriptors.Load(pod.UID)
	if ok {
		result, ok := existing.(Workload)
		if ok {
			return result
		}
	}
	name := pod.Name
	namespace := pod.Namespace
	kind := "pod"

	// cacheable stays true only while every step of the ownership climb either
	// succeeded or failed terminally. A TRANSIENT failure (owner not yet in the
	// informer cache) must not be memoized: doing so pins the pod to an
	// intermediate identity — typically the ReplicaSet — for its entire
	// lifetime, which is what produced duplicate `<deploy>` / `<deploy>-<hash>`
	// series with kind=Deployment and kind=ReplicaSet for the same workload.
	cacheable := true

	if controller := getControllerOwnerRef(pod.OwnerReferences); controller != nil {
		if derivedName, derivedKind, ok := resolveLabelDerivedOwner(*controller, pod.Labels); ok {
			name, kind = derivedName, derivedKind
		} else {
			var chain []PodOwner
			chain, cacheable = resolver.ownerChain(pod, controller)
			top := chain[len(chain)-1] // the real workload
			name, kind = top.Name, top.Kind
		}
	}

	// Aggregate ephemeral workloads (bare pods and standalone Jobs) to prevent
	// cardinality explosion from unique pod/job names (e.g. Airflow task pods).
	if *flags.AggregateEphemeralWorkloads && (kind == "pod" || kind == "Job") {
		name = resolveEphemeralWorkloadName(pod.Labels, namespace)
	}

	instanceMeta, ok := resolver.instanceMetaMap.Load(pod.NodeName)
	region := ""
	zone := ""
	if ok {
		instanceMeta, ok := instanceMeta.(InstanceMeta)
		if ok {
			region = instanceMeta.Region
			zone = instanceMeta.Zone
		} else {
			klog.V(5).Infof("type confusion in instance meta for node %s", pod.NodeName)
		}
	} else {
		klog.V(5).Infof("missing instance meta for node %s", pod.NodeName)
		if klog.V(5).Enabled() {
			resolver.instanceMetaMap.Range(func(key, value interface{}) bool {
				klog.V(5).Infof("instance meta key: %s, value: %v", key, value)
				return true
			})
		}
	}
	result := Workload{
		Name:      name,
		Namespace: namespace,
		Kind:      kind,
		Region:    region,
		Zone:      zone,
		Instance:  pod.NodeName,
	}
	// Only memoize a fully-resolved identity. If an owner was missing from the
	// informer cache we return the best-effort value for this scrape but leave
	// the descriptor uncached, so the next call retries once informers sync.
	if cacheable {
		resolver.snapshot.PodDescriptors.Store(pod.UID, result)
	}
	return result
}

// errPodNotCached means the informers have not delivered the pod, or have
// already dropped it.
var errPodNotCached = errors.New("pod not in informer cache")

func (resolver *K8sIPResolver) cachedPod(podName string, podNamespace string) (*MinimalPod, error) {
	uidVal, ok := resolver.snapshot.PodNameIndex.Load(podNamespace + "/" + podName)
	if !ok {
		return nil, errPodNotCached
	}
	uid, ok := uidVal.(types.UID)
	if !ok {
		return nil, fmt.Errorf("type confusion in PodNameIndex for %s/%s", podNamespace, podName)
	}
	podVal, ok := resolver.snapshot.Pods.Load(uid)
	if !ok {
		return nil, errPodNotCached
	}
	pod, ok := podVal.(MinimalPod)
	if !ok {
		return nil, fmt.Errorf("type confusion in Pods cache for %s/%s", podNamespace, podName)
	}
	return &pod, nil
}

func (resolver *K8sIPResolver) fetchPod(podName string, podNamespace string) (*MinimalPod, error) {
	pod, err := resolver.clientset.CoreV1().Pods(podNamespace).Get(context.Background(), podName, metav1.GetOptions{})
	if err != nil {
		return nil, err
	}
	return &MinimalPod{
		UID:             pod.UID,
		Name:            pod.Name,
		Namespace:       pod.Namespace,
		Labels:          pod.Labels,
		NodeName:        pod.Spec.NodeName,
		PodIPs:          pod.Status.PodIPs,
		OwnerReferences: pod.ObjectMeta.OwnerReferences,
	}, nil
}

func (resolver *K8sIPResolver) ResolvePodOwner(podName string, podNamespace string) Workload {
	pod, err := resolver.cachedPod(podName, podNamespace)
	if errors.Is(err, errPodNotCached) {
		// Fallback to API server if not in cache (should be rare)
		pod, err = resolver.fetchPod(podName, podNamespace)
		if err != nil {
			return Workload{
				Name:      podName,
				Namespace: podNamespace,
				// Lowercase "pod" to match resolvePodDescriptor's default. This path
				// previously returned "Pod", so an unowned pod got a different kind
				// depending on which code path resolved it, splitting one workload
				// across two series. The lowercase spelling is the one already
				// present in the TSDB, and it keeps the convention that non-k8s-owner
				// sentinels ("pod", "node", "external") are lowercase while real
				// owner Kinds ("Deployment", "StatefulSet") keep their k8s casing.
				Kind: "pod",
			}
		}
	}
	if err != nil {
		klog.V(5).Infoln(err)
		return Workload{}
	}
	return resolver.resolvePodDescriptor(pod)
}

// ResolvePodOwnerChain returns a pod's owners under their own names, its
// controller first and its topmost owner last. ResolvePodOwner instead gives the
// identity metrics use, where a standalone Job is aggregated to bound cardinality
// and an operator's object hides the StatefulSet it created.
//
// complete is false when a later call may return more: the pod was not found, or
// an owner is not cached yet. With cacheOnly, a pod missing from the cache is not
// looked up on the API server.
func (resolver *K8sIPResolver) ResolvePodOwnerChain(podName string, podNamespace string, cacheOnly bool) (owners []PodOwner, complete bool) {
	pod, err := resolver.cachedPod(podName, podNamespace)
	if errors.Is(err, errPodNotCached) && !cacheOnly {
		pod, err = resolver.fetchPod(podName, podNamespace)
	}
	if err != nil {
		klog.V(5).Infof("couldn't resolve the owners of pod %s/%s: %v", podNamespace, podName, err)
		return nil, false
	}
	controller := getControllerOwnerRef(pod.OwnerReferences)
	if controller == nil {
		return nil, true
	}
	return resolver.ownerChain(pod, controller)
}
