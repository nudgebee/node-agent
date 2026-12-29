package common

import (
	"regexp"
	"strings"
)

var (
	// A ReplicaSet's pod-template-hash is written in the same safe alphabet as
	// the pod suffix (no vowels, no 0/1/3), 6-10 characters long. Matching any
	// hex here cut a Job's own suffix: Job shortjob-01's pod shortjob-01-rkpn7
	// was named shortjob.
	deploymentPodRegex = regexp.MustCompile(`(/k8s/[a-z0-9-]+/[a-z0-9-]+)-[bcdfghjklmnpqrstvwxz2456789]{6,10}-[bcdfghjklmnpqrstvwxz2456789]{5}/.+`)
	// A CronJob's Job is <cronjob>-<scheduled minute since the epoch>, 8 digits.
	cronjobRunPodRegex  = regexp.MustCompile(`(/k8s/[a-z0-9-]+/[a-z0-9-]+)-\d{8}-[bcdfghjklmnpqrstvwxz2456789]{5}/.+`)
	daemonsetPodRegex   = regexp.MustCompile(`(/k8s/[a-z0-9-]+/[a-z0-9-]+)-[bcdfghjklmnpqrstvwxz2456789]{5}/.+`)
	statefulsetPodRegex = regexp.MustCompile(`(/k8s/[a-z0-9-]+/[a-z0-9-]+)-\d+/.+`)
	cronjobPodRegex     = regexp.MustCompile(`^/k8s-cronjob/([a-z0-9-]+/[a-z0-9-]+)/.+`)
	// /ecs/<cluster>/<service>/<task-id>/<container>: every deployment has new task ids.
	ecsContainerRegex = regexp.MustCompile(`^(/ecs/[^/]+/[^/]+)/[^/]+/[^/]+$`)
)

func ContainerIdToOtelServiceName(containerId string) string {
	// A CronJob pod within its schedule window has a /k8s-cronjob/<ns>/<cronjob>/<container>
	// id (containers/registry.go); a run outside it keeps its pod name and maps to
	// /k8s/<ns>/<cronjob> below, so both get that name.
	if g := cronjobPodRegex.FindStringSubmatch(containerId); len(g) == 2 {
		return "/k8s/" + g[1]
	}
	if g := ecsContainerRegex.FindStringSubmatch(containerId); len(g) == 2 {
		return g[1]
	}
	if !strings.HasPrefix(containerId, "/k8s/") {
		return containerId
	}
	for _, r := range []*regexp.Regexp{cronjobRunPodRegex, deploymentPodRegex, daemonsetPodRegex, statefulsetPodRegex} {
		if g := r.FindStringSubmatch(containerId); len(g) == 2 {
			return g[1]
		}
	}
	return containerId
}
