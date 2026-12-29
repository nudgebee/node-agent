package containers

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/coroot/coroot-node-agent/cgroup"
	"github.com/coroot/coroot-node-agent/common"
	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"inet.af/netaddr"
)

const ecsTestURI = "http://169.254.170.2/v4/0f1e2d3c"

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// withECSEndpoint answers metadata requests with answer and returns the URLs requested.
func withECSEndpoint(t *testing.T, answer func() (int, string, error)) *[]string {
	t.Helper()
	var requested []string
	prev := *ecsMetadataClient
	ecsMetadataClient.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		requested = append(requested, r.URL.String())
		status, body, err := answer()
		if err != nil {
			return nil, err
		}
		return &http.Response{StatusCode: status, Status: http.StatusText(status), Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
	})
	ecsMetadataRetryAfter, ecsMetadataFailures = time.Time{}, 0
	t.Cleanup(func() {
		*ecsMetadataClient = prev
		ecsMetadataRetryAfter, ecsMetadataFailures = time.Time{}, 0
	})
	return &requested
}

func ecsTestContainer(uri string) *ContainerMetadata {
	return &ContainerMetadata{
		name: "ecs-checkout-7-app-d2a8c3f0e1b4f7a90100",
		labels: map[string]string{
			ecsLabelCluster:              "shop",
			ecsLabelContainerName:        "app",
			ecsLabelTaskArn:              "arn:aws:ecs:us-east-1:123456789012:task/shop/9d7549331be24a6284b12238167e58b7",
			ecsLabelTaskDefinitionFamily: "checkout-family",
		},
		env: map[string]string{ecsMetadataURIEnv: uri},
	}
}

func ecsTestId(md *ContainerMetadata) ContainerID {
	return calcId(&cgroup.Cgroup{ContainerType: cgroup.ContainerTypeDocker, ContainerId: "b2754197"}, md)
}

func TestECSContainerId(t *testing.T) {
	requested := withECSEndpoint(t, func() (int, string, error) { return 200, `{"ServiceName":"checkout"}`, nil })
	md := ecsTestContainer(ecsTestURI)
	require.NoError(t, ecsEnrichMetadata(md))
	assert.Equal(t, []string{ecsTestURI + "/task"}, *requested)
	assert.Equal(t, ContainerID("/ecs/shop/checkout/9d7549331be24a6284b12238167e58b7/app"), ecsTestId(md))

	md.labels[ecsLabelCluster] = "arn:aws:ecs:us-east-1:123456789012:cluster/shop"
	assert.Equal(t, ContainerID("/ecs/shop/checkout/9d7549331be24a6284b12238167e58b7/app"), ecsTestId(md), "cluster configured as an ARN")

	pause := ecsTestContainer(ecsTestURI)
	pause.labels[ecsLabelContainerName] = ecsPauseContainerName
	require.NoError(t, ecsEnrichMetadata(pause))
	assert.Equal(t, ContainerID(""), ecsTestId(pause), "pause containers are not tracked")
	assert.Len(t, *requested, 1)
}

func TestECSTaskWithoutService(t *testing.T) {
	for name, answer := range map[string]func() (int, string, error){
		"standalone task": func() (int, string, error) { return 200, `{"Cluster":"shop"}`, nil },
		"unknown task":    func() (int, string, error) { return 404, "", nil },
	} {
		t.Run(name, func(t *testing.T) {
			withECSEndpoint(t, answer)
			md := ecsTestContainer(ecsTestURI)
			require.NoError(t, ecsEnrichMetadata(md))
			assert.Equal(t, ContainerID("/ecs/shop/checkout-family/9d7549331be24a6284b12238167e58b7/app"), ecsTestId(md))
			assert.Zero(t, ecsMetadataFailures)
		})
	}
}

// The variable comes from the container's image, so only the address the ECS agent
// serves on may be requested.
func TestECSMetadataOtherHosts(t *testing.T) {
	requested := withECSEndpoint(t, func() (int, string, error) { return 200, `{"ServiceName":"x"}`, nil })
	for _, uri := range []string{
		"",
		"http://192.0.2.1/v4/0f1e2d3c",
		"http://169.254.169.254/latest/meta-data",
		"http://169.254.170.2:8080/v4/0f1e2d3c",
		"http://169.254.170.2@192.0.2.1/v4/0f1e2d3c",
		"https://169.254.170.2/v4/0f1e2d3c",
		"http://[::1/",
	} {
		md := ecsTestContainer(uri)
		require.NoError(t, ecsEnrichMetadata(md), uri)
		assert.Empty(t, md.ecsService, uri)
	}
	assert.Empty(t, *requested)
}

// A container is not named while its service may still become known, and is named
// after its task definition once the endpoint has kept failing.
func TestECSMetadataUnavailable(t *testing.T) {
	for name, failure := range map[string]func() (int, string, error){
		"unreachable": func() (int, string, error) { return 0, "", errors.New("connection refused") },
		"throttled":   func() (int, string, error) { return 429, "", nil },
		"not json":    func() (int, string, error) { return 200, "<html>", nil },
	} {
		t.Run(name, func(t *testing.T) {
			answer := failure
			requested := withECSEndpoint(t, func() (int, string, error) { return answer() })
			for i := 1; i < ecsMetadataMaxFailures; i++ {
				require.ErrorIs(t, ecsEnrichMetadata(ecsTestContainer(ecsTestURI)), errECSServiceUnknown)
				require.ErrorIs(t, ecsEnrichMetadata(ecsTestContainer(ecsTestURI)), errECSServiceUnknown, "no request before the retry interval ends")
				require.Len(t, *requested, i)
				ecsMetadataRetryAfter = time.Now()
			}
			for range 2 {
				md := ecsTestContainer(ecsTestURI)
				require.NoError(t, ecsEnrichMetadata(md))
				assert.Equal(t, ContainerID("/ecs/shop/checkout-family/9d7549331be24a6284b12238167e58b7/app"), ecsTestId(md))
			}
			require.Len(t, *requested, ecsMetadataMaxFailures)

			answer = func() (int, string, error) { return 200, `{"ServiceName":"checkout"}`, nil }
			ecsMetadataRetryAfter = time.Now()
			md := ecsTestContainer(ecsTestURI)
			require.NoError(t, ecsEnrichMetadata(md))
			assert.Equal(t, "checkout", md.ecsService)
			assert.Zero(t, ecsMetadataFailures)
		})
	}
}

// The processes of a container without a name are kept until the next attempt, and then
// reported again. Only the containers that were found to wait do so.
func TestECSPending(t *testing.T) {
	withECSEndpoint(t, func() (int, string, error) { return 0, "", errors.New("connection refused") })
	p := ecsPending{}
	assert.Empty(t, p.takeDue())
	require.Error(t, ecsEnrichMetadata(ecsTestContainer(ecsTestURI)))
	assert.False(t, p.wait("/docker/a", 1))
	p.add("/docker/a", 1)
	assert.True(t, p.wait("/docker/a", 1))
	assert.True(t, p.wait("/docker/a", 2))
	assert.True(t, p.wait("/docker/a", 3))
	assert.False(t, p.wait("/docker/b", 4))
	p.add("/ecstasks.slice/b", 5)
	p.remove(2)
	assert.Empty(t, p.takeDue(), "the endpoint may not be asked yet")

	ecsMetadataRetryAfter = time.Now()
	assert.False(t, p.wait("/docker/a", 1))
	assert.ElementsMatch(t, []uint32{1, 3, 5}, p.takeDue())
	assert.Empty(t, p)

	p.add("/docker/a", 1)
	ecsMetadataRetryAfter, ecsMetadataFailures = time.Now().Add(time.Minute), ecsMetadataMaxFailures
	assert.False(t, p.wait("/docker/a", 1), "named without the endpoint by now")
	assert.Equal(t, []uint32{1}, p.takeDue())
}

// A scan can report a connection the kernel has reported already.
func TestConnectionReportedTwice(t *testing.T) {
	c := newSocketTestContainer(t, nil)
	c.processes[42] = &Process{Pid: 42}
	c.activeConnections = map[ConnectionKey]*ActiveConnection{}
	c.lastConnectionAttempts = map[common.HostPort]time.Time{}
	c.tcpMetrics = NewTCPMetrics(nil)
	src, dst := netaddr.MustParseIPPort("192.0.2.1:40000"), netaddr.MustParseIPPort("198.51.100.1:443")
	common.ConnectionFilter.WhitelistPrefix(netaddr.MustParseIPPrefix("198.51.100.0/24"))
	opens := func() float64 {
		ch := make(chan prometheus.Metric, 100)
		c.tcpMetrics.successful.Collect(ch)
		close(ch)
		res := 0.
		for m := range ch {
			var out dto.Metric
			require.NoError(t, m.Write(&out))
			res += out.GetCounter().GetValue()
		}
		return res
	}
	c.onConnectionOpen(42, 7, src, dst, dst, 1000, false, time.Millisecond)
	c.onConnectionOpen(42, 7, src, dst, dst, 1000, false, 0)
	assert.Equal(t, 1., opens())
	c.onConnectionOpen(42, 7, src, dst, dst, 2000, false, time.Millisecond)
	assert.Equal(t, 2., opens(), "a later connection between the same addresses")
}
