package containers

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/coroot/coroot-node-agent/cgroup"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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
				require.Error(t, ecsEnrichMetadata(ecsTestContainer(ecsTestURI)))
				require.Error(t, ecsEnrichMetadata(ecsTestContainer(ecsTestURI)), "no request before the retry interval ends")
				require.Len(t, *requested, i)
				assert.True(t, ecsMetadataPending("/ecs/9d7549331be24a6284b12238167e58b7/b2754197"))
				assert.True(t, ecsMetadataPending("/ecstasks.slice/ecstasks-9d7549331be24a6284b12238167e58b7.slice/docker-b2754197.scope"))
				assert.False(t, ecsMetadataPending("/docker/b2754197"), "not an ECS container")
				ecsMetadataRetryAfter = time.Now()
				assert.False(t, ecsMetadataPending("/ecs/9d7549331be24a6284b12238167e58b7/b2754197"))
			}
			for range 2 {
				md := ecsTestContainer(ecsTestURI)
				require.NoError(t, ecsEnrichMetadata(md))
				assert.Equal(t, ContainerID("/ecs/shop/checkout-family/9d7549331be24a6284b12238167e58b7/app"), ecsTestId(md))
			}
			require.Len(t, *requested, ecsMetadataMaxFailures)
			assert.False(t, ecsMetadataPending("/ecs/9d7549331be24a6284b12238167e58b7/b2754197"), "named without the endpoint by now")

			answer = func() (int, string, error) { return 200, `{"ServiceName":"checkout"}`, nil }
			ecsMetadataRetryAfter = time.Now()
			md := ecsTestContainer(ecsTestURI)
			require.NoError(t, ecsEnrichMetadata(md))
			assert.Equal(t, "checkout", md.ecsService)
			assert.Zero(t, ecsMetadataFailures)
		})
	}
}
