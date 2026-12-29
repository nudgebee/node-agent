# Nudgebee Node Agent

[![Continuous Integration](https://github.com/nudgebee/node-agent/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/nudgebee/node-agent/actions/workflows/ci.yml)
[![Go Report Card](https://goreportcard.com/badge/github.com/nudgebee/node-agent)](https://goreportcard.com/report/github.com/nudgebee/node-agent)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)

A per-node observability agent for Kubernetes and Linux hosts. The agent
gathers container and host metrics, logs, and L7 traffic using eBPF and
exposes them in Prometheus format.

Minimum Linux kernel: **5.8** (L7 events use a BPF ring buffer), or a distribution kernel that backports BPF ring buffers, such as RHEL 8 (4.18).
The kernel must also be built with `CONFIG_BPF_EVENTS=y` (kprobe and tracepoint BPF programs); some embedded and vendor kernels disable it.

> This project is a fork of
> [coroot/coroot-node-agent](https://github.com/coroot/coroot-node-agent)
> with additional features developed at Nudgebee. See [NOTICE](NOTICE)
> for attribution and [CHANGELOG.md](CHANGELOG.md) for the list of
> divergences from upstream.

## Features

### Inherited from upstream

- **TCP connection tracing** — service map and inter-service latency,
  derived from eBPF `connect()` / `accept()` / retransmit / RTT events.
- **Log pattern extraction** — clusters container logs into recurring
  patterns at the node, drastically reducing log volume for analysis.
  Reads from `/var/log/`, journald, dockerd, and containerd CRI logs.
- **Node logs** — kernel and kubelet messages from journald, under the service
  name `/node`. The container runtime (containerd, CRI-O, Docker, k3s, RKE2) is
  normally monitored as a container of its own and keeps its name, such as
  `/system.slice/containerd.service`; its messages are node logs only if it is
  not, for example because `IGNORE_CONTROL_PLANE` names it.
- **Delay accounting** — per-container CPU and disk-wait metrics from
  the kernel's [delay accounting](https://www.kernel.org/doc/html/latest/accounting/delay-accounting.html)
  subsystem via Netlink.
- **OOM-kill events** — surfaces `container_oom_kills_total`.
- **Cloud instance metadata** — auto-detects AWS, GCP, Azure, Hetzner,
  IBM Cloud, and Oracle Cloud and tags metrics with account ID,
  instance type, region, AZ, lifecycle (spot/on-demand), and addresses.
- **Amazon ECS on EC2** — tasks are monitored under the names of their
  cluster and service. The service name needs ECS container agent 1.63.1 or
  later; with older ones the task definition family is used instead.
- **GPU monitoring** (NVIDIA via NVML), JVM metrics (via JMX/jattach),
  .NET and Node.js process detection.

### Added in this fork

- **[LLM observability](docs/llm-observability.md)** — detects calls
  to OpenAI, Anthropic, AWS Bedrock, Google AI / Vertex, Azure OpenAI,
  Cohere, and OpenAI-compatible endpoints from eBPF-traced TLS
  sessions, and emits per-request metrics including model name, token
  counts, latency, time-to-first-token, and estimated cost.
- **[IP-to-FQDN resolver](docs/ip-fqdn-resolver.md)** — enriches
  outbound flows with hostnames and K8s workload identity by
  combining Service/Pod/Node informers with the DNS cache, so the
  service map shows `payments-api` instead of `10.0.5.41`.
- **Enhanced L7 protocol detection** — TLS SNI extraction, lightweight
  HTTP/2 parsing with HPACK, improved Go TLS capture, Node.js TLS,
  FoundationDB.
- **PSI cgroup metrics** — pressure-stall info for CPU, memory, and IO.
- **Stability fixes** — graceful shutdown, bounded caches, label
  cardinality controls, panic guards in L7 parsers, OOM mitigations.

## Installation

### Kubernetes (DaemonSet)

```sh
kubectl apply -f https://raw.githubusercontent.com/nudgebee/node-agent/main/manifests/nudgebee-node-agent.yaml
```

This creates the `nudgebee` namespace and a privileged DaemonSet that
exposes `/metrics` on port 80.

### systemd (bare-metal)

```sh
curl -fsSL https://raw.githubusercontent.com/nudgebee/node-agent/main/install.sh | sudo sh -
```

Pass `-v vX.Y.Z` to pin to a specific release, or `-b PATH` to install a
binary you downloaded yourself (for hosts without access to GitHub). The
script writes a systemd unit at
`/etc/systemd/system/nudgebee-node-agent.service` and starts it.

Agent settings are read from the environment. Put them after `sudo`, since
`sudo` does not pass the caller's environment through:

```sh
curl -fsSL https://raw.githubusercontent.com/nudgebee/node-agent/main/install.sh \
  | sudo COLLECTOR_ENDPOINT=https://collector.example.com API_KEY=... sh -
```

Settings are stored in
`/etc/systemd/system/nudgebee-node-agent.service.env` and kept when the
script is run again, so upgrading needs no variables; set one again to
change it. The unit defaults to `TRACES_SAMPLING=0.1`, serves `/metrics` on
`LISTEN=127.0.0.1:10300` (set `LISTEN=0.0.0.0:10300` to let a remote
Prometheus scrape it), and keeps its
buffered data in `/var/lib/nudgebee-node-agent`. It is limited to
`MEMORY_MAX=1G` and `CPU_QUOTA=100%` (one core); pass either variable to
change the limit.

To install on many hosts at once, see [installing on a fleet](docs/fleet-install.md).

Kubernetes is not required. With no Kubernetes API available, the agent
names connections by systemd unit, container, host and DNS name instead
of by pod and service; see
[standalone hosts](docs/ip-fqdn-resolver.md#standalone-hosts-no-kubernetes).

### Container image

Multi-arch images (linux/amd64, linux/arm64) are published to GHCR on
every tag:

```
ghcr.io/nudgebee/node-agent:<version>
ghcr.io/nudgebee/node-agent:<major>.<minor>
ghcr.io/nudgebee/node-agent:<major>
```

## Metrics

The agent exposes Prometheus metrics on `:80/metrics`. Self-identifying
label: `job="nudgebee-node-agent"`.

- Nudgebee-specific metrics:
  - [LLM observability](docs/llm-observability.md#metrics-emitted)
  - [IP-to-FQDN resolver](docs/ip-fqdn-resolver.md)
- The full inherited metric catalogue is documented upstream at
  [docs.coroot.com/metrics/node-agent](https://docs.coroot.com/metrics/node-agent).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Bug reports and pull requests
are welcome.

## Security

Please report vulnerabilities privately per [SECURITY.md](SECURITY.md).

## License

This project is licensed under the [Apache License, Version 2.0](LICENSE).

The eBPF C code in `ebpftracer/ebpf/` is licensed under the GNU General
Public License, Version 2.0; see [LICENSES/GPL-2.0.txt](LICENSES/GPL-2.0.txt).

See [NOTICE](NOTICE) for attribution to the original
coroot/coroot-node-agent project.
