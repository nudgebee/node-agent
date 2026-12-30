# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed

- Container image carries its license files under `/licenses` and its own `name`,
  `vendor`, `maintainer` and related labels, for Red Hat certification.
- A JSON-formatted log is exported as the line it was written as, instead of as its
  message with its other fields as record attributes, so a query reads its fields under
  their own names. Its severity and trace context are set as before.
  `--logs-json-fields-as-attributes` / `LOGS_JSON_FIELDS_AS_ATTRIBUTES` restores the old
  records.
- A coloured log line whose level word the parser could not see through the colour
  codes (`ESC[31mERROR ESC[0m`) gets its severity from the uncoloured line, instead of
  being exported with none.
- A journald message keeps the severity it was logged with, unless it has a level field:
  a kernel "INFO: task … blocked for more than 120 seconds" is an error. A line a service
  writes to stdout or stderr has none, so it is read from the line, as before, but is no
  longer info if the line does not say.
- Built with Go 1.27.5 (was 1.26.10).
- Cilium's conntrack and backend maps are read without importing Cilium's Go packages.
  While Cilium migrates its backend map from v2 to v3, the v3 map is used; before, the
  agent could stay on the v2 map, which Cilium no longer updates.

### Fixed

- The agent starts on Linux 7.1 and later. It could not read the type information (BTF)
  of these kernels, and exited.
- Requests are reported for clients that read replies with `readv` or `recvmsg`, such as Envoy
  and gRPC for Python, C++ and Ruby. These replies were skipped, so the clients had no requests,
  latency or received bytes. Of a request written in several parts (`writev`, `sendmsg`), up
  to 32 parts are read and counted as sent, instead of only the first.
- Redis and Memcached requests with a reply over 4 KB are reported, Memcached commands over
  4 KB or shorter than 9 bytes, such as `get k`, and Postgres queries over 4 KB that the
  client sends with `writev` or `sendmsg`.
- A connection to an external host no longer gets a pod as its actual destination, and its IP
  address instead of its name, if an earlier connection to a service used the same local port.
- All DNS queries to port 53 are reported. One in ten was taken for a Redis command, because of
  the random ID it starts with, and was lost with its answer: a connection to the address it
  asked for could be reported with the IP address instead of the name.
- Requests that a process sent right before it exited are reported. They were dropped if the
  exit was handled first.
- What a process started in a running container does (`docker exec`, `kubectl exec`) is reported
  for that container. It could be reported for the container runtime, which starts the process
  in its own cgroup.
- `db.statement` of a MySQL query no longer starts with binary data. Clients of MySQL 8.0.23
  and later, such as the `mysql` command, put the query's attributes before its text.
- A scrape of more than 16 MiB is sent as several remote-write requests. As one, it could be
  over the receiver's size limit (32 MiB in Prometheus and VictoriaMetrics), and its metrics
  were lost.
- A Node.js binary named like `node-20`, as on Amazon Linux, is recognised as Node.js.

### Added

- Requests that a container serves, in addition to those it sends: their number by status and
  their latency, whatever the client is, so also for clients outside the cluster. The metrics are
  `container_http_inbound_requests_total`, `container_http_inbound_requests_duration_seconds_total`
  and the like for Postgres, MySQL, Redis, Memcached, MongoDB, Kafka, Cassandra, ClickHouse,
  ZooKeeper, FoundationDB, Dubbo and DNS. HTTP/2 and gRPC are counted as HTTP.
  `--enable-inbound-requests` / `ENABLE_INBOUND_REQUESTS` turns them on.
- Node logs: the messages of the kernel and the kubelet are read from journald and
  exported under the service name `/node`, with the source in `log.source`. Errors are
  counted in `node_log_messages_total`. `--disable-node-logs` / `DISABLE_NODE_LOGS` turns
  them off. The container runtime is normally monitored as a container, and its logs stay
  under that name, such as `/system.slice/containerd.service`; they are node logs only if
  it is not, for example because `IGNORE_CONTROL_PLANE` names it.
- `container_resources_memory_working_set_bytes`: memory usage minus inactive
  page cache, computed the same way as the kubelet's
  `container_memory_working_set_bytes` (cgroup v1 and v2).
- `--metrics-protocol` / `METRICS_PROTOCOL`: set `otlp` to send metrics as OTLP/HTTP
  instead of Prometheus remote write (the default). Metric names and the `job` and
  `instance` labels are the same over both.
- Amazon ECS tasks on EC2 instances are monitored under the names of their cluster and
  service. Before, the agent did not recognise their cgroups and skipped them; only with
  `ECS_ENABLE_TASK_CPU_MEM_LIMIT=false` it reported them, as `/docker/<name>`. They are
  now named `/ecs/<cluster>/<service>/<task-id>/<container>`, and their logs and traces
  have `/ecs/<cluster>/<service>` as the service name. The service comes from the ECS
  task metadata endpoint (ECS agent 1.63.1 or later); the task definition family stands
  in if there is none.
- Open-source release of the Nudgebee Node Agent, forked from
  [coroot/coroot-node-agent](https://github.com/coroot/coroot-node-agent).
- LLM observability pipeline: detects and parses LLM API traffic
  (OpenAI, Bedrock, Google AI, Anthropic, others) and emits per-request
  metrics with token counts, latency, and pricing.
- IP-to-FQDN resolver: enriches outbound flows with reverse-DNS names
  via HTTP `Host` headers and DNS metadata.
- Enhanced eBPF L7 protocol detection: TLS SNI, HTTP/2, Node.js, and
  improved Go TLS capture.
- Oracle Cloud instance-metadata support.
- Pressure Stall Information (PSI) cgroup metrics.
- Fleet install guide and an Ansible playbook for installing the agent on many hosts at once.
- Exported container logs carry `k8s.namespace.name`, `k8s.pod.name`,
  `k8s.container.name`, `k8s.node.name` (new `NODE_NAME` / `--node-name`,
  default: the host name), `k8s.<kind>.name` of the pod's owners (Deployment,
  StatefulSet, DaemonSet, CronJob, Job, also when an operator's object owns
  them), and `log.iostream`.
  Their record time is the line's own time from the container runtime, and
  lines the runtime split are joined.
- `LOGS_POSITIONS_FILE` / `--logs-positions-file`: where the agent saves how
  far each container log file has been delivered, so after a restart it resumes
  there instead of skipping the lines written meanwhile. A log file it has not
  seen before (a container that started while it was down, or since it found
  the containers running when it started) is read from its start; on its first
  run on a node, the files already there are read from their end.
  `LOGS_POSITIONS_MAX_AGE` / `--logs-positions-max-age` (default `24h`, `0`
  disables): a positions file saved longer ago than this is ignored, as on a
  first run, so a long downtime does not send a burst of old lines.

### Changed

- `container_dns_requests_duration_seconds_total` no longer has the `domain`
  label, so each resolved name no longer adds 14 histogram series (12 buckets,
  sum, count). `container_dns_requests_total` keeps `domain`. The HTTP
  histogram already leaves out `path` for the same reason.
- The metrics `instance` label now also mixes in the cloud instance id and the
  permanent hardware NIC addresses (virtual, bridge and boot-random addresses
  are ignored). VMs cloned from one image share `/etc/machine-id`, and when the
  hypervisor gives them the same or no system UUID they previously collapsed
  into one `instance` and overwrote each other's series. **Upgrading changes
  `instance` once on every host that has a cloud instance id or a hardware NIC.**
  Start with `--legacy-instance-id` (`LEGACY_INSTANCE_ID=true`) to keep the
  previous value.
- Prometheus `job` label and outbound `User-Agent` are now
  `nudgebee-node-agent`. Update any dashboards or alerts that filter on
  `job="coroot-node-agent"`.
- OpenTelemetry service name is now `nudgebee-node-agent`.
- Default systemd unit name is `nudgebee-node-agent.service`.
- Container image is published at `ghcr.io/nudgebee/node-agent`.
- Logs are exported gzip-compressed (`Content-Encoding: gzip`), so the
  `LOGS_ENDPOINT` receiver must accept gzip, as the OpenTelemetry
  Collector's OTLP/HTTP receiver does.
- Container logs are delivered at least once instead of dropped when the
  logs endpoint is unreachable, slow or restarting: export is retried (refused
  or reset connections, timeouts, 5xx, 429) until it succeeds, readers pause
  while many records wait (unsent lines stay in the log files), the old file
  is read to its end on rotation (also when it was rotated while the agent
  was down: it is found again by its inode), and on SIGTERM the agent delivers what it
  has read (up to 15 s) before exiting. A paused reader finishes the file it
  has open, then reads the files rotated in between that the kubelet has not
  gzipped yet (all but the newest), so an outage is absorbed while a
  container's log file is rotated at most twice; files gzipped before they are
  read are skipped, which the agent logs as a warning. After a restart the
  oldest file with undelivered lines is read, then the current one; files
  rotated in between are not, which the agent logs as a warning. Any other
  error (a 4xx other than 408 and 429, or a response that is not OTLP) drops
  the batch, since resending it would fail the same way. journald records are dropped while the endpoint is backed
  up and once the agent is stopping; `node_agent_log_records_dropped_total`
  counts dropped records by `reason` (`backpressure`, `shutdown`, `rejected`).

### Fixed

- A kernel crash on recent kernels (x86-64 6.13+, arm64 6.17+) while capturing TLS
  traffic. These kernels give each eBPF program one stack per CPU, and two threads in
  the same TLS probe on one CPU could overwrite each other's. The probes now run with
  preemption disabled on 6.10+.

### Security

- Docker engine client moved from `github.com/docker/docker` (no release
  carries the fix) to `github.com/moby/moby/client`, clearing
  CVE-2026-33997. Built with Go 1.26.10.
