# Installing on a fleet of hosts

`install.sh` installs the agent on one host. To put it on many hosts in one go, run
it from a tool that already reaches them. This page covers Ansible (recommended) and
an SSH loop.

## Before you start

- **Hosts:** Linux with systemd, amd64 or arm64, kernel 5.8 or newer. Windows and
  macOS aren't supported.
- **Where the data goes:** the agent pushes to storage you run. Have these ready:
  - a Prometheus remote-write receiver for metrics, or an OTLP/HTTP one (`METRICS_ENDPOINT`)
  - an OTLP/HTTP endpoint for traces and logs (`TRACES_ENDPOINT`, `LOGS_ENDPOINT`)
  - an `API_KEY`, if your endpoints need one
- **Network:** each host needs outbound access to GitHub to download the release, and to
  your storage endpoints.
- **Access:** SSH to each host as a user with passwordless `sudo`.
- **What is tracked:** each systemd unit and each Docker or containerd container is a
  service. A process started outside a unit or container, such as with `nohup`, is not.

## Settings

The agent reads its settings from environment variables. On a host they live in
`/etc/default/nudgebee-node-agent`, which the systemd unit loads on start. Both methods
below write that file, so any setting works, and the key stays out of the process list
and `sudo` logs. The variable names are listed in [`flags/flags.go`](../flags/flags.go).

Settings passed to `install.sh` directly on an earlier install are kept in
`/etc/systemd/system/nudgebee-node-agent.service.env`, which overrides this file. Delete it
from such a host before you switch to one of the methods below.

The ones a fleet usually sets:

| Variable | What it does |
|---|---|
| `METRICS_ENDPOINT` | Full URL metrics are sent to. |
| `METRICS_PROTOCOL` | `prometheus` (remote write, the default) or `otlp` (OTLP/HTTP). |
| `TRACES_ENDPOINT`, `LOGS_ENDPOINT` | OTLP/HTTP URLs. |
| `API_KEY` | Sent to the endpoints. |
| `TRACES_SAMPLING` | Fraction of traces kept, `0.0` to `1.0`. The installer's unit sets `0.1`. |
| `CA_FILE` | CA bundle for endpoints signed by a private CA. |

Set `METRICS_ENDPOINT`, `TRACES_ENDPOINT` and `LOGS_ENDPOINT` individually. `COLLECTOR_ENDPOINT`
sets all of them from one base URL and sends metrics to `<base>/v1/metrics`. An otel-collector
accepts that only with `METRICS_PROTOCOL=otlp`.

### Metrics over OTLP

Set `METRICS_PROTOCOL=otlp` and point `METRICS_ENDPOINT` at the receiver's metrics path:

| Receiver | `METRICS_ENDPOINT` |
|---|---|
| OpenTelemetry Collector | `http://<host>:4318/v1/metrics` |
| Prometheus 3.x, started with `--web.enable-otlp-receiver` | `http://<host>:9090/api/v1/otlp/v1/metrics` |
| VictoriaMetrics (single node) | `http://<host>:8428/opentelemetry/v1/metrics` |

Metric names are the same as over remote write, and so are `job` and `instance`:

- Names are already Prometheus names, so the default name translation in Prometheus and
  VictoriaMetrics leaves them unchanged.
- Counters whose name doesn't end in `_total` are sent as gauges, so no suffix is added to them.
- VictoriaMetrics also stores `service.name` and `service.instance.id` as labels on every
  series. Switching an existing host to OTLP therefore starts new series there.

Each protocol has its own buffer under `WAL_DIR` (`spool` and `spool-otlp`). Data not yet
delivered when you switch stays on disk and is sent only if you switch back. Delete the old
directory to reclaim the space.

The agent serves its own `/metrics` on `127.0.0.1:10300`. Set `LISTEN` to change that.

## Ansible

The files are in [`examples/ansible`](../examples/ansible).

1. Copy `inventory.example.ini` to `inventory.ini` and list your hosts under `[node_agent]`.
2. Copy `vars.example.yml` to `vars.yml`. Set your endpoints and a release version.
3. Keep `API_KEY` in [ansible-vault](https://docs.ansible.com/ansible/latest/vault_guide/index.html).
   Create the vaulted value without leaving the key in your shell history:

   ```sh
   ansible-vault encrypt_string --stdin-name api_key
   ```

   Paste the result into a file such as `secrets.yml`, and uncomment the `API_KEY` line in `vars.yml`.
4. Try one host first, then run on the fleet:

   ```sh
   cd examples/ansible
   ansible-playbook -i inventory.ini -e @vars.yml -e @secrets.yml --ask-vault-pass install-node-agent.yml --limit orders-web
   ansible-playbook -i inventory.ini -e @vars.yml -e @secrets.yml --ask-vault-pass install-node-agent.yml
   ```

   Leave out `-e @secrets.yml --ask-vault-pass` if you don't use a vault.

The playbook checks each host meets the requirements, writes the settings file, runs the
installer, and then checks the agent is running and hasn't restarted. It works through the
fleet in batches of 20% and stops if more than 10% of a batch fails. Change that with
`-e node_agent_serial=5`. Variables can also come from `group_vars` or `host_vars`, which
lets you set per-host values such as `REGION`.

**Upgrade:** change `node_agent_version` and run the playbook again.

**Remove:**

```sh
ansible-playbook -i inventory.ini -e @vars.yml install-node-agent.yml -e node_agent_state=absent
```

**Check the fleet:**

```sh
ansible node_agent -i inventory.ini -b -m command -a 'systemctl is-active nudgebee-node-agent'
```

## Without Ansible

Any tool that can run a command over SSH works. Put the settings in a file, one
`NAME='value'` per line, and send it to each host along with the installer:

```sh
# node-agent.env
METRICS_ENDPOINT='http://metrics.example.com:8428/api/v1/write'
TRACES_ENDPOINT='http://otel.example.com:4318/v1/traces'
LOGS_ENDPOINT='http://otel.example.com:4318/v1/logs'
TRACES_SAMPLING='0.1'
```

```sh
VERSION=v0.1.9
while read -r host <&3; do
  ssh "$host" "sudo sh -c 'umask 077; cat > /etc/default/nudgebee-node-agent' &&
    curl -fsSL https://raw.githubusercontent.com/nudgebee/node-agent/$VERSION/install.sh |
    sudo sh -s -- -v $VERSION &&
    sudo systemctl restart nudgebee-node-agent" < node-agent.env
done 3< hosts.txt
```

The installer comes from the release tag, so the script and the binary always match. `sudo` must
not ask for a password, because there's no terminal to type one into. The restart applies a
change to the settings file, which the installer doesn't check.

For hosts you create from a template or autoscaling group, run the same steps from
cloud-init `runcmd` or the instance user data, so every new host installs itself on first boot.

## Good to know

- **Pin a version** for a fleet. With `latest`, hosts installed on different days run
  different releases, and every host queries the GitHub API on its own, which can hit
  GitHub's rate limit when many share one public IP.
- **Re-running the installer** restarts the agent only when its binary, unit or stored settings
  changed. With the default `latest` it also upgrades. The SSH loop above always restarts it,
  which leaves a short gap in metrics.
- **Troubleshooting a host:** `journalctl -u nudgebee-node-agent`.
