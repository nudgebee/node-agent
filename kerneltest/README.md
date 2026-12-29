# Kernel tests

`run.sh` boots the agent on a specific Linux kernel and checks that it works there.
It exists because an eBPF program that loads on one kernel can be rejected by the verifier of another,
and the agent does not start in that case.

```sh
docker build --platform linux/amd64 -t nudgebee-node-agent:test .
docker build --platform linux/amd64 --build-arg AGENT_IMAGE=nudgebee-node-agent:test -t kerneltest kerneltest
kerneltest/run.sh kerneltest 6.12
kerneltest/run.sh kerneltest ghcr.io/coroot/ci-kernels:4.18-el8
```

The test image is the agent image with systemd, Python and a few tools added, which the agent image itself does not have.

## How it works

1. The kernel comes from a container image that carries `/boot/vmlinuz` and, for kernels that need them, modules in `/lib/modules`. There are two sources:
   * Upstream kernels from [cilium/ci-kernels](https://github.com/cilium/ci-kernels), built from kernel.org sources. Pass a tag of `ghcr.io/cilium/ci-kernels`, such as `5.10`, `6.12`, `stable` or `mainline`.
   * Distribution kernels from [coroot/ci-kernels](https://github.com/coroot/ci-kernels), repackaged from the distributions' own packages. Pass a full image reference, such as `ghcr.io/coroot/ci-kernels:4.18-el8`.
2. The test image is exported and packed into an initramfs together with the kernel modules. The `init` script from this directory becomes PID 1.
3. QEMU boots the kernel with that initramfs. No disk image or operating system install is involved.
4. `init` loads the conntrack modules if the kernel has them as modules, then starts systemd. systemd runs the agent, an HTTP and HTTPS server, their client and a process that uses some CPU (`traffic.py`) as services, so the agent sees them the way it sees services on a real host.
5. The test passes when all of these hold:
   * the agent serves `/metrics`;
   * it reports the TCP connections between the two services (`container_net_tcp_successful_connects_total`, `container_net_tcp_listen_info`);
   * it reports their HTTP and HTTPS requests (`container_http_requests_total`). The HTTPS requests go through the OpenSSL uprobes. Some HTTP requests are sent and received in several buffers per system call (`writev` and `readv`, `sendmsg` and `recvmsg`);
   * it reports the same requests for the server (`container_http_inbound_requests_total`);
   * after 15 seconds of parallel HTTPS traffic, the agent is still running and the kernel has not logged an error;
   * it uploads CPU profiles of a Go process (the agent itself) and of a Python process, with their function names. The two go through different eBPF programs.

The script prints `KERNELTEST PASS` or `KERNELTEST FAIL` followed by the reason, and exits with 0 or 1.

## Requirements

Docker is the only requirement. If `qemu-system-x86_64` is not installed, QEMU runs in a container.
With `/dev/kvm` a run takes about three minutes, most of it waiting for the profiles: the agent collects them once a minute, and only of processes older than a minute. Without it QEMU falls back to emulation, which is slower.

## CI

The `Kernels` workflow runs the test for every kernel in its matrix on pull requests and on pushes to `main`.
To add a kernel, add its tag to the matrix in `.github/workflows/kernels.yml`. A tag with a distribution suffix, such as `4.18-el8`, is taken from `ghcr.io/coroot/ci-kernels`, any other tag from `ghcr.io/cilium/ci-kernels`.

## Limitations

* amd64 only.
* There is no container runtime in the VM. The test processes are systemd services, so container discovery through Docker, containerd or CRI-O is not tested.
* Go TLS capture is not tested.
