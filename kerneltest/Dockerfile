# The agent image plus what the test VM needs to boot: systemd and a few tools.
# Build it with the default builder, which can see a local agent image (with Docker Desktop,
# leave out "--builder default"):
#
#   docker build --builder default --build-arg AGENT_IMAGE=<agent-image> -t <test-image> kerneltest
ARG AGENT_IMAGE
FROM ${AGENT_IMAGE}
RUN microdnf install -y --setopt=install_weak_deps=0 systemd kmod iproute util-linux python3 openssl && microdnf clean all
COPY init /init
COPY traffic.py /kerneltest/traffic.py
# A throwaway certificate for the HTTPS server, valid only inside the test VM.
RUN openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj /CN=kerneltest \
        -keyout /kerneltest/key.pem -out /kerneltest/cert.pem 2>/dev/null
