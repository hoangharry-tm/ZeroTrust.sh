# syntax=docker/dockerfile:1
# Attacker toolbox image: the only container the agent's Exec runs in. It sits
# alone on the internal attack network and reaches the target only through the
# logging proxy. Build context: the directory internal/sandbox writes its
# embedded build files to (it contains ztproxy/*.go).
#
# The Go tools are built with `go install`, so their sources are checked
# against the Go checksum database. Base images are pinned by tag, not digest.
FROM golang:1.26-bookworm AS tools
ARG FFUF_VERSION=v2.3.0
ARG NUCLEI_VERSION=v3.11.1
RUN GOBIN=/out go install github.com/ffuf/ffuf/v2@${FFUF_VERSION} \
 && GOBIN=/out go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@${NUCLEI_VERSION}
COPY ztproxy/*.go /src/ztproxy/
RUN cd /src/ztproxy \
 && go mod init ztproxy \
 && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/ztproxy .

FROM debian:trixie-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      ca-certificates curl python3 sqlmap chromium-headless-shell \
 && rm -rf /var/lib/apt/lists/*
COPY --from=tools /out/ /usr/local/bin/
RUN useradd --create-home --uid 10001 --shell /bin/sh zt
USER zt
WORKDIR /home/zt
# The sandbox has no egress at run time, so fetch nuclei's public templates
# while the build still has network access.
RUN nuclei -update-templates -silent
CMD ["sleep", "infinity"]
