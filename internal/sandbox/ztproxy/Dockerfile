# syntax=docker/dockerfile:1
# Logging proxy image. Build context: the directory internal/sandbox writes
# its embedded build files to (it contains ztproxy/*.go). ztproxy is
# standard-library only, so it builds without the main module's go.mod.
FROM golang:1.26-alpine AS build
WORKDIR /src
COPY ztproxy/*.go ./
RUN go mod init ztproxy \
 && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/ztproxy . \
 && mkdir -p /out/log

FROM scratch
COPY --from=build /out/ztproxy /ztproxy
COPY --from=build --chown=65532:65532 /out/log /var/log/ztproxy
USER 65532:65532
ENTRYPOINT ["/ztproxy"]
CMD ["serve"]
