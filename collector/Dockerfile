# syntax=docker/dockerfile:1
# Builds two images from one source tree:
#   --target hub    central server (itopsy-server)
#   --target agent  collector (itopsy-collector)
#
# Neither image contains third-party scanners. The hub downloads them from
# the vendors when an operator installs them on the Tools page, and agents
# pull them from the hub into /itopsy/bin (keep it on a volume). The agent
# installs nmap from the Alpine repositories on its first round.
FROM docker.io/library/golang:1.27.5-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
ARG LDFLAGS="-s -w -X siperal.com/itopsy/collector/pkg/buildinfo.Version=${VERSION}"
RUN CGO_ENABLED=0 go build -trimpath -ldflags "${LDFLAGS}" -o /out/itopsy-server ./cmd/server \
 && CGO_ENABLED=0 go build -trimpath -ldflags "${LDFLAGS}" -o /out/itopsy-collector ./cmd
RUN sh licenses.sh /out/licenses

# ---------------------------------------------------------------------------
FROM docker.io/library/alpine:3.22 AS hub
RUN apk add --no-cache ca-certificates tzdata && adduser -D -H -u 10001 itopsy \
 && mkdir -p /data && chown itopsy /data
COPY --from=build /out/itopsy-server /usr/local/bin/itopsy-server
COPY --from=build /out/licenses /licenses
USER itopsy
ENV ITOPSY_HUB_DATA=/data ITOPSY_HUB_ADDR=:8090
EXPOSE 8090
VOLUME ["/data"]
HEALTHCHECK --interval=15s --timeout=5s --retries=5 CMD wget -qO- http://127.0.0.1:8090/healthz || exit 1
ENTRYPOINT ["/usr/local/bin/itopsy-server"]

# ---------------------------------------------------------------------------
# The agent runs as root inside its container: nmap needs raw sockets and the
# agent installs it with apk. Mount /itopsy/bin so downloaded tools persist.
FROM docker.io/library/alpine:3.22 AS agent
RUN apk add --no-cache ca-certificates tzdata libcap
COPY --from=build /out/itopsy-collector /usr/local/bin/itopsy-collector
COPY --from=build /out/licenses /licenses
WORKDIR /itopsy
RUN mkdir -p intel bin config
VOLUME ["/itopsy/bin", "/itopsy/intel"]
ENTRYPOINT ["/usr/local/bin/itopsy-collector"]
