FROM --platform=$BUILDPLATFORM golang:1.26-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY *.go index.html ./
ARG TARGETARCH
RUN CGO_ENABLED=0 GOOS=linux GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w" -o /seedns .
RUN mkdir -p /rootfs/data && touch /rootfs/data/.seedns
FROM scratch
LABEL org.opencontainers.image.source="https://github.com/vvbelousov/SeeDNS" org.opencontainers.image.licenses="Apache-2.0"
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=build --chown=10001:10001 /rootfs/ /
COPY --from=build /seedns /seedns
COPY LICENSE /LICENSE
USER 10001:10001
ENV SEEDNS_DATA=/data SEEDNS_CONFIG=""
ENTRYPOINT ["/seedns"]
