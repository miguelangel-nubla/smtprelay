# smtprelay (https://github.com/decke/smtprelay) built from its release tag, plus smtpcheck, on an empty image:
# two static binaries and the CA bundle, nothing else to patch. The Go image is only the build stage.
ARG GO_VERSION=1.26

FROM --platform=$BUILDPLATFORM golang:${GO_VERSION}-alpine AS build
RUN apk add --no-cache git ca-certificates
ARG SMTPRELAY_VERSION
RUN test -n "$SMTPRELAY_VERSION" \
    && git clone --quiet --depth 1 --branch "$SMTPRELAY_VERSION" https://github.com/decke/smtprelay /src/smtprelay
ARG TARGETOS TARGETARCH
# Same flags as upstream's release binaries; the build time is the tagged commit's, so a rebuild is identical.
RUN cd /src/smtprelay && CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath \
      -ldflags "-s -w -X main.appVersion=$SMTPRELAY_VERSION -X main.buildTime=$(git log -1 --format=%cI)" \
      -o /out/smtprelay . \
    && cp LICENSE /out/LICENSE.smtprelay
COPY smtpcheck /src/smtpcheck
RUN cd /src/smtpcheck && go test ./... \
    && CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags "-s -w" -o /out/smtpcheck .

FROM scratch
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /out/ /
COPY LICENSE /LICENSE
USER 65532:65532
ENTRYPOINT ["/smtprelay"]
