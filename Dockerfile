# syntax=docker/dockerfile:1

FROM --platform=$BUILDPLATFORM golang:1.27.4-bookworm@sha256:ce59b41415e2524ae99926fe1f37ce48ba8c194dcbd2a56a65436cdcefa2bd34 AS build
COPY hack/go-toolchain.sh /tmp/go-toolchain.sh
RUN bash /tmp/go-toolchain.sh /opt/zeist-go
ENV PATH=/opt/zeist-go/bin:${PATH} GOTOOLCHAIN=local


WORKDIR /src

COPY go.mod go.sum ./
RUN test "$(go env GOVERSION)" = go1.28-a28ebaf5c59c && go mod download

COPY . .

ARG TARGETOS
ARG TARGETARCH

RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -buildvcs=true -ldflags="-s -w" \
      -o /out/zeist-pki ./cmd/zeist-pki

FROM gcr.io/distroless/static-debian13:nonroot@sha256:18f4cc26c9ffa7f20a359298be7deadac5c607c8e03a02b8119f1a5fc2f82c99

COPY --from=build --chown=nonroot:nonroot /out/zeist-pki /usr/local/bin/zeist-pki
COPY --from=build --chown=nonroot:nonroot /src/LICENSE /licenses/LICENSE

USER nonroot:nonroot

ENTRYPOINT ["/usr/local/bin/zeist-pki"]
