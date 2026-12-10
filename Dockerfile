# syntax=docker/dockerfile:1.7@sha256:a57df69d0ea827fb7266491f2813635de6f17269be881f696fbfdf2d83dda33e
#
# zvm-relayer: the batch lane.
#
#   docker build -t zvm-relayer .
#
# Build from a checkout with its zvm-core submodule; the module's
# `replace ... => ./zvm-core` resolves inside the build context.

FROM golang:1.25-alpine@sha256:1ae0735f00daffa3aaf1363a5184c0d2dc55c78e3db4ec70241cdac97bf84b59 AS build
ENV GOTOOLCHAIN=local GOWORK=off GOTELEMETRY=off GOFLAGS=-mod=readonly
WORKDIR /src
COPY go.mod go.sum ./
COPY zvm-core/go.mod zvm-core/go.sum ./zvm-core/
RUN --mount=type=cache,target=/go/pkg/mod go mod download && go mod verify
COPY . .
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /out/zvm-relayer ./cmd/zvm-relayer

FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f
RUN apk add --no-cache ca-certificates wget && \
    addgroup -S -g 10001 relayer && \
    adduser -S -D -H -u 10001 -G relayer relayer && \
    install -d -m 0700 -o 10001 -g 10001 /relayer-data
COPY --from=build /out/zvm-relayer /usr/local/bin/zvm-relayer
USER 10001:10001
ENTRYPOINT ["zvm-relayer"]
