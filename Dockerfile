# Default to Go 1.27
ARG GO_VERSION=1.27.3
FROM golang:${GO_VERSION}-alpine AS build

# Necessary to run 'go get' and to compile the linked binary
RUN apk add git musl-dev mailcap

WORKDIR /go/src/github.com/dutchcoders/transfer.sh

COPY go.mod go.sum ./

RUN go mod download

COPY . .

# build & install server
# VERSION is passed from the host (git describe or the CI workflow) via
# --build-arg, since the build context has no .git directory (excluded by
# .dockerignore)
ARG VERSION
RUN V="${VERSION:-$(git describe --tags 2>/dev/null || echo 0.0.0)}" && \
    CGO_ENABLED=0 go build -tags netgo -ldflags "-X github.com/dutchcoders/transfer.sh/cmd.Version=$V -a -s -w -extldflags '-static'" -o /go/bin/transfersh

# The server runs as this unprivileged user by default; override RUNAS (and
# PUID/PGID) to pick a different identity.
ARG PUID=5000 \
    PGID=5000 \
    RUNAS=transfersh

RUN mkdir -p /tmp/useradd /tmp/empty && \
    if [ ! -z "$RUNAS" ]; then \
    echo "${RUNAS}:x:${PUID}:${PGID}::/nonexistent:/sbin/nologin" >> /tmp/useradd/passwd && \
    echo "${RUNAS}:!:::::::" >> /tmp/useradd/shadow && \
    echo "${RUNAS}:x:${PGID}:" >> /tmp/useradd/group && \
    echo "${RUNAS}:!::" >> /tmp/useradd/groupshadow; else touch /tmp/useradd/unused; fi

FROM scratch AS final
LABEL maintainer="Andrea Spacca <andrea.spacca@gmail.com>"
ARG RUNAS=transfersh

COPY --from=build /etc/mime.types /etc/mime.types
COPY --from=build /tmp/empty /tmp
COPY --from=build /tmp/useradd/* /etc/
COPY --from=build --chown=${RUNAS}  /go/bin/transfersh /go/bin/transfersh
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt

USER ${RUNAS}

ENTRYPOINT ["/go/bin/transfersh", "--listener", ":8080"]

EXPOSE 8080
