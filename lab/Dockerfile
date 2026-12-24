# syntax=docker/dockerfile:1
FROM alpine:3.21 AS build

ARG PGBOUNCER_VERSION
ARG PGBOUNCER_SHA256

RUN apk add --no-cache \
        build-base \
        pkgconf \
        libevent-dev \
        openssl-dev \
        c-ares-dev \
        openldap-dev \
        curl \
        ca-certificates

WORKDIR /src
RUN test -n "$PGBOUNCER_VERSION" && test -n "$PGBOUNCER_SHA256" \
 && curl -fsSL -o pgbouncer.tar.gz "https://www.pgbouncer.org/downloads/files/${PGBOUNCER_VERSION}/pgbouncer-${PGBOUNCER_VERSION}.tar.gz" \
 && echo "${PGBOUNCER_SHA256}  pgbouncer.tar.gz" | sha256sum -c \
 && tar -xzf pgbouncer.tar.gz \
 && cd "pgbouncer-${PGBOUNCER_VERSION}" \
 && ./configure --prefix=/usr --with-ldap \
 && make -j"$(getconf _NPROCESSORS_ONLN)" pgbouncer \
 && install -D -m 0755 pgbouncer /out/usr/bin/pgbouncer

FROM alpine:3.21
RUN apk add --no-cache libevent openssl c-ares libldap libgcc \
 && adduser -D -H -s /sbin/nologin pgbouncer
COPY --from=build /out/usr/bin/pgbouncer /usr/bin/pgbouncer
USER pgbouncer
WORKDIR /etc/pgbouncer
EXPOSE 6432
ENTRYPOINT ["/usr/bin/pgbouncer"]
CMD ["/etc/pgbouncer/pgbouncer.ini"]
