# The container image, from a release binary. The release workflow puts the
# Linux builds at dist/linux-amd64/exfil and dist/linux-arm64/exfil first.
#
# The release binaries are built on Ubuntu 24.04 and may use glibc symbols as
# new as its 2.39, which Debian 12 doesn't have.
FROM gcr.io/distroless/cc-debian13

ARG TARGETARCH
COPY dist/linux-${TARGETARCH}/exfil /usr/local/bin/exfil

# Root, so exfil can read files whatever their owner, which matters for keys
# that are only readable by their owner. As root it keeps the store, catalog
# and config in /var/lib/exfil and /etc/exfil, out of the scanned tree.
USER root
WORKDIR /src
ENTRYPOINT ["/usr/local/bin/exfil"]
CMD ["scan", "."]
