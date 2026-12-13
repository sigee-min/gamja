#!/bin/sh
# Copies the io_uring seccomp profile (ConfigMap at /profile) to the node's kubelet seccomp
# directory (hostPath at /host-seccomp). Single source for both Helm charts' installer DaemonSets
# (files/seccomp symlinks). Installers of both charts and overlapping restarts may run at once, so
# each run writes its own mktemp file in the target directory and renames it atomically.
set -eu
tmp=$(mktemp /host-seccomp/.gamja-io_uring.json.XXXXXX)
trap 'rm -f "$tmp"' EXIT
trap 'exit 1' HUP INT TERM
cp /profile/gamja-io_uring.json "$tmp"
chmod 0644 "$tmp"
mv -f "$tmp" /host-seccomp/gamja-io_uring.json
trap - EXIT
exec sleep infinity
