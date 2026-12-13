#!/usr/bin/env bash
set -euo pipefail

sudo apt-get install -y --no-install-recommends apparmor apparmor-profiles bubblewrap "$@"

# Noble may install the executable without loading the distribution's
# Bubblewrap-specific user namespace profile.
restriction=/proc/sys/kernel/apparmor_restrict_unprivileged_userns
if [[ -r "$restriction" && $(<"$restriction") == 1 ]]; then
  profile=/etc/apparmor.d/bwrap-userns-restrict
  if [[ ! -f "$profile" ]]; then
    sudo install -m 0644 /usr/share/apparmor/extra-profiles/bwrap-userns-restrict "$profile"
  fi
  sudo apparmor_parser -r "$profile"
fi
