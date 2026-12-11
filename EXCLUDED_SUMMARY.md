# Excluded-file and right-holder summary

The original workspace is not copied wholesale. Excluded from this candidate:

- Evidence, documents, artifacts, releases, temporary output, credentials,
  DPAPI/SSH state, machine configuration, bytecode, and validation environments
- `deploy/install-standalone.sh`, field and persistence installers, update
  scripts, systemd unit generation, and all privileged deployment entry points
- tty4/tty8 and tty/login implementation and tests, including the
  tty4-to-tty8 migration candidate
- framebuffer, PAM/login, and privileged preview components
- Wen Quan Yi Micro Hei and libx86-1 binaries, source archives, package
  metadata, and copyright/license records
- Generated archives and the existing artifact tree

The excluded items remain outside the MIT-scoped candidate. A user who has a
legitimate need for an omitted third-party asset must obtain it from its
authorized issuer or upstream Debian/distribution package and independently
verify the applicable rights and hashes. This candidate does not relicense or
redistribute those assets.
