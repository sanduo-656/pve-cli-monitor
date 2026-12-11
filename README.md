# PVE CLI Monitor -- sanitized public candidate

This directory is a source and documentation candidate for review. It contains
the owner-created monitor collection code, configuration examples, Windows UDP
probe demo, selected unit-test sources, and the offline-candidate builder.

It is **not** an installer and is not a deployment package. It does not contain
fresh-install scripts, privileged update scripts, tty4/tty8 migration code,
PAM/login integration, systemd installation units, or offline third-party
binaries.

The core source reports PVE/guest status and cached/unknown state. It does not
imply that a host, guest OS, application, or framebuffer display is healthy.

## Sanitized TTY8 screenshot

The candidate includes [a sanitized TTY8 status screenshot](screenshots/tty8-lan-status-field-sanitized.png).
Opaque black blocks cover the address and utilization/count fields, dynamic
status text, and any other displayed text that could not be confirmed as a
static generic UI label. Only clearly static generic labels and the dark
terminal layout remain visible. The flattened, pixel-only PNG has metadata
removed and no underlying pixels in the redacted areas. It is not a live-status
record and is not evidence of current or long-term host or guest health.

See [PUBLIC_SAFETY.md](PUBLIC_SAFETY.md),
[CANDIDATE_MANIFEST.md](CANDIDATE_MANIFEST.md),
[EXCLUDED_SUMMARY.md](EXCLUDED_SUMMARY.md), and
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) before any use or release.

## Local candidate builder

The builder is bound to this exact `public-source` directory and its
`CANDIDATE_MANIFEST.json`; the manifest must match the builder's fixed reviewed
allowlist. It packages only those listed files and rejects absolute paths,
backslashes, dot segments, control characters, duplicates, reparse points and
links in candidate paths or their ancestors, and output inside the candidate
tree.

Example dry-run:

```powershell
pwsh -File tools/build_offline_bundle.ps1 `
  -CandidateDirectory ../public-source `
  -ManifestPath ../public-source/CANDIDATE_MANIFEST.json `
  -DryRun
```

The dry-run prints every allowed file and its SHA-256. Normal packaging requires
an explicit output directory and uses the allowlist only; it does not scan the
workspace.
