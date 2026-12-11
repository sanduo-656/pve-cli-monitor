# Public-safety and review notes

## Candidate contents and status

`CANDIDATE_MANIFEST.json` is the payload allowlist, and
`CANDIDATE_MANIFEST.md` records the same filenames and their SHA-256 values.
Together they define the exact 20-file payload. The two manifest files are
control files and are not payload entries.

The candidate excludes project-internal documentation and test or deployment
evidence records, along with deployment artifacts, generated packages,
temporary output, credentials, machine configuration, and the original
screenshot. Selected test source files are included only where listed in the
manifest; their presence is not test-result evidence, and no test-pass claim is
made. Exclusion from this candidate does not establish that an internal record
does not exist. No statement about backup contents or availability is made.

This is a local candidate only. The exact final payload and controls require
separate independent review before any public release.

## Screenshot handling

The candidate image
`screenshots/tty8-lan-status-field-sanitized.png` is a flattened, pixel-only
PNG. Opaque black rectangles cover the address and utilization/count fields,
the dynamic text at the top-right and right edge, and other displayed text
that could not be confirmed as a static generic UI label. Only clearly static
generic labels and the dark terminal layout remain visible. Redaction replaces
the original pixels; the image is not a live-status record and does not
evidence current, recent, or long-term host or guest health.

For the listed rectangles, coordinates are `(left, top)` to `(right, bottom)`,
with the right and bottom edges excluded:

- `(60,80)-(140,130)`: CPU value area
- `(640,82)-(850,132)`: memory values
- `(28,168)-(180,212)`: VM/LXC count and adjacent status area
- `(1840,0)-(1920,45)`: top-right dynamic text
- `(1840,175)-(1920,520)`: right-edge dynamic text
- `(0,980)-(500,1080)`: address and adjacent bottom-edge text
- `(0,108)-(900,140)`: other unverified title and status text

## License and third-party boundaries

The MIT license applies only to project-owned content covered by `LICENSE.md`.
It does not cover or relicense third-party assets. Wen Quan Yi Micro Hei and
libx86-1 are excluded, and their redistribution rights remain unresolved.

## Exclusions and claims

Privileged installation, tty/login integration, systemd unit installation or
update, migration code, and framebuffer scripts are outside this candidate
and are not authorized by it. Including selected test source files does not
assert that they or any complete test suite passed. No third-party asset-rights
clearance is claimed.
