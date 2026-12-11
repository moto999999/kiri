# Vendored h2 with one Kiri patch

This directory is the `h2` crate version **0.4.21** (MIT, see `LICENSE`),
vendored verbatim from crates.io except for the single divergence below.
The workspace `[patch.crates-io]` table in the root `Cargo.toml` points
`h2` at this directory for all builds.

## Why

Kiri serves CRI (gRPC over a Unix socket) with tonic/hyper/h2. Go gRPC
clients that dial a Unix socket **without** explicitly setting an
authority — notably k3s's CRI readiness probe (`cri.Connection` in
k3s `pkg/agent/cri`, used by `WaitForService` before kubelet starts) —
send an **empty** `:authority` pseudo-header value. Older grpc-go sent
the socket path as the authority instead; both forms are unparsable as
a URI authority.

Upstream h2's server-side header conversion
(`src/server.rs`, `convert_headers`) rejects an unparsable `:authority`
as malformed and resets the stream with `PROTOCOL_ERROR`. Go gRPC
servers ignore the authority value (routing is by `:path`), so the
same clients work against containerd/cri-o. Against a strict h2
server they can never connect: this is the long-standing
hyperium/h2#442 / hyperium/hyper#3750 interop issue.

Verified empirically against Kiri's CRI socket (M2.6b, in-VM):
a Go client mimicking k3s's dial options fails every `Version` call
with `stream terminated by RST_STREAM with error code: PROTOCOL_ERROR`,
and succeeds unchanged once it sets `grpc.WithAuthority("localhost")`
(the kubelet's own cri-client does set it; k3s's probe does not, and
k3s gates kubelet startup on that probe).

## The patch

One hunk in `src/server.rs` (`convert_headers`): when the `:authority`
pseudo-header value does not parse as a URI authority, treat it as
**absent** (leave `parts.authority` unset) instead of returning a
malformed-headers error. Valid authorities are handled exactly as
upstream. Nothing else differs from the published 0.4.21 sources
(`Cargo.toml.orig` is upstream's manifest, kept for provenance).

## Updating

When bumping h2: replace this directory with the new crates.io
sources, re-apply the one hunk above, and re-run the CRI server tests
(including the empty-authority regression test in
`crates/kiri/src/daemon/cri/server.rs`). If upstream ever relaxes this
validation, delete the vendoring and the `[patch.crates-io]` entry.
