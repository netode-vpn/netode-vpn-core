# Native Android dependencies

The Android AAR links sing-box 1.13.13, Git commit
`78b2e12fbdd85e6ec956647d6f79cf0bba85c6ba`, under GPL-3.0-or-later.
Its source and license are included as the pinned `upstream/sing-box` submodule.
The module proxy archive for this version differed from that Git tree; the
native build deliberately uses the recorded source tree, not that archive.

JNI bindings are generated with `github.com/sagernet/gomobile` v0.1.12.
sing-tun v0.8.10 is included in `upstream/sing-tun` under its retained LICENSE.
The upstream module sum and complete file inventory are recorded in
`patches/sing-tun-source.json`. Netode changes only `stack_gvisor_lazy.go`
among Go sources (close mutex release and CloseWrite half-close) and adds its
regression test. Two .gitignore rules are reordered to keep README tracked.
The two reviewed patches and their original/canonical-LF hashes are in `patches/`.
No third-party copyright or license headers were removed.
The native build enables `engine_singbox`, `with_gvisor`, `with_quic`,
`with_utls`, `with_clash_api`, `badlinkname`, and `tfogo_checklinkname0`.
The Clash tracker constructor is required by libbox's service startup; no
external controller address is configured and no HTTP controller is started.
The build does not enable `with_v2ray_api`, `with_naive_outbound` or Tailscale.

`go.mod` and `go.sum` record the dependency graph. This notice is a build record,
not a completed license audit. Before distributing an APK, generate the complete
license inventory for the actual build tags, publish matching core sources at
the permanent public repository URL, and provide license/source links in the app.
