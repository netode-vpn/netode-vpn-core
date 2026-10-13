# Netode VPN core

Separate source repository for the Go core and Android VPN service. The private
app uses this repository as the `netcore` submodule. The current origin is a local
repository; the public hosting URL must be configured before distribution (D19).

`common/` and `api/` are authored by Netode and must not import engine packages.
`bind/native.go` is the Android sing-box binding, pinned to 1.13.13.
Android source and linked binaries are distributed under GPL-3.0-or-later.
The owner retains the ability to license original engine-independent code for
other platform builds. Third-party code retains its original license.

The initial Android module is a technical spike. It is not a release client:
trust root loading, signed-profile storage and the full neutral profile are not
yet integrated. No production user credentials are included.
