# Netode VPN core

Separate source repository for the Go core and Android VPN service. The private
app uses this repository as the `netcore` submodule. The current origin is a local
repository; the public hosting URL must be configured before distribution (D19).

`common/` and `api/` are authored by Netode and must not import engine packages.
`bind/native.go` is the Android sing-box binding, pinned to 1.13.13.
The default Go graph replaces sing-tun with the reviewed local v0.8.10 source
in `upstream/sing-tun`, including the close mutex and half-close fixes.
`patches/sing-tun-source.json` inventories every dependency file and retains
upstream module checksums; the original module cache is not patched.
The generated Android AAR has a source-input receipt. Gradle rejects a missing,
changed or stale AAR even when invoked directly or with `-SkipNative`.
Rebuild it with `scripts/build-native.ps1` from the parent Android project.
Python 3 is required; its executable can be supplied using `-Python` in both
`build-native.ps1` and `build-android.ps1`.
Android source and linked binaries are distributed under GPL-3.0-or-later.
The owner retains the ability to license original engine-independent code for
other platform builds. Third-party code retains its original license.

The Android module is a technical spike. Root/delegation threshold checks,
sequential root rotation, a restricted neutral VLESS/Reality profile and atomic
Keystore/DataStore storage are integrated in CoreApi v2. Android currently pins
PUBLIC laboratory keys in DEBUG only; production trust/session scope is not
configured and release refuses signed-profile installation/Fetch. Debug now supports
read-only HTTPS via VLESS/Reality without TUN/listeners, bounded address/node failover,
signed public bootstrap and root-threshold authorization of API TLS identities.
Authenticated time bootstrap, production mobile auth/API ingress, rescue and full
neutral routing remain pending. Debug signed
profiles support sticky/always-on startup, bounded-rate network retries and local
recovery intent in the encrypted state. Release always-on remains disabled until
production trust/session scope is configured. System lockdown requires user settings
and separate device acceptance; sticky restart alone does not prevent direct traffic.
No production user credentials are included.

Android cached recovery uses a private foreground `:recovery` service that
binds the `:vpn` VPN service. It prevents the Android 10 UID-idle gap from
cancelling a queued sticky restart after owner death. It does not open keys or
the journal and has no network or polling timer; saved-intent restore revalidates
the cache in `:vpn`. The shared UID is not an additional data security boundary.
Stop/revocation/fatal startup disarm it. Both services share the connection
notification. Controlled idle/crash and offline cancellation were tested on
Android 10; long natural idle and other OEM/API versions still need acceptance.

DEBUG now has a private Android P-256 Keystore identity, an encrypted durable
login/refresh journal and one session actor in :vpn. Typed mobile requests use
DPoP on each attempt through the same root-authorized, node-only TLS transport.
Saved-profile scope is reverified from the accepted cache; first installation
still requires the authenticated session scope. The mobile laboratory issuer is
not production authorization. A separate DEBUG staging password realm is wired
to root-authorized TLS and a synthetic Python API. Actual phone login, refresh,
signed profile and backup recovery after a committed-but-lost refresh reply were
verified through the VPN node. Paid cached VPN recovered while both API ingress
were stopped, including actual process death. Production accounts, independent
infrastructure, trusted time and first-install bootstrap remain pending. API
logout does not revoke node credentials; abandoned login credentials can be
explicitly cleared without resetting device identity or cache checkpoints.
