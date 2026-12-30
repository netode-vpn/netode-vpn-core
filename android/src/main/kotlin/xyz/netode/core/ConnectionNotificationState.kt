package xyz.netode.core

const val LEGACY_CONNECTION_NOTIFICATION_CHANNEL = "connection"
const val CONNECTION_NOTIFICATION_CHANNEL = "connection_active_v2"

internal enum class ConnectionNotificationState {
    STARTING, RUNNING, PAUSED, STOPPING, RETRYING, FAILED, CHECKING;

    companion object {
        fun fromCorePhase(phase: String): ConnectionNotificationState = when (phase) {
            "STARTING" -> STARTING
            "CONNECTED" -> RUNNING
            "PAUSED" -> PAUSED
            "STOPPING" -> STOPPING
            "FAILED" -> FAILED
            else -> CHECKING
        }
    }
}

internal enum class VpnNotificationActionKind {
    PAUSE_5M,
    RESUME,
    DISCONNECT,
}

internal data class VpnNotificationStrings(
    val brandTitle: String,
    val titleConnected: String,
    val titleConnectedLan: String,
    val titleStarting: String,
    val titlePaused: String,
    val titleStopping: String,
    val titleRetrying: String,
    val titleFailed: String,
    val bodyConnectedFallback: String,
    val bodyStarting: String,
    val bodyPaused: String,
    val bodyPausedMinutes: (Int) -> String,
    val bodyStopping: String,
    val bodyRetrying: String,
    val bodyFailed: String,
    val bodyChecking: String,
    val publicProtectedBody: String,
)

internal data class VpnNotificationSnapshot(
    val state: ConnectionNotificationState,
    val pauseMinutesLeft: Int = 0,
    val activeProfileKind: String = "none",
    val activeProfileTitle: String = "",
    val activeServerName: String = "",
    val activeProtocol: String = "",
    val lanProxyActive: Boolean = false,
    val connectedSinceEpochSec: Long = 0L,
)

internal data class VpnNotificationModel(
    val title: String,
    val body: String,
    val publicTitle: String,
    val publicBody: String,
    val showBadge: Boolean,
    val showChronometer: Boolean,
    val whenMillis: Long,
    val actions: List<VpnNotificationActionKind>,
)

internal fun formatNotificationProtocol(raw: String): String = when (raw.trim().lowercase()) {
    "vless-reality-tcp" -> "VLESS Reality"
    "vless-reality-xhttp" -> "VLESS XHTTP"
    "shadowtls-v3", "shadowtls" -> "ShadowTLS"
    "hysteria2-salamander", "hysteria2", "hy2" -> "Hysteria2"
    "wireguard", "wg" -> "WireGuard"
    "shadowsocks", "ss" -> "Shadowsocks"
    "trojan" -> "Trojan"
    "vmess" -> "VMess"
    "anytls" -> "AnyTLS"
    "vless" -> "VLESS"
    else -> ""
}

internal fun formatVpnNotification(
    snapshot: VpnNotificationSnapshot,
    strings: VpnNotificationStrings,
): VpnNotificationModel {
    val protocol = formatNotificationProtocol(snapshot.activeProtocol)
    val server = snapshot.activeServerName.trim()
    val profileTitle = snapshot.activeProfileTitle.trim()

    val connectedBody = buildList {
        if (snapshot.activeProfileKind == "classic" && profileTitle.isNotEmpty() && !server.equals(profileTitle, ignoreCase = true)) {
            add(profileTitle)
        }
        if (server.isNotEmpty()) add(server)
        if (protocol.isNotEmpty()) add(protocol)
    }.joinToString(" · ").ifEmpty { strings.bodyConnectedFallback }

    return when (snapshot.state) {
        ConnectionNotificationState.RUNNING -> VpnNotificationModel(
            title = if (snapshot.lanProxyActive) strings.titleConnectedLan else strings.titleConnected,
            body = connectedBody,
            publicTitle = strings.titleConnected,
            publicBody = strings.publicProtectedBody,
            showBadge = true,
            showChronometer = snapshot.connectedSinceEpochSec > 0L,
            whenMillis = if (snapshot.connectedSinceEpochSec > 0L) snapshot.connectedSinceEpochSec * 1000L else 0L,
            actions = listOf(VpnNotificationActionKind.PAUSE_5M, VpnNotificationActionKind.DISCONNECT),
        )
        ConnectionNotificationState.STARTING -> VpnNotificationModel(
            title = strings.titleStarting,
            body = strings.bodyStarting,
            publicTitle = strings.brandTitle,
            publicBody = strings.bodyStarting,
            showBadge = false,
            showChronometer = false,
            whenMillis = 0L,
            actions = listOf(VpnNotificationActionKind.DISCONNECT),
        )
        ConnectionNotificationState.PAUSED -> {
            val text = if (snapshot.pauseMinutesLeft > 0) {
                strings.bodyPausedMinutes(snapshot.pauseMinutesLeft)
            } else {
                strings.bodyPaused
            }
            VpnNotificationModel(
                title = strings.titlePaused,
                body = text,
                publicTitle = strings.titlePaused,
                publicBody = text,
                showBadge = false,
                showChronometer = false,
                whenMillis = 0L,
                actions = listOf(VpnNotificationActionKind.RESUME, VpnNotificationActionKind.DISCONNECT),
            )
        }
        ConnectionNotificationState.STOPPING -> VpnNotificationModel(
            title = strings.titleStopping,
            body = strings.bodyStopping,
            publicTitle = strings.brandTitle,
            publicBody = strings.bodyStopping,
            showBadge = false,
            showChronometer = false,
            whenMillis = 0L,
            actions = emptyList(),
        )
        ConnectionNotificationState.RETRYING -> VpnNotificationModel(
            title = strings.titleRetrying,
            body = strings.bodyRetrying,
            publicTitle = strings.brandTitle,
            publicBody = strings.bodyRetrying,
            showBadge = false,
            showChronometer = false,
            whenMillis = 0L,
            actions = listOf(VpnNotificationActionKind.DISCONNECT),
        )
        ConnectionNotificationState.FAILED -> VpnNotificationModel(
            title = strings.titleFailed,
            body = strings.bodyFailed,
            publicTitle = strings.brandTitle,
            publicBody = strings.bodyFailed,
            showBadge = false,
            showChronometer = false,
            whenMillis = 0L,
            actions = emptyList(),
        )
        ConnectionNotificationState.CHECKING -> VpnNotificationModel(
            title = strings.brandTitle,
            body = strings.bodyChecking,
            publicTitle = strings.brandTitle,
            publicBody = strings.bodyChecking,
            showBadge = false,
            showChronometer = false,
            whenMillis = 0L,
            actions = emptyList(),
        )
    }
}
