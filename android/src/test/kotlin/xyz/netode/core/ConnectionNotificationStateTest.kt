package xyz.netode.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ConnectionNotificationStateTest {
    private val ruStrings = VpnNotificationStrings(
        brandTitle = "Netode VPN",
        titleConnected = "Netode VPN · Подключено",
        titleConnectedLan = "Netode VPN · Подключено · LAN",
        titleStarting = "Netode VPN · Подключение…",
        titlePaused = "Netode VPN · Пауза",
        titleStopping = "Netode VPN · Отключение…",
        titleRetrying = "Netode VPN · Переподключение…",
        titleFailed = "Netode VPN · Нет соединения",
        bodyConnectedFallback = "Защищённое подключение",
        bodyStarting = "Устанавливаем защищённый туннель…",
        bodyPaused = "Трафик идёт напрямую",
        bodyPausedMinutes = { m -> "Осталось $m мин · трафик идёт напрямую" },
        bodyStopping = "Завершаем сессию VPN…",
        bodyRetrying = "Связь прервалась, пробуем снова…",
        bodyFailed = "Не удалось подключиться к серверу",
        bodyChecking = "Проверяем состояние подключения…",
        publicProtectedBody = "Защищённое подключение",
    )

    @Test fun connectedOnlyMeansTheTunnelIsRunning() {
        assertEquals(ConnectionNotificationState.RUNNING, ConnectionNotificationState.fromCorePhase("CONNECTED"))
    }

    @Test fun failureNeverLooksConnected() {
        assertEquals(ConnectionNotificationState.FAILED, ConnectionNotificationState.fromCorePhase("FAILED"))
    }

    @Test fun startupAndStopRemainDistinct() {
        assertEquals(ConnectionNotificationState.STARTING, ConnectionNotificationState.fromCorePhase("STARTING"))
        assertEquals(ConnectionNotificationState.STOPPING, ConnectionNotificationState.fromCorePhase("STOPPING"))
        assertEquals(ConnectionNotificationState.PAUSED, ConnectionNotificationState.fromCorePhase("PAUSED"))
    }

    @Test fun unknownInputDoesNotBecomeAConnectedClaim() {
        assertEquals(ConnectionNotificationState.CHECKING, ConnectionNotificationState.fromCorePhase("STOPPED"))
        assertEquals(ConnectionNotificationState.CHECKING, ConnectionNotificationState.fromCorePhase("server-address-or-error"))
    }

    @Test fun runningNotificationShowsLocationProtocolBadgeChronometerAndActions() {
        val model = formatVpnNotification(
            VpnNotificationSnapshot(
                state = ConnectionNotificationState.RUNNING,
                activeProfileKind = "account",
                activeProfileTitle = "Netode",
                activeServerName = "Франкфурт",
                activeProtocol = "vless-reality-tcp",
                lanProxyActive = false,
                connectedSinceEpochSec = 1_767_000_000L,
            ),
            ruStrings,
        )
        assertEquals("Netode VPN · Подключено", model.title)
        assertEquals("Франкфурт · VLESS Reality", model.body)
        assertEquals("Защищённое подключение", model.publicBody)
        assertTrue(model.showBadge)
        assertTrue(model.showChronometer)
        assertEquals(1_767_000_000_000L, model.whenMillis)
        assertEquals(
            listOf(VpnNotificationActionKind.PAUSE_5M, VpnNotificationActionKind.DISCONNECT),
            model.actions,
        )
    }

    @Test fun runningNotificationIncludesLanTagAndClassicProfileName() {
        val model = formatVpnNotification(
            VpnNotificationSnapshot(
                state = ConnectionNotificationState.RUNNING,
                activeProfileKind = "classic",
                activeProfileTitle = "My Server",
                activeServerName = "NL-1",
                activeProtocol = "shadowtls-v3",
                lanProxyActive = true,
                connectedSinceEpochSec = 0L,
            ),
            ruStrings,
        )
        assertEquals("Netode VPN · Подключено · LAN", model.title)
        assertEquals("My Server · NL-1 · ShadowTLS", model.body)
        assertTrue(model.showBadge)
        assertFalse(model.showChronometer)
    }

    @Test fun runningNotificationFallsBackWhenMetadataEmpty() {
        val model = formatVpnNotification(
            VpnNotificationSnapshot(state = ConnectionNotificationState.RUNNING),
            ruStrings,
        )
        assertEquals("Защищённое подключение", model.body)
        assertTrue(model.showBadge)
    }

    @Test fun nonRunningStatesNeverShowLauncherBadge() {
        val nonRunning = listOf(
            ConnectionNotificationState.STARTING,
            ConnectionNotificationState.PAUSED,
            ConnectionNotificationState.STOPPING,
            ConnectionNotificationState.RETRYING,
            ConnectionNotificationState.FAILED,
            ConnectionNotificationState.CHECKING,
        )
        for (state in nonRunning) {
            val model = formatVpnNotification(
                VpnNotificationSnapshot(state = state, pauseMinutesLeft = 5),
                ruStrings,
            )
            assertFalse("State $state must not show launcher badge", model.showBadge)
            assertFalse("State $state must not show chronometer", model.showChronometer)
        }
    }

    @Test fun pausedNotificationShowsMinutesAndResumeDisconnectActions() {
        val model = formatVpnNotification(
            VpnNotificationSnapshot(state = ConnectionNotificationState.PAUSED, pauseMinutesLeft = 4),
            ruStrings,
        )
        assertEquals("Netode VPN · Пауза", model.title)
        assertEquals("Осталось 4 мин · трафик идёт напрямую", model.body)
        assertEquals(
            listOf(VpnNotificationActionKind.RESUME, VpnNotificationActionKind.DISCONNECT),
            model.actions,
        )
    }

    @Test fun protocolBadgeFormattingCoversAllSupportedProtocols() {
        assertEquals("VLESS Reality", formatNotificationProtocol("vless-reality-tcp"))
        assertEquals("VLESS XHTTP", formatNotificationProtocol("vless-reality-xhttp"))
        assertEquals("ShadowTLS", formatNotificationProtocol("shadowtls-v3"))
        assertEquals("Hysteria2", formatNotificationProtocol("hysteria2-salamander"))
        assertEquals("WireGuard", formatNotificationProtocol("wireguard"))
        assertEquals("Shadowsocks", formatNotificationProtocol("shadowsocks"))
        assertEquals("Trojan", formatNotificationProtocol("trojan"))
        assertEquals("VMess", formatNotificationProtocol("vmess"))
        assertEquals("AnyTLS", formatNotificationProtocol("anytls"))
        assertEquals("", formatNotificationProtocol(""))
    }

    @Test fun channelMigratedToSilentBadgeCapableV2Id() {
        assertEquals("connection", LEGACY_CONNECTION_NOTIFICATION_CHANNEL)
        assertEquals("connection_active_v2", CONNECTION_NOTIFICATION_CHANNEL)
    }
}
