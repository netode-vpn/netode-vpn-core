package xyz.netode.core

const val CONNECTION_NOTIFICATION_CHANNEL="connection"

internal enum class ConnectionNotificationState {
    STARTING, RUNNING, STOPPING, RETRYING, FAILED, CHECKING;

    companion object {
        fun fromCorePhase(phase: String): ConnectionNotificationState = when(phase) {
            "STARTING" -> STARTING
            "CONNECTED" -> RUNNING
            "STOPPING" -> STOPPING
            "FAILED" -> FAILED
            else -> CHECKING
        }
    }
}
