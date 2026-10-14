package xyz.netode.core

/** Bounded rate, not bounded lifetime: an outage may outlast any retry count. */
internal object RecoveryPolicy {
    fun delayMillis(attempt: Int): Long = when (attempt) {
        0 -> 2_000L
        1 -> 5_000L
        2 -> 10_000L
        3 -> 30_000L
        else -> 60_000L
    }
    fun retryable(stage: String) = stage == "PREPARE_NETWORK" || stage == "START_ENGINE"
}
