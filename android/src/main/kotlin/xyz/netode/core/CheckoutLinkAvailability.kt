package xyz.netode.core

/** A still-live handoff must not reopen an order already known to have failed. */
internal object CheckoutLinkAvailability {
    fun allows(phase: String?, created: Long, expires: Long, now: Long): Boolean =
        phase !in setOf("failed", "expired") && created <= now && now < expires
}
