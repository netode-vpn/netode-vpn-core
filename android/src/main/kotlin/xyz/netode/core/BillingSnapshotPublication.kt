package xyz.netode.core

/** Keep validated data until readers' trusted clock reaches its visibility window. */
internal class BillingSnapshotPublication<T>(entries: Map<String, Entry<T>> = emptyMap(), val error: String? = null) {
    data class Entry<T>(val observed: Long, val expires: Long, val value: T)
    private val entries = entries.toMap()

    fun visible(now: Long?): Map<String, T> = if(now == null) emptyMap() else entries
        .filterValues { now >= it.observed && now < it.expires }
        .mapValues { it.value.value }
}
