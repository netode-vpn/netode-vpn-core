package xyz.netode.core

/** Bounded, process-local debug evidence; never contains addresses or exception text. */
internal class NetworkDiagnostics(private val capacity: Int=128) {
    enum class Kind { AVAILABLE,CAPABILITIES,LINK,LOST,BLOCKED,UNBLOCKED,SELECT,NATIVE_PRESENT,NATIVE_MISSING,CLOSE }
    data class Event(val kind: Kind,val elapsedMs: Long,val network: Long?,val value: Int)
    enum class BindResult { OK,NO_NETWORK,PROTECT_FAILED,BIND_FAILED }
    data class Snapshot(val events: List<Event>,val dropped: Long,val bindCounts: Map<BindResult,Long>)
    private val events=ArrayDeque<Event>()
    private var dropped=0L
    private val bindCounts=LongArray(BindResult.entries.size)

    init {require(capacity in 1..512)}

    @Synchronized
    fun record(kind: Kind,elapsedMs: Long,network: Long?,value: Int=0) {
        if(events.size==capacity) {events.removeFirst();dropped++}
        events.addLast(Event(kind,elapsedMs,network,value))
    }

    @Synchronized
    fun recordBind(result: BindResult) {bindCounts[result.ordinal]++}

    @Synchronized
    fun snapshot(): Snapshot=Snapshot(events.toList(),dropped,BindResult.entries.associateWith {bindCounts[it.ordinal]})
}
