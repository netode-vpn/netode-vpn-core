package xyz.netode.core

/** Matches only fixed transport failure phrases; no message or destination is retained. */
internal object EngineErrorDetails {
    enum class Code { REALITY_VERIFY,TLS_BAD_RECORD,TLS_UNEXPECTED_MESSAGE,TLS_NON_TLS_REPLY,
        TLS_ALERT_HANDSHAKE,TLS_ALERT_INTERNAL,TLS_ALERT_VERSION,CERTIFICATE,TIMEOUT,EOF,
        RESET,REFUSED,CANCELLED,CLOSED,PERMISSION,NO_ROUTE,NO_INTERFACE,REJECTED,UNCLASSIFIED }
    private val phrases=listOf(
        "reality verification failed" to Code.REALITY_VERIFY,
        "bad record mac" to Code.TLS_BAD_RECORD,
        "unexpected message" to Code.TLS_UNEXPECTED_MESSAGE,
        "first record does not look like a tls handshake" to Code.TLS_NON_TLS_REPLY,
        "handshake failure" to Code.TLS_ALERT_HANDSHAKE,
        "tls: internal error" to Code.TLS_ALERT_INTERNAL,
        "protocol version not supported" to Code.TLS_ALERT_VERSION,
        "certificate" to Code.CERTIFICATE,
        "timeout" to Code.TIMEOUT,"timed out" to Code.TIMEOUT,"deadline exceeded" to Code.TIMEOUT,
        "eof" to Code.EOF,
        "connection reset" to Code.RESET,
        "connection refused" to Code.REFUSED,
        "context canceled" to Code.CANCELLED,
        "closed" to Code.CLOSED,
        "permission denied" to Code.PERMISSION,"operation not permitted" to Code.PERMISSION,
        "network is unreachable" to Code.NO_ROUTE,"no route" to Code.NO_ROUTE,
        "missing default interface" to Code.NO_INTERFACE,"no available network interface" to Code.NO_INTERFACE,
        "reject" to Code.REJECTED,"rejected" to Code.REJECTED
    ).map {(phrase,code) ->Regex("\\b"+Regex.escape(phrase)+"\\b",RegexOption.IGNORE_CASE) to code}

    fun classify(message: String): Set<Code> = phrases.mapNotNull {(pattern,code) ->
        code.takeIf {pattern.containsMatchIn(message)}
    }.toSet().ifEmpty {setOf(Code.UNCLASSIFIED)}
}
