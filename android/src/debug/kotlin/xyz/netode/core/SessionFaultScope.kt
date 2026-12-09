package xyz.netode.core

/** Fault injection is restricted to disposable debug packages. */
internal object SessionFaultScope {
    private const val COLD = "xyz.netode.app.dev.coldstart"
    private const val FLOW = "xyz.netode.app.dev.checkoutflow"
    private const val E2E = "xyz.netode.app.dev.checkoute2e"

    fun packageAllowed(name: String) = name in setOf(COLD, FLOW, E2E)
    fun enabled(name: String, explicitMarker: Boolean) = name in setOf(COLD, FLOW) || name == E2E && explicitMarker
    fun checkout(name: String) = name in setOf(FLOW, E2E)
}
