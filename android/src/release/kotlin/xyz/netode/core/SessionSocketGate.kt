package xyz.netode.core

import android.content.Context
import org.json.JSONObject

/** Release has no fault policy, file access or transport override. */
internal object SessionSocketGate {
    @Suppress("UNUSED_PARAMETER")
    fun beforeSocket(context: Context, operation: String, operationKey: String, thumb: String) = Unit
    @Suppress("UNUSED_PARAMETER")
    fun afterResponse(context: Context, operation: String, operationKey: String, thumb: String, result: JSONObject): JSONObject = result
}
