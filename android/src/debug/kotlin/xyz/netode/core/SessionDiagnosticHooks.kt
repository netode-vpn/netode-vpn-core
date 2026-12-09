package xyz.netode.core

import android.content.Context

internal fun subscriptionDiagnosticChecks(context: Context): Int = SubscriptionChecks.run(context)
internal fun subscriptionSelectionDiagnosticChecks(context: Context): Int = SubscriptionSelectionChecks.run(context)
