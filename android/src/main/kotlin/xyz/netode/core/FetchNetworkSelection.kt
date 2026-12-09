package xyz.netode.core

/** Android's network enumeration order is not its default-network preference. */
internal object FetchNetworkSelection {
    fun <T> choose(active: T?,activeIsVpn: Boolean,ownTun: Boolean,underlying: T?,
        physical: List<T>,validated: Set<T>): T? {
        // Without our tunnel, account transport must respect another VPN.
        if(activeIsVpn&&!ownTun) return active
        if(ownTun&&underlying in physical) return underlying
        if(active in physical) return active
        return physical.firstOrNull {it in validated}?:physical.firstOrNull()
    }
}
