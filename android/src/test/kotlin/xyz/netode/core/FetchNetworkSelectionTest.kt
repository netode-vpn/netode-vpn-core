package xyz.netode.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class FetchNetworkSelectionTest {
    @Test fun defaultWifiWinsOverEarlierEnumeratedCellular() {
        assertEquals("wifi",FetchNetworkSelection.choose("wifi",false,false,null,
            listOf("cellular","wifi"),setOf("cellular","wifi")))
    }
    @Test fun ownedVpnUsesItsPhysicalNetworkInsteadOfEnumerationOrder() {
        assertEquals("wifi",FetchNetworkSelection.choose("vpn",true,true,"wifi",
            listOf("cellular","wifi"),setOf("cellular","wifi")))
    }
    @Test fun foreignVpnIsNeverBypassedEvenWhenPhysicalNetworksExist() {
        assertEquals("foreign-vpn",FetchNetworkSelection.choose("foreign-vpn",true,false,"wifi",
            listOf("cellular","wifi"),setOf("wifi")))
    }
    @Test fun vanishedUnderlyingNetworkFallsBackToValidatedCandidate() {
        assertEquals("wifi",FetchNetworkSelection.choose("vpn",true,true,"gone",
            listOf("cellular","wifi"),setOf("wifi")))
    }
    @Test fun validationIsNotRequiredForTheOnlyAvailableInternetNetwork() {
        assertEquals("wifi",FetchNetworkSelection.choose(null,false,false,null,listOf("wifi"),emptySet()))
    }
    @Test fun missingPhysicalNetworkDoesNotReturnTheOwnedVpnItself() {
        assertNull(FetchNetworkSelection.choose("vpn",true,true,"gone",emptyList(),emptySet()))
    }
}
