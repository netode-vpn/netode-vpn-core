package xyz.netode.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class InterfacePublisherTest {
    // The native libbox monitor resets connections when name/index changes, or
    // after a missing-interface event. It does not receive Android network IDs.
    private class NativeMonitor {
        val events=mutableListOf<Pair<String,Int>>()
        var current: Pair<String,Int>?=null
        var connectionResets=0
        val update: (String,Int,Boolean,Boolean)->Unit={name,index,_,_ ->
            events.add(name to index)
            val next=if(index<0) null else name to index
            if(next!=null&&next!=current) connectionResets++
            current=next
        }
    }

    @Test fun coalescedWifiReconnectInvalidatesOldConnections() {
        val publisher=InterfacePublisher();val monitor=NativeMonitor()
        publisher.publish(100,"wlan0",7,false,false,monitor.update)
        // Loss callback was coalesced while the engine worker was busy.
        publisher.publish(101,"wlan0",7,false,false,monitor.update)
        assertEquals(2,monitor.connectionResets)
        assertEquals(listOf("wlan0" to 7,"" to -1,"wlan0" to 7),monitor.events)
    }

    @Test fun capabilityOnlyUpdateKeepsWorkingConnections() {
        val publisher=InterfacePublisher();val monitor=NativeMonitor()
        publisher.publish(100,"wlan0",7,false,false,monitor.update)
        publisher.publish(100,"wlan0",7,true,false,monitor.update)
        assertEquals(1,monitor.connectionResets)
        assertEquals(listOf("wlan0" to 7,"wlan0" to 7),monitor.events)
    }

    @Test fun alreadyPublishedLossNeedsNoSecondLoss() {
        val publisher=InterfacePublisher();val monitor=NativeMonitor()
        publisher.publish(100,"wlan0",7,false,false,monitor.update)
        publisher.publish(null,"",-1,false,false,monitor.update)
        publisher.publish(101,"wlan0",7,false,false,monitor.update)
        assertEquals(2,monitor.connectionResets)
        assertEquals(3,monitor.events.size)
    }

    @Test fun differentInterfaceUsesNativeReset() {
        val publisher=InterfacePublisher();val monitor=NativeMonitor()
        publisher.publish(100,"wlan0",7,false,false,monitor.update)
        publisher.publish(101,"rmnet0",8,true,false,monitor.update)
        assertEquals(2,monitor.connectionResets)
        assertEquals(listOf("wlan0" to 7,"rmnet0" to 8),monitor.events)
    }

    @Test fun failedPublicationDoesNotCommitNewIdentity() {
        val publisher=InterfacePublisher();val monitor=NativeMonitor()
        publisher.publish(100,"wlan0",7,false,false,monitor.update)
        assertThrows(IllegalStateException::class.java) {
            publisher.publish(101,"wlan0",7,false,false) {_,_,_,_ ->error("TEST_FAILURE")}
        }
        publisher.publish(101,"wlan0",7,false,false,monitor.update)
        assertEquals(2,monitor.connectionResets)
    }

    @Test fun initiallyAbsentNetworkDoesNotCreateExtraTransition() {
        val publisher=InterfacePublisher();val monitor=NativeMonitor()
        publisher.publish(null,"",-1,false,false,monitor.update)
        publisher.publish(101,"wlan0",7,false,false,monitor.update)
        assertEquals(listOf("" to -1,"wlan0" to 7),monitor.events)
    }
}
