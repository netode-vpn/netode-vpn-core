package xyz.netode.core

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertSame
import org.junit.Assert.assertThrows
import org.junit.Test

class ReleaseTrustTest {
    @Test
    fun checksExactPinnedBytes() {
        val root = "netode".toByteArray()
        val hash = java.security.MessageDigest.getInstance("SHA-256").digest(root)
            .joinToString("") { "%02x".format(it) }
        ReleaseTrust.checkRoot(root, hash)
        assertThrows(IllegalStateException::class.java) {
            ReleaseTrust.checkRoot("netode\n".toByteArray(), hash)
        }
    }

    @Test
    fun limitsPackagedAssetSize() {
        val fixture = ByteArray(4097)
        assertArrayEquals(fixture, ReleaseTrust.readAsset(fixture.inputStream(), fixture.size))
        assertThrows(IllegalStateException::class.java) {
            ReleaseTrust.readAsset(fixture.inputStream(), fixture.size - 1)
        }
        assertThrows(IllegalStateException::class.java) {
            ReleaseTrust.readAsset(ByteArray(0).inputStream(), fixture.size)
        }
    }

    @Test
    fun restartKeepsSavedStateWithoutOpeningBundledSeed() {
        val saved = "refreshed metadata and checkpoints".toByteArray()
        val state = ReleaseTrust.startupState(saved) { error("Bundled seed is unavailable") }
        assertSame(saved, state)
    }

    @Test
    fun firstStartSeedsEmptyState() {
        val initial = "bundled metadata".toByteArray()
        val state = ReleaseTrust.startupState(byteArrayOf()) { initial }
        assertSame(initial, state)
    }

    @Test
    fun firstStartPropagatesSeedRejection() {
        assertThrows(SecurityException::class.java) {
            ReleaseTrust.startupState(byteArrayOf()) { throw SecurityException("Invalid metadata") }
        }
    }
}
