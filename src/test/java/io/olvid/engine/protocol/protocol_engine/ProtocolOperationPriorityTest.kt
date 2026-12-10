/*
 *  Olvid Kotlin Engine
 *  Copyright © 2019-2026 Olvid SAS
 *
 *  This file is part of the Olvid Kotlin Engine.
 *
 *  The Olvid Kotlin Engine is free software: you can redistribute it and/or modify
 *  it under the terms of the GNU Affero General Public License, version 3,
 *  as published by the Free Software Foundation.
 *
 *  The Olvid Kotlin Engine is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *  GNU Affero General Public License for more details.
 *
 *  You should have received a copy of the GNU Affero General Public License
 *  along with the Olvid Kotlin Engine.  If not, see <https://www.gnu.org/licenses/>.
 */

package io.olvid.engine.protocol.protocol_engine

import com.fasterxml.jackson.databind.ObjectMapper
import io.olvid.engine.crypto.Suite
import io.olvid.engine.datatypes.UID
import io.olvid.engine.protocol.datatypes.ProtocolManagerSession
import io.olvid.engine.protocol.datatypes.ProtocolManagerSessionFactory
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.PriorityBlockingQueue

class ProtocolOperationPriorityTest {
    private val prng = Suite.getDefaultPRNGService(0)
    private val sessionFactory = object : ProtocolManagerSessionFactory {
        override val session: ProtocolManagerSession
            get() = throw UnsupportedOperationException()
    }

    private fun operation(protocolId: Int, failedAttempts: Int = 0, urgent: Boolean = false): ProtocolOperation =
        ProtocolOperation(sessionFactory, UID(prng), protocolId, urgent, failedAttempts, prng, ObjectMapper(), null, null)

    @Test
    fun priorityPacksFailedAttemptsUrgencyProtocolPriorityAndCreationTime() {
        val op = operation(ConcreteProtocol.FULL_RATCHET_PROTOCOL_ID, 3)
        assertTrue(op.getPriority() > 0)
        assertEquals(3L, op.getPriority() ushr 60)
        assertEquals(1L, (op.getPriority() ushr 59) and 1)
        assertEquals(1023L, (op.getPriority() ushr 49) and 0x3ff)
        assertEquals(op.creationTime, op.getPriority() and ((1L shl 49) - 1))

        val urgentOp = operation(ConcreteProtocol.FULL_RATCHET_PROTOCOL_ID, 3, urgent = true)
        assertEquals(0L, (urgentOp.getPriority() ushr 59) and 1)
    }

    @Test
    fun urgentOperationGoesBeforeNonUrgentOperationsOfAnyProtocol() {
        val highPriorityProtocol = operation(ConcreteProtocol.OWNED_IDENTITY_TRANSFER_PROTOCOL_ID)
        val urgentLowPriorityProtocol = operation(ConcreteProtocol.FULL_RATCHET_PROTOCOL_ID, urgent = true)
        assertTrue(urgentLowPriorityProtocol.getPriority() < highPriorityProtocol.getPriority())
    }

    @Test
    fun urgentOperationsAreOrderedByProtocolPriority() {
        val urgentLowPriority = operation(ConcreteProtocol.FULL_RATCHET_PROTOCOL_ID, urgent = true)
        val urgentHighPriority = operation(ConcreteProtocol.TRUST_ESTABLISHMENT_WITH_SAS_PROTOCOL_ID, urgent = true)
        assertTrue(urgentHighPriority.getPriority() < urgentLowPriority.getPriority())
    }

    @Test
    fun failedUrgentOperationGoesAfterFreshNonUrgentOperations() {
        val failedUrgent = operation(ConcreteProtocol.TRUST_ESTABLISHMENT_WITH_SAS_PROTOCOL_ID, 1, urgent = true)
        val fresh = operation(ConcreteProtocol.FULL_RATCHET_PROTOCOL_ID)
        assertTrue(failedUrgent.getPriority() > fresh.getPriority())
    }

    @Test
    fun higherPriorityProtocolIsTakenFirstEvenIfQueuedLater() {
        val lowPriority = operation(ConcreteProtocol.FULL_RATCHET_PROTOCOL_ID)
        val highPriority = operation(ConcreteProtocol.TRUST_ESTABLISHMENT_WITH_SAS_PROTOCOL_ID)
        assertTrue(highPriority.getPriority() < lowPriority.getPriority())

        val queue = PriorityBlockingQueue<ProtocolOperation>()
        queue.add(lowPriority)
        queue.add(highPriority)
        assertEquals(highPriority, queue.take())
        assertEquals(lowPriority, queue.take())
    }

    @Test
    fun failedOperationGoesAfterFreshOperationsOfAnyProtocol() {
        val failed = operation(ConcreteProtocol.OWNED_IDENTITY_TRANSFER_PROTOCOL_ID, 1)
        val fresh = operation(ConcreteProtocol.FULL_RATCHET_PROTOCOL_ID)
        assertTrue(failed.getPriority() > fresh.getPriority())
    }

    @Test
    fun sameProtocolIsFifo() {
        val first = operation(ConcreteProtocol.GROUPS_V2_PROTOCOL_ID)
        Thread.sleep(2)
        val second = operation(ConcreteProtocol.GROUPS_V2_PROTOCOL_ID)
        assertTrue(first.getPriority() < second.getPriority())
    }
}
