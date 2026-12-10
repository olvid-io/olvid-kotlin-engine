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

package io.olvid.engine.protocol

import com.fasterxml.jackson.databind.ObjectMapper
import io.olvid.engine.crypto.PRNG
import io.olvid.engine.crypto.PRNGHmacSHA256
import io.olvid.engine.crypto.PRNGService
import io.olvid.engine.datatypes.Identity
import io.olvid.engine.datatypes.Seed
import io.olvid.engine.datatypes.Session
import io.olvid.engine.datatypes.UID
import io.olvid.engine.datatypes.key.asymmetric.EncryptionEciesCurve25519KeyPair
import io.olvid.engine.datatypes.key.asymmetric.EncryptionPublicKey
import io.olvid.engine.datatypes.key.asymmetric.ServerAuthenticationECSdsaCurve25519KeyPair
import io.olvid.engine.datatypes.key.asymmetric.ServerAuthenticationPublicKey
import io.olvid.engine.metamanager.CreateSessionDelegate
import io.olvid.engine.metamanager.MetaManager
import io.olvid.engine.protocol.databases.LinkBetweenProtocolInstances
import io.olvid.engine.protocol.databases.ProtocolInstance
import io.olvid.engine.protocol.datatypes.ProtocolManagerSession
import io.olvid.engine.protocol.protocol_engine.ConcreteProtocol
import io.olvid.engine.protocol.protocol_engine.InitialProtocolState
import io.olvid.engine.protocol.protocols.DeviceDiscoveryChildProtocol
import io.olvid.engine.protocol.protocols.DeviceDiscoveryProtocol
import io.olvid.engine.storage.PlainFileIo
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

class ProtocolManagerLinkedAbortTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    private class TestPrngService(seed: Seed) : PRNGService, PRNG by PRNGHmacSHA256(seed) {
        override fun reseed(seed: Seed?) {
            // deterministic test PRNG
        }
    }

    private lateinit var prng: PRNGService
    private lateinit var ownedIdentity: Identity
    private lateinit var dbFile: File
    private lateinit var protocolManager: ProtocolManager

    @Before
    fun setUp() {
        prng = TestPrngService(Seed(ByteArray(32) { it.toByte() }))
        ownedIdentity = Identity(
            "test.olvid.com",
            ServerAuthenticationECSdsaCurve25519KeyPair.generate(prng).publicKey as ServerAuthenticationPublicKey,
            EncryptionEciesCurve25519KeyPair.generate(prng).publicKey as EncryptionPublicKey
        )
        dbFile = File(tempFolder.newFolder("linked-abort-db"), "test.db")

        protocolManager = ProtocolManager(
            MetaManager(),
            null,
            tempFolder.root.absolutePath,
            PlainFileIo(),
            prng,
            ObjectMapper()
        )
        // creates the protocol tables
        protocolManager.setDelegate(object : CreateSessionDelegate {
            override val session: Session
                get() = Session.getSession(dbFile.absolutePath, null)
        })
    }

    private fun protocolManagerSession(session: Session): ProtocolManagerSession = ProtocolManagerSession(
        session = session,
        channelDelegate = null,
        identityDelegate = null,
        encryptionForIdentityDelegate = null,
        protocolReceivedMessageProcessorDelegate = null,
        protocolStarterDelegate = null,
        protocolDelegate = null,
        notificationPostingDelegate = null,
        notificationListeningDelegate = null,
        engineOwnedIdentityCleanupDelegate = null,
        pushNotificationDelegate = null,
        engineBaseDirectory = tempFolder.root.absolutePath,
        fileIo = PlainFileIo(),
        identityBackupAndSyncDelegate = null,
        appBackupAndSyncDelegate = null
    )

    private fun <T> inTransaction(block: (Session, ProtocolManagerSession) -> T): T =
        Session.getSession(dbFile.absolutePath, null).use { session ->
            session.startTransaction()
            val result = block(session, protocolManagerSession(session))
            session.commit()
            result
        }

    private fun insertInstance(protocolId: Int): UID = inTransaction { _, pms ->
        val uid = UID(prng)
        ProtocolInstance.createNotInDb(pms, uid, ownedIdentity, protocolId, InitialProtocolState())!!.insert()
        uid
    }

    // mirrors what DeviceDiscoveryProtocol does when starting its child protocol
    private fun insertParentWithChildren(childCount: Int): Pair<UID, List<UID>> {
        val parentUid = insertInstance(ConcreteProtocol.DEVICE_DISCOVERY_PROTOCOL_ID)
        val childUids = List(childCount) { insertInstance(ConcreteProtocol.DEVICE_DISCOVERY_CHILD_PROTOCOL_ID) }
        inTransaction { _, pms ->
            for (childUid in childUids) {
                LinkBetweenProtocolInstances.create(
                    pms,
                    childUid,
                    ownedIdentity,
                    DeviceDiscoveryChildProtocol.DEVICE_UIDS_RECEIVED_STATE_ID,
                    parentUid,
                    ConcreteProtocol.DEVICE_DISCOVERY_PROTOCOL_ID,
                    DeviceDiscoveryProtocol.CHILD_PROTOCOL_REACHED_EXPECTED_STATE_MESSAGE_ID
                )!!
            }
        }
        return parentUid to childUids
    }

    private fun abort(uid: UID) = inTransaction { session, _ ->
        protocolManager.deleteProtocolInstance(session, uid, ownedIdentity)
    }

    private fun exists(uid: UID): Boolean = inTransaction { _, pms ->
        ProtocolInstance.get(pms, uid, ownedIdentity) != null
    }

    private fun linkCount(parentUid: UID): Int = inTransaction { _, pms ->
        LinkBetweenProtocolInstances.getAllChildLinks(pms, parentUid, ownedIdentity).size
    }

    @Test
    fun abortingParentAbortsChild() {
        val (parentUid, childUids) = insertParentWithChildren(1)
        val unrelatedUid = insertInstance(ConcreteProtocol.DEVICE_DISCOVERY_CHILD_PROTOCOL_ID)

        abort(parentUid)

        assertFalse(exists(parentUid))
        assertFalse(exists(childUids[0]))
        assertTrue(exists(unrelatedUid))
        assertEquals(0, linkCount(parentUid))
    }

    @Test
    fun abortingChildAbortsParent() {
        val (parentUid, childUids) = insertParentWithChildren(1)
        val unrelatedUid = insertInstance(ConcreteProtocol.DEVICE_DISCOVERY_PROTOCOL_ID)

        abort(childUids[0])

        assertFalse(exists(childUids[0]))
        assertFalse(exists(parentUid))
        assertTrue(exists(unrelatedUid))
        assertEquals(0, linkCount(parentUid))
    }

    @Test
    fun abortingOneChildAbortsParentAndSiblingsAndTerminates() {
        val (parentUid, childUids) = insertParentWithChildren(3)

        abort(childUids[1])

        assertFalse(exists(parentUid))
        childUids.forEach { assertFalse(exists(it)) }
    }

    @Test
    fun abortingChildWhoseParentAlreadyFinishedOnlyAbortsChild() {
        val (parentUid, childUids) = insertParentWithChildren(1)
        // the parent finished normally: its instance is deleted, which cascades to its links
        inTransaction { _, pms -> ProtocolInstance.get(pms, parentUid, ownedIdentity)!!.delete() }

        assertEquals(0, linkCount(parentUid))

        abort(childUids[0])

        assertFalse(exists(childUids[0]))
    }
}
