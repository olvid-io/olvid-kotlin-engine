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

package io.olvid.engine.protocol.protocols

import com.fasterxml.jackson.databind.ObjectMapper
import io.olvid.engine.crypto.PRNG
import io.olvid.engine.crypto.PRNGHmacSHA256
import io.olvid.engine.crypto.PRNGService
import io.olvid.engine.datatypes.Identity
import io.olvid.engine.datatypes.Seed
import io.olvid.engine.datatypes.Session
import io.olvid.engine.datatypes.UID
import io.olvid.engine.datatypes.containers.ChannelDialogMessageToSend
import io.olvid.engine.datatypes.containers.ChannelMessageToSend
import io.olvid.engine.datatypes.containers.ChannelProtocolMessageToSend
import io.olvid.engine.datatypes.containers.DialogType
import io.olvid.engine.datatypes.containers.ReceptionChannelInfo
import io.olvid.engine.datatypes.containers.SendChannelInfo
import io.olvid.engine.datatypes.key.asymmetric.EncryptionEciesCurve25519KeyPair
import io.olvid.engine.datatypes.key.asymmetric.EncryptionPublicKey
import io.olvid.engine.datatypes.key.asymmetric.ServerAuthenticationECSdsaCurve25519KeyPair
import io.olvid.engine.datatypes.key.asymmetric.ServerAuthenticationPublicKey
import io.olvid.engine.encoder.Encoded
import io.olvid.engine.metamanager.ChannelDelegate
import io.olvid.engine.metamanager.CreateSessionDelegate
import io.olvid.engine.metamanager.IdentityDelegate
import io.olvid.engine.metamanager.MetaManager
import io.olvid.engine.protocol.ProtocolManager
import io.olvid.engine.protocol.databases.ProtocolInstance
import io.olvid.engine.protocol.databases.ReceivedMessage
import io.olvid.engine.protocol.datatypes.ProtocolManagerSession
import io.olvid.engine.protocol.protocol_engine.ConcreteProtocol
import io.olvid.engine.protocol.protocol_engine.ConcreteProtocolState
import io.olvid.engine.protocol.protocol_engine.ProtocolOperation
import io.olvid.engine.storage.PlainFileIo
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.lang.reflect.Proxy
import java.util.UUID
import java.util.concurrent.CopyOnWriteArrayList

class TrustEstablishmentWithSasProtocolAbortTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    private class TestPrngService(seed: Seed) : PRNGService, PRNG by PRNGHmacSHA256(seed) {
        override fun reseed(seed: Seed?) {
            // deterministic test PRNG
        }
    }

    private lateinit var prng: PRNGService
    private lateinit var objectMapper: ObjectMapper
    private lateinit var aliceIdentity: Identity
    private lateinit var bobIdentity: Identity
    private lateinit var otherOwnedDeviceUid: UID
    private lateinit var remoteDeviceUid1: UID
    private lateinit var remoteDeviceUid2: UID
    private lateinit var dbFile: File
    private lateinit var session: Session

    // filled from the protocol step thread in end-to-end tests
    private val postedMessages = CopyOnWriteArrayList<ChannelMessageToSend>()
    private var failPosts = false
    private var otherOwnedDevices: Array<UID?> = emptyArray()

    @Before
    fun setUp() {
        prng = TestPrngService(Seed(ByteArray(32) { it.toByte() }))
        objectMapper = ObjectMapper()
        aliceIdentity = generateIdentity()
        bobIdentity = generateIdentity()
        otherOwnedDeviceUid = UID(prng)
        remoteDeviceUid1 = UID(prng)
        remoteDeviceUid2 = UID(prng)
        otherOwnedDevices = arrayOf(otherOwnedDeviceUid)
        postedMessages.clear()

        dbFile = File(tempFolder.newFolder("sas-abort-db"), "test.db")
        session = Session.getSession(dbFile.absolutePath, null)
    }

    @After
    fun tearDown() {
        runCatching { session.close() }
    }

    private fun generateIdentity(): Identity {
        val serverAuthKeyPair = ServerAuthenticationECSdsaCurve25519KeyPair.generate(prng)
        val encKeyPair = EncryptionEciesCurve25519KeyPair.generate(prng)
        return Identity(
            "test.olvid.com",
            serverAuthKeyPair.publicKey as ServerAuthenticationPublicKey,
            encKeyPair.publicKey as EncryptionPublicKey
        )
    }

    private fun fakeChannelDelegate(): ChannelDelegate {
        return Proxy.newProxyInstance(
            ChannelDelegate::class.java.classLoader,
            arrayOf(ChannelDelegate::class.java)
        ) { _, method, args ->
            when (method.name) {
                "post" -> {
                    if (failPosts) {
                        throw Exception("post failure injected by test")
                    }
                    val msg = args?.get(1) as? ChannelMessageToSend
                    if (msg != null) {
                        postedMessages.add(msg)
                    }
                    UID(prng)
                }

                else -> null
            }
        } as ChannelDelegate
    }

    private fun fakeIdentityDelegate(): IdentityDelegate {
        return Proxy.newProxyInstance(
            IdentityDelegate::class.java.classLoader,
            arrayOf(IdentityDelegate::class.java)
        ) { _, method, _ ->
            when (method.name) {
                "getOtherDeviceUidsOfOwnedIdentity" -> otherOwnedDevices
                else -> null
            }
        } as IdentityDelegate
    }

    private fun newProtocolManagerSession(session: Session = this.session): ProtocolManagerSession {
        return ProtocolManagerSession(
            session = session,
            channelDelegate = fakeChannelDelegate(),
            identityDelegate = fakeIdentityDelegate(),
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
    }

    private fun newProtocol(
        state: ConcreteProtocolState,
        ownedIdentity: Identity = aliceIdentity,
        protocolInstanceUid: UID = UID(prng)
    ): TrustEstablishmentWithSasProtocol {
        return TrustEstablishmentWithSasProtocol(
            newProtocolManagerSession(),
            protocolInstanceUid,
            state.id,
            state.encode(),
            ownedIdentity,
            prng,
            objectMapper
        )
    }

    private fun allActiveStates(dialogUuid: UUID): List<Pair<String, ConcreteProtocolState>> {
        val remoteDevices = arrayOf<UID?>(remoteDeviceUid1, remoteDeviceUid2)
        return listOf(
            "WaitingForSeedState" to TrustEstablishmentWithSasProtocol.WaitingForSeedState(
                bobIdentity,
                byteArrayOf(1, 2, 3),
                Seed(prng),
                dialogUuid
            ),
            "WaitingForConfirmationState" to TrustEstablishmentWithSasProtocol.WaitingForConfirmationState(
                bobIdentity,
                """{"firstName":"Bob"}""",
                remoteDevices,
                byteArrayOf(4, 5, 6),
                dialogUuid
            ),
            "WaitingForDecommitmentState" to TrustEstablishmentWithSasProtocol.WaitingForDecommitmentState(
                bobIdentity,
                """{"firstName":"Bob"}""",
                remoteDevices,
                byteArrayOf(7, 8, 9),
                Seed(prng),
                dialogUuid
            ),
            "WaitingForUserSasState" to TrustEstablishmentWithSasProtocol.WaitingForUserSasState(
                bobIdentity,
                """{"firstName":"Bob"}""",
                remoteDevices,
                Seed(prng),
                Seed(prng),
                dialogUuid,
                true
            ),
            "ContactSasCheckedState" to TrustEstablishmentWithSasProtocol.ContactSasCheckedState(
                """{"firstName":"Bob"}""",
                bobIdentity,
                dialogUuid,
                remoteDevices
            ),
            "ContactIdentityTrustedLegacyState" to TrustEstablishmentWithSasProtocol.ContactIdentityTrustedLegacyState(
                """{"firstName":"Bob"}""",
                bobIdentity,
                dialogUuid
            )
        )
    }

    private fun extractProtocolMessageId(msg: ChannelProtocolMessageToSend): Int {
        val list = msg.encodedElements!!.decodeList()
        return list[2].decodeLong().toInt()
    }

    private fun makeReceivedMessage(
        protocolInstanceUid: UID,
        messageId: Int,
        receptionChannelInfo: ReceptionChannelInfo,
        toIdentity: Identity = aliceIdentity,
        encodedResponse: Encoded? = null,
        userDialogUuid: UUID? = null
    ): ReceivedMessage {
        return ReceivedMessage(
            null,
            toIdentity,
            emptyArray(),
            userDialogUuid,
            encodedResponse,
            protocolInstanceUid,
            messageId,
            ConcreteProtocol.TRUST_ESTABLISHMENT_WITH_SAS_PROTOCOL_ID,
            receptionChannelInfo,
            System.currentTimeMillis(),
            0L,
            prng
        )
    }

    @Test
    fun onAbortFromWaitingForSeedNotifiesRemoteByBroadcastAndOtherOwnedDevices() {
        val uid = UID(prng)
        val state = TrustEstablishmentWithSasProtocol.WaitingForSeedState(
            bobIdentity,
            byteArrayOf(1, 2, 3),
            Seed(prng),
            UUID.randomUUID()
        )
        val protocol = newProtocol(state, aliceIdentity, uid)

        protocol.onAbort(ConcreteProtocol.AbortReason.USER_REQUEST)

        assertEquals(2, postedMessages.size)

        val remoteAbort = postedMessages[0] as ChannelProtocolMessageToSend
        assertEquals(TrustEstablishmentWithSasProtocol.ABORT_MESSAGE_ID, extractProtocolMessageId(remoteAbort))
        assertEquals(SendChannelInfo.ASYMMETRIC_BROADCAST_CHANNEL_TYPE, remoteAbort.sendChannelInfo!!.channelType)
        assertEquals(bobIdentity, remoteAbort.sendChannelInfo.toIdentity)
        assertEquals(aliceIdentity, remoteAbort.sendChannelInfo.fromIdentity)

        val ownedPropagate = postedMessages[1] as ChannelProtocolMessageToSend
        assertEquals(TrustEstablishmentWithSasProtocol.PROPAGATE_ABORT_MESSAGE_ID, extractProtocolMessageId(ownedPropagate))
        assertEquals(
            SendChannelInfo.ALL_OWNED_CONFIRMED_OBLIVIOUS_CHANNELS_OR_PRE_KEY_TYPE,
            ownedPropagate.sendChannelInfo!!.channelType
        )
        assertEquals(aliceIdentity, ownedPropagate.sendChannelInfo.toIdentity)
    }

    @Test
    fun onAbortFromStatesWithKnownRemoteDevicesNotifiesAllRemoteDevicesAndOwnedDevices() {
        val dialogUuid = UUID.randomUUID()
        val statesWithDevices = allActiveStates(dialogUuid).filter { (name, _) ->
            name != "WaitingForSeedState" && name != "ContactIdentityTrustedLegacyState"
        }

        for ((name, state) in statesWithDevices) {
            postedMessages.clear()
            val protocol = newProtocol(state, aliceIdentity, UID(prng))

            protocol.onAbort(ConcreteProtocol.AbortReason.USER_REQUEST)

            assertEquals("$name should post remote abort and owned propagate", 2, postedMessages.size)

            val remoteAbort = postedMessages[0] as ChannelProtocolMessageToSend
            assertEquals("$name remote message id", TrustEstablishmentWithSasProtocol.ABORT_MESSAGE_ID, extractProtocolMessageId(remoteAbort))
            assertEquals("$name remote channel type", SendChannelInfo.ASYMMETRIC_CHANNEL_TYPE, remoteAbort.sendChannelInfo!!.channelType)
            assertEquals("$name remote identity", bobIdentity, remoteAbort.sendChannelInfo.toIdentity)
            assertEquals("$name remote device count", 2, remoteAbort.sendChannelInfo.remoteDeviceUids!!.size)

            val ownedPropagate = postedMessages[1] as ChannelProtocolMessageToSend
            assertEquals("$name owned message id", TrustEstablishmentWithSasProtocol.PROPAGATE_ABORT_MESSAGE_ID, extractProtocolMessageId(ownedPropagate))
            assertEquals(
                "$name owned channel type",
                SendChannelInfo.ALL_OWNED_CONFIRMED_OBLIVIOUS_CHANNELS_OR_PRE_KEY_TYPE,
                ownedPropagate.sendChannelInfo!!.channelType
            )
        }
    }

    @Test
    fun onAbortSkipsPropagateWhenNoOtherOwnedDevices() {
        otherOwnedDevices = emptyArray()
        val state = TrustEstablishmentWithSasProtocol.WaitingForSeedState(
            bobIdentity,
            byteArrayOf(1, 2, 3),
            Seed(prng),
            UUID.randomUUID()
        )
        val protocol = newProtocol(state)

        protocol.onAbort(ConcreteProtocol.AbortReason.USER_REQUEST)

        assertEquals(1, postedMessages.size)
        val remoteAbort = postedMessages[0] as ChannelProtocolMessageToSend
        assertEquals(TrustEstablishmentWithSasProtocol.ABORT_MESSAGE_ID, extractProtocolMessageId(remoteAbort))
    }

    @Test
    fun onAbortForOtherReasonsThanUserRequestPostsNothing() {
        for ((name, state) in allActiveStates(UUID.randomUUID())) {
            postedMessages.clear()
            newProtocol(state).onAbort(ConcreteProtocol.AbortReason.CONTACT_DELETED)
            assertTrue("$name must not post messages on contact deletion", postedMessages.isEmpty())
        }
    }

    @Test
    fun onAbortLetsPostFailuresThroughSoTheAbortIsRetried() {
        failPosts = true
        val state = allActiveStates(UUID.randomUUID()).first { it.first == "WaitingForUserSasState" }.second
        val failure = runCatching { newProtocol(state).onAbort(ConcreteProtocol.AbortReason.USER_REQUEST) }.exceptionOrNull()
        assertNotNull(failure)
    }

    @Test
    fun onAbortFromFinalStatesPostsNothing() {
        for (state in listOf(
            TrustEstablishmentWithSasProtocol.CancelledState(),
            TrustEstablishmentWithSasProtocol.MutualTrustConfirmedState()
        )) {
            postedMessages.clear()
            newProtocol(state).onAbort(ConcreteProtocol.AbortReason.USER_REQUEST)
            assertTrue("Final state ${state.javaClass.simpleName} must not post messages", postedMessages.isEmpty())
        }
    }

    @Test
    fun bobRejectingInvitationNotifiesAliceAndOtherOwnedDevices() {
        val uid = UID(prng)
        val dialogUuid = UUID.randomUUID()
        val aliceDevices = arrayOf<UID?>(remoteDeviceUid1, remoteDeviceUid2)
        val state = TrustEstablishmentWithSasProtocol.WaitingForConfirmationState(
            aliceIdentity,
            """{"firstName":"Alice"}""",
            aliceDevices,
            byteArrayOf(10, 11, 12),
            dialogUuid
        )
        val protocol = newProtocol(state, bobIdentity, uid)
        val receivedMessage = makeReceivedMessage(
            protocolInstanceUid = uid,
            messageId = TrustEstablishmentWithSasProtocol.BOB_DIALOG_INVITATION_CONFIRMATION_MESSAGE_ID,
            receptionChannelInfo = ReceptionChannelInfo.createLocalChannelInfo(),
            toIdentity = bobIdentity,
            encodedResponse = Encoded.of(false),
            userDialogUuid = dialogUuid
        )
        val concreteMessage = protocol.getConcreteProtocolMessage(receivedMessage)!!
        val step = protocol.getStepToExecute(concreteMessage)
        assertNotNull(step)

        val endState = step!!.executeStep()

        assertTrue(endState is TrustEstablishmentWithSasProtocol.CancelledState)
        assertEquals(3, postedMessages.size)

        // 1. Propagate rejection to Bob's other devices
        val propagateConfirm = postedMessages[0] as ChannelProtocolMessageToSend
        assertEquals(
            TrustEstablishmentWithSasProtocol.PROPAGATE_CONFIRMATION_TO_BOB_DEVICES_MESSAGE_ID,
            extractProtocolMessageId(propagateConfirm)
        )
        assertEquals(
            SendChannelInfo.ALL_OWNED_CONFIRMED_OBLIVIOUS_CHANNELS_OR_PRE_KEY_TYPE,
            propagateConfirm.sendChannelInfo!!.channelType
        )

        // 2. Notify Alice that the invitation was rejected
        val remoteAbort = postedMessages[1] as ChannelProtocolMessageToSend
        assertEquals(TrustEstablishmentWithSasProtocol.ABORT_MESSAGE_ID, extractProtocolMessageId(remoteAbort))
        assertEquals(SendChannelInfo.ASYMMETRIC_CHANNEL_TYPE, remoteAbort.sendChannelInfo!!.channelType)
        assertEquals(aliceIdentity, remoteAbort.sendChannelInfo.toIdentity)
        assertEquals(2, remoteAbort.sendChannelInfo.remoteDeviceUids!!.size)

        // 3. Delete Bob's local UI dialog
        val deleteDialog = postedMessages[2] as ChannelDialogMessageToSend
        assertEquals(DialogType.DELETE_DIALOG_ID, deleteDialog.sendChannelInfo!!.dialogType!!.id)
        assertEquals(dialogUuid, deleteDialog.sendChannelInfo.dialogUuid)
    }

    @Test
    fun bobOtherDeviceReceivingPropagatedRejectionDoesNotResendAbortToAlice() {
        val uid = UID(prng)
        val dialogUuid = UUID.randomUUID()
        val state = TrustEstablishmentWithSasProtocol.WaitingForConfirmationState(
            aliceIdentity,
            """{"firstName":"Alice"}""",
            arrayOf(remoteDeviceUid1),
            byteArrayOf(10, 11, 12),
            dialogUuid
        )
        val protocol = newProtocol(state, bobIdentity, uid)
        val receivedMessage = ReceivedMessage(
            null,
            bobIdentity,
            arrayOf(Encoded.of(false)),
            null,
            null,
            uid,
            TrustEstablishmentWithSasProtocol.PROPAGATE_CONFIRMATION_TO_BOB_DEVICES_MESSAGE_ID,
            ConcreteProtocol.TRUST_ESTABLISHMENT_WITH_SAS_PROTOCOL_ID,
            ReceptionChannelInfo.createObliviousChannelInfo(otherOwnedDeviceUid, bobIdentity),
            System.currentTimeMillis(),
            0L,
            prng
        )
        val concreteMessage = protocol.getConcreteProtocolMessage(receivedMessage)!!
        val step = protocol.getStepToExecute(concreteMessage)
        assertNotNull(step)

        val endState = step!!.executeStep()

        assertTrue(endState is TrustEstablishmentWithSasProtocol.CancelledState)
        assertEquals(1, postedMessages.size)
        val deleteDialog = postedMessages[0] as ChannelDialogMessageToSend
        assertEquals(DialogType.DELETE_DIALOG_ID, deleteDialog.sendChannelInfo!!.dialogType!!.id)
        assertEquals(dialogUuid, deleteDialog.sendChannelInfo.dialogUuid)
    }

    @Test
    fun receiveAbortMessageCancelsAndDeletesDialogWithoutRepropagatingInAllActiveStates() {
        for ((name, state) in allActiveStates(UUID.randomUUID())) {
            postedMessages.clear()
            val uid = UID(prng)
            val protocol = newProtocol(state, aliceIdentity, uid)
            val receivedMessage = makeReceivedMessage(
                protocolInstanceUid = uid,
                messageId = TrustEstablishmentWithSasProtocol.ABORT_MESSAGE_ID,
                receptionChannelInfo = ReceptionChannelInfo.createAsymmetricChannelInfo(),
                toIdentity = aliceIdentity
            )

            val concreteMessage = protocol.getConcreteProtocolMessage(receivedMessage)
            assertNotNull("$name should decode AbortMessage", concreteMessage)
            val step = protocol.getStepToExecute(concreteMessage!!)
            assertNotNull("$name should resolve ReceiveAbortStep", step)

            val endState = step!!.executeStep()

            assertTrue("$name should transition to CancelledState", endState is TrustEstablishmentWithSasProtocol.CancelledState)
            assertEquals("$name should only delete the dialog", 1, postedMessages.size)

            val deleteDialog = postedMessages[0] as ChannelDialogMessageToSend
            assertEquals(DialogType.DELETE_DIALOG_ID, deleteDialog.sendChannelInfo!!.dialogType!!.id)
        }
    }

    @Test
    fun receiveAbortMessageRejectsWrongChannel() {
        val uid = UID(prng)
        val state = TrustEstablishmentWithSasProtocol.WaitingForUserSasState(
            bobIdentity,
            """{"firstName":"Bob"}""",
            arrayOf(remoteDeviceUid1),
            Seed(prng),
            Seed(prng),
            UUID.randomUUID(),
            true
        )
        val protocol = newProtocol(state, aliceIdentity, uid)
        val receivedMessage = makeReceivedMessage(
            protocolInstanceUid = uid,
            messageId = TrustEstablishmentWithSasProtocol.ABORT_MESSAGE_ID,
            receptionChannelInfo = ReceptionChannelInfo.createLocalChannelInfo(),
            toIdentity = aliceIdentity
        )

        val concreteMessage = protocol.getConcreteProtocolMessage(receivedMessage)!!
        assertNull(
            "AbortMessage over local channel must be rejected by ProtocolStep channel check",
            protocol.getStepToExecute(concreteMessage)
        )
    }

    @Test
    fun receivePropagatedAbortCancelsAndDeletesDialogWithoutRepropagatingInAllActiveStates() {
        for ((name, state) in allActiveStates(UUID.randomUUID())) {
            postedMessages.clear()
            val uid = UID(prng)
            val protocol = newProtocol(state, aliceIdentity, uid)
            val receivedMessage = makeReceivedMessage(
                protocolInstanceUid = uid,
                messageId = TrustEstablishmentWithSasProtocol.PROPAGATE_ABORT_MESSAGE_ID,
                receptionChannelInfo = ReceptionChannelInfo.createObliviousChannelInfo(
                    otherOwnedDeviceUid,
                    aliceIdentity
                ),
                toIdentity = aliceIdentity
            )

            val concreteMessage = protocol.getConcreteProtocolMessage(receivedMessage)
            assertNotNull("$name should decode PropagateAbortMessage", concreteMessage)
            val step = protocol.getStepToExecute(concreteMessage!!)
            assertNotNull("$name should resolve ReceivePropagatedAbortStep", step)

            val endState = step!!.executeStep()

            assertTrue("$name should transition to CancelledState", endState is TrustEstablishmentWithSasProtocol.CancelledState)
            assertEquals("$name should only delete local dialog (no loop)", 1, postedMessages.size)

            val deleteDialog = postedMessages[0] as ChannelDialogMessageToSend
            assertEquals(DialogType.DELETE_DIALOG_ID, deleteDialog.sendChannelInfo!!.dialogType!!.id)
        }
    }

    @Test
    fun receivePropagatedAbortRejectsNonOwnedRemoteIdentity() {
        val uid = UID(prng)
        val state = TrustEstablishmentWithSasProtocol.WaitingForUserSasState(
            bobIdentity,
            """{"firstName":"Bob"}""",
            arrayOf(remoteDeviceUid1),
            Seed(prng),
            Seed(prng),
            UUID.randomUUID(),
            true
        )
        val protocol = newProtocol(state, aliceIdentity, uid)
        val spoofedMessage = makeReceivedMessage(
            protocolInstanceUid = uid,
            messageId = TrustEstablishmentWithSasProtocol.PROPAGATE_ABORT_MESSAGE_ID,
            receptionChannelInfo = ReceptionChannelInfo.createObliviousChannelInfo(
                remoteDeviceUid1,
                bobIdentity // NOT aliceIdentity!
            ),
            toIdentity = aliceIdentity
        )

        val concreteMessage = protocol.getConcreteProtocolMessage(spoofedMessage)!!
        assertNull(
            "PropagateAbortMessage from non-owned identity must be rejected",
            protocol.getStepToExecute(concreteMessage)
        )
    }

    // region ProtocolManager: queued abort

    private fun newProtocolManager(): ProtocolManager {
        val protocolManager = ProtocolManager(
            MetaManager(),
            null,
            tempFolder.root.absolutePath,
            PlainFileIo(),
            prng,
            objectMapper
        )
        protocolManager.setDelegate(object : CreateSessionDelegate {
            override val session: Session
                get() = Session.getSession(dbFile.absolutePath, null)
        })
        protocolManager.setDelegate(fakeChannelDelegate())
        protocolManager.setDelegate(fakeIdentityDelegate())
        return protocolManager
    }

    private fun <T> inTransaction(block: (Session, ProtocolManagerSession) -> T): T =
        Session.getSession(dbFile.absolutePath, null).use { session ->
            session.startTransaction()
            val result = block(session, newProtocolManagerSession(session))
            session.commit()
            result
        }

    // stores a protocol in WaitingForUserSasState and returns its uid
    private fun storeProtocol(): UID {
        val uid = UID(prng)
        val state = TrustEstablishmentWithSasProtocol.WaitingForUserSasState(
            bobIdentity,
            """{"firstName":"Bob"}""",
            arrayOf(remoteDeviceUid1, remoteDeviceUid2),
            Seed(prng),
            Seed(prng),
            UUID.randomUUID(),
            true
        )
        inTransaction { _, pms ->
            ProtocolInstance.createNotInDb(
                pms,
                uid,
                aliceIdentity,
                ConcreteProtocol.TRUST_ESTABLISHMENT_WITH_SAS_PROTOCOL_ID,
                state
            )!!.insert()
        }
        return uid
    }

    private fun requestAbort(protocolManager: ProtocolManager, uid: UID, reason: ConcreteProtocol.AbortReason) =
        inTransaction { session, _ ->
            protocolManager.requestProtocolAbort(
                session,
                ConcreteProtocol.TRUST_ESTABLISHMENT_WITH_SAS_PROTOCOL_ID,
                uid,
                aliceIdentity,
                reason
            )
        }

    private fun receivedMessages(uid: UID): List<ReceivedMessage> = inTransaction { _, pms ->
        ReceivedMessage.getAll(pms, uid, aliceIdentity).filterNotNull()
    }

    private fun protocolExists(uid: UID): Boolean = inTransaction { _, pms ->
        ProtocolInstance.get(pms, uid, aliceIdentity) != null
    }

    // runs the ProtocolOperation for a ReceivedMessage directly on this thread, as the coordinator would
    private fun executeMessage(protocolManager: ProtocolManager, messageUid: UID, failedAttempts: Int = 0): ProtocolOperation {
        val operation = ProtocolOperation(
            protocolManager,
            messageUid,
            ConcreteProtocol.TRUST_ESTABLISHMENT_WITH_SAS_PROTOCOL_ID,
            true,
            failedAttempts,
            prng,
            objectMapper,
            null,
            null
        )
        // the state transitions the queue would make before executing it
        operation.setPending()
        operation.updateReadiness()
        operation.execute()
        return operation
    }

    @Test
    fun requestProtocolAbortQueuesAnUrgentLocalAbortWithoutTouchingTheInstance() {
        val protocolManager = newProtocolManager()
        val uid = storeProtocol()

        requestAbort(protocolManager, uid, ConcreteProtocol.AbortReason.USER_REQUEST)

        val messages = receivedMessages(uid)
        assertEquals(1, messages.size)
        assertTrue(messages[0].isGenericAbort)
        assertTrue(messages[0].isUrgent)
        assertTrue(protocolExists(uid))
        assertTrue(postedMessages.isEmpty())
    }

    @Test
    fun userAbortIsProcessedOnTheStepThreadThenNotifiesAndDeletesTheInstance() {
        val protocolManager = newProtocolManager()
        val uid = storeProtocol()
        protocolManager.startProcessing()

        requestAbort(protocolManager, uid, ConcreteProtocol.AbortReason.USER_REQUEST)

        val deadline = System.currentTimeMillis() + 10_000
        while (protocolExists(uid) && System.currentTimeMillis() < deadline) {
            Thread.sleep(20)
        }
        assertFalse(protocolExists(uid))
        assertTrue(receivedMessages(uid).isEmpty())

        assertEquals(2, postedMessages.size)
        val remoteAbort = postedMessages[0] as ChannelProtocolMessageToSend
        assertEquals(TrustEstablishmentWithSasProtocol.ABORT_MESSAGE_ID, extractProtocolMessageId(remoteAbort))
        assertEquals(SendChannelInfo.ASYMMETRIC_CHANNEL_TYPE, remoteAbort.sendChannelInfo!!.channelType)
        assertEquals(bobIdentity, remoteAbort.sendChannelInfo.toIdentity)
        val ownedPropagate = postedMessages[1] as ChannelProtocolMessageToSend
        assertEquals(TrustEstablishmentWithSasProtocol.PROPAGATE_ABORT_MESSAGE_ID, extractProtocolMessageId(ownedPropagate))
    }

    @Test
    fun contactDeletionAbortDeletesTheInstanceWithoutNotifying() {
        val protocolManager = newProtocolManager()
        val uid = storeProtocol()
        requestAbort(protocolManager, uid, ConcreteProtocol.AbortReason.CONTACT_DELETED)

        val operation = executeMessage(protocolManager, receivedMessages(uid).single().uid)

        assertTrue(operation.isFinished)
        assertFalse(protocolExists(uid))
        assertTrue(receivedMessages(uid).isEmpty())
        assertTrue(postedMessages.isEmpty())
    }

    @Test
    fun failingOnAbortIsRetriedAndRolledBack() {
        val protocolManager = newProtocolManager()
        val uid = storeProtocol()
        requestAbort(protocolManager, uid, ConcreteProtocol.AbortReason.USER_REQUEST)
        val abortUid = receivedMessages(uid).single().uid

        failPosts = true
        for (failedAttempts in 0 until ProtocolOperation.MAX_EXECUTION_ATTEMPTS - 1) {
            val operation = executeMessage(protocolManager, abortUid, failedAttempts)
            assertTrue(operation.isCancelled)
            assertEquals(ProtocolOperation.RFC_THE_STEP_TO_EXECUTE_FAILED, operation.reasonForCancel)
            assertTrue(protocolExists(uid))
            assertEquals(1, receivedMessages(uid).size)
        }
    }

    @Test
    fun failingOnAbortOnTheLastAttemptStillDeletesTheInstance() {
        val protocolManager = newProtocolManager()
        val uid = storeProtocol()
        requestAbort(protocolManager, uid, ConcreteProtocol.AbortReason.USER_REQUEST)

        failPosts = true
        val operation = executeMessage(
            protocolManager,
            receivedMessages(uid).single().uid,
            ProtocolOperation.MAX_EXECUTION_ATTEMPTS - 1
        )

        assertTrue(operation.isFinished)
        assertFalse(protocolExists(uid))
        assertTrue(receivedMessages(uid).isEmpty())
    }

    @Test
    fun genericAbortReceivedOnANonLocalChannelIsDiscarded() {
        val protocolManager = newProtocolManager()
        val uid = storeProtocol()
        val spoofed = inTransaction { _, pms ->
            ReceivedMessage(
                pms,
                aliceIdentity,
                arrayOf(Encoded.of(ConcreteProtocol.AbortReason.USER_REQUEST.value.toLong())),
                null,
                null,
                uid,
                ConcreteProtocol.GENERIC_ABORT_MESSAGE_ID,
                ConcreteProtocol.TRUST_ESTABLISHMENT_WITH_SAS_PROTOCOL_ID,
                ReceptionChannelInfo.createObliviousChannelInfo(remoteDeviceUid1, bobIdentity),
                System.currentTimeMillis(),
                0L,
                prng
            ).also { it.insert() }
        }
        assertFalse(spoofed.isGenericAbort)
        assertFalse(spoofed.isUrgent)

        val operation = executeMessage(protocolManager, spoofed.uid)

        assertTrue(operation.isCancelled)
        assertEquals(ProtocolOperation.RFC_UNABLE_TO_RECONSTRUCT_MESSAGE, operation.reasonForCancel)
        assertTrue(protocolExists(uid))
        assertTrue(postedMessages.isEmpty())
    }

    @Test
    fun abortWithoutInstanceDeletesPendingMessagesAndCreatesNoInstance() {
        val protocolManager = newProtocolManager()
        val uid = UID(prng)
        inTransaction { _, pms ->
            ReceivedMessage(
                pms,
                aliceIdentity,
                emptyArray(),
                null,
                null,
                uid,
                TrustEstablishmentWithSasProtocol.ABORT_MESSAGE_ID,
                ConcreteProtocol.TRUST_ESTABLISHMENT_WITH_SAS_PROTOCOL_ID,
                ReceptionChannelInfo.createAsymmetricChannelInfo(),
                System.currentTimeMillis(),
                0L,
                prng
            ).insert()
        }
        requestAbort(protocolManager, uid, ConcreteProtocol.AbortReason.USER_REQUEST)
        assertEquals(2, receivedMessages(uid).size)

        val operation = executeMessage(protocolManager, receivedMessages(uid).single { it.isGenericAbort }.uid)

        assertTrue(operation.isFinished)
        assertFalse(protocolExists(uid))
        assertTrue(receivedMessages(uid).isEmpty())
        assertTrue(postedMessages.isEmpty())
    }

    @Test
    fun deleteProtocolInstanceDeletesWithoutNotifying() {
        val protocolManager = newProtocolManager()
        val uid = storeProtocol()

        inTransaction { session, _ -> protocolManager.deleteProtocolInstance(session, uid, aliceIdentity) }

        assertTrue(postedMessages.isEmpty())
        assertFalse(protocolExists(uid))
    }

    // endregion
}
