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
import io.olvid.engine.datatypes.NoAcceptableChannelException
import io.olvid.engine.datatypes.Seed
import io.olvid.engine.datatypes.Session
import io.olvid.engine.datatypes.UID
import io.olvid.engine.datatypes.containers.ChannelDialogMessageToSend
import io.olvid.engine.datatypes.containers.ChannelMessageToSend
import io.olvid.engine.datatypes.containers.ChannelProtocolMessageToSend
import io.olvid.engine.datatypes.containers.ReceptionChannelInfo
import io.olvid.engine.datatypes.containers.SendChannelInfo
import io.olvid.engine.datatypes.key.asymmetric.EncryptionEciesCurve25519KeyPair
import io.olvid.engine.datatypes.key.asymmetric.EncryptionPublicKey
import io.olvid.engine.datatypes.key.asymmetric.ServerAuthenticationECSdsaCurve25519KeyPair
import io.olvid.engine.datatypes.key.asymmetric.ServerAuthenticationPublicKey
import io.olvid.engine.encoder.Encoded
import io.olvid.engine.metamanager.ChannelDelegate
import io.olvid.engine.metamanager.IdentityDelegate
import io.olvid.engine.protocol.databases.ReceivedMessage
import io.olvid.engine.protocol.datatypes.ProtocolManagerSession
import io.olvid.engine.protocol.protocol_engine.ConcreteProtocol
import io.olvid.engine.protocol.protocol_engine.ConcreteProtocolState
import io.olvid.engine.storage.PlainFileIo
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.lang.reflect.Proxy
import java.util.UUID

class OneToOneContactInvitationProtocolAbortTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    private class TestPrngService(seed: Seed) : PRNGService, PRNG by PRNGHmacSHA256(seed) {
        override fun reseed(seed: Seed?) {
            // deterministic test PRNG
        }
    }

    companion object {
        // wire values of the protocol's (private) message ids
        private const val DIALOG_INVITATION_SENT_MESSAGE_ID = 2
        private const val ABORT_MESSAGE_ID = 7
        private const val PROPAGATE_ABORT_MESSAGE_ID = 9
    }

    private lateinit var prng: PRNGService
    private lateinit var aliceIdentity: Identity
    private lateinit var bobIdentity: Identity
    private lateinit var session: Session

    private val postedMessages = mutableListOf<ChannelMessageToSend>()
    private var otherOwnedDevices: Array<UID?> = emptyArray()
    private var bobIsContact = true
    private var noChannelWithBob = false

    @Before
    fun setUp() {
        prng = TestPrngService(Seed(ByteArray(32) { it.toByte() }))
        aliceIdentity = generateIdentity()
        bobIdentity = generateIdentity()
        otherOwnedDevices = arrayOf(UID(prng))
        session = Session.getSession(File(tempFolder.newFolder("one-to-one-abort-db"), "test.db").absolutePath, null)
    }

    @After
    fun tearDown() {
        runCatching { session.close() }
    }

    private fun generateIdentity(): Identity = Identity(
        "test.olvid.com",
        ServerAuthenticationECSdsaCurve25519KeyPair.generate(prng).publicKey as ServerAuthenticationPublicKey,
        EncryptionEciesCurve25519KeyPair.generate(prng).publicKey as EncryptionPublicKey
    )

    private fun fakeChannelDelegate(): ChannelDelegate = Proxy.newProxyInstance(
        ChannelDelegate::class.java.classLoader,
        arrayOf(ChannelDelegate::class.java)
    ) { _, method, args ->
        when (method.name) {
            "post" -> {
                val msg = args?.get(1) as? ChannelMessageToSend
                if (noChannelWithBob
                    && msg?.sendChannelInfo?.channelType == SendChannelInfo.ALL_CONFIRMED_OBLIVIOUS_CHANNELS_OR_PRE_KEY_ON_SAME_SERVER_TYPE
                ) {
                    throw NoAcceptableChannelException()
                }
                if (msg != null) {
                    postedMessages.add(msg)
                }
                UID(prng)
            }

            else -> null
        }
    } as ChannelDelegate

    private fun fakeIdentityDelegate(): IdentityDelegate = Proxy.newProxyInstance(
        IdentityDelegate::class.java.classLoader,
        arrayOf(IdentityDelegate::class.java)
    ) { _, method, _ ->
        when (method.name) {
            "getOtherDeviceUidsOfOwnedIdentity" -> otherOwnedDevices
            "isIdentityAContactOfOwnedIdentity" -> bobIsContact
            else -> null
        }
    } as IdentityDelegate

    private fun newProtocol(state: ConcreteProtocolState, ownedIdentity: Identity = aliceIdentity) =
        OneToOneContactInvitationProtocol(
            ProtocolManagerSession(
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
            ),
            UID(prng),
            state.id,
            state.encode(),
            ownedIdentity,
            prng,
            ObjectMapper()
        )

    private fun invitationSentState() =
        OneToOneContactInvitationProtocol.InvitationSentState(bobIdentity, UUID.randomUUID())

    private fun protocolMessageId(msg: ChannelMessageToSend): Int =
        (msg as ChannelProtocolMessageToSend).encodedElements!!.decodeList()[2].decodeLong().toInt()

    private fun assertAbortSentToBob(msg: ChannelMessageToSend) {
        assertEquals(ABORT_MESSAGE_ID, protocolMessageId(msg))
        assertEquals(
            SendChannelInfo.ALL_CONFIRMED_OBLIVIOUS_CHANNELS_OR_PRE_KEY_ON_SAME_SERVER_TYPE,
            msg.sendChannelInfo!!.channelType
        )
        assertEquals(listOf(bobIdentity), msg.sendChannelInfo!!.toIdentities!!.toList())
    }

    private fun assertAbortPropagated(msg: ChannelMessageToSend) {
        assertEquals(PROPAGATE_ABORT_MESSAGE_ID, protocolMessageId(msg))
        assertEquals(
            SendChannelInfo.ALL_OWNED_CONFIRMED_OBLIVIOUS_CHANNELS_OR_PRE_KEY_TYPE,
            msg.sendChannelInfo!!.channelType
        )
    }

    @Test
    fun userAbortOfInvitationSentNotifiesBobAndOtherOwnedDevices() {
        newProtocol(invitationSentState()).onAbort(ConcreteProtocol.AbortReason.USER_REQUEST)

        assertEquals(2, postedMessages.size)
        assertAbortSentToBob(postedMessages[0])
        assertAbortPropagated(postedMessages[1])
    }

    @Test
    fun userAbortDoesNotNotifyBobIfNoLongerAContact() {
        bobIsContact = false

        newProtocol(invitationSentState()).onAbort(ConcreteProtocol.AbortReason.USER_REQUEST)

        assertEquals(1, postedMessages.size)
        assertAbortPropagated(postedMessages[0])
    }

    @Test
    fun userAbortWithoutChannelWithBobStillPropagatesAndDoesNotThrow() {
        noChannelWithBob = true

        newProtocol(invitationSentState()).onAbort(ConcreteProtocol.AbortReason.USER_REQUEST)

        assertEquals(1, postedMessages.size)
        assertAbortPropagated(postedMessages[0])
    }

    @Test
    fun userAbortSkipsPropagationWithoutOtherOwnedDevices() {
        otherOwnedDevices = emptyArray()

        newProtocol(invitationSentState()).onAbort(ConcreteProtocol.AbortReason.USER_REQUEST)

        assertEquals(1, postedMessages.size)
        assertAbortSentToBob(postedMessages[0])
    }

    @Test
    fun otherAbortReasonsPostNothing() {
        newProtocol(invitationSentState()).onAbort(ConcreteProtocol.AbortReason.CONTACT_DELETED)

        assertTrue(postedMessages.isEmpty())
    }

    @Test
    fun bobAbortingAReceivedInvitationPostsNothing() {
        val state = OneToOneContactInvitationProtocol.InvitationReceivedState(aliceIdentity, UUID.randomUUID())

        newProtocol(state, bobIdentity).onAbort(ConcreteProtocol.AbortReason.USER_REQUEST)

        assertTrue(postedMessages.isEmpty())
    }

    @Test
    fun abortDialogResponseStillNotifiesAndDeletesTheDialog() {
        val dialogUuid = UUID.randomUUID()
        val protocol = newProtocol(OneToOneContactInvitationProtocol.InvitationSentState(bobIdentity, dialogUuid))
        val receivedMessage = ReceivedMessage(
            null,
            aliceIdentity,
            emptyArray(),
            dialogUuid,
            Encoded.of(true),
            protocol.protocolInstanceUid!!,
            DIALOG_INVITATION_SENT_MESSAGE_ID,
            ConcreteProtocol.ONE_TO_ONE_CONTACT_INVITATION_PROTOCOL_ID,
            ReceptionChannelInfo.createLocalChannelInfo(),
            System.currentTimeMillis(),
            0L,
            prng
        )
        val step = protocol.getStepToExecute(protocol.getConcreteProtocolMessage(receivedMessage)!!)
        assertNotNull(step)

        val endState = step!!.executeStep()

        assertTrue(endState is OneToOneContactInvitationProtocol.FinishedState)
        assertEquals(3, postedMessages.size)
        assertAbortSentToBob(postedMessages[0])
        assertAbortPropagated(postedMessages[1])
        val deleteDialog = postedMessages[2] as ChannelDialogMessageToSend
        assertEquals(dialogUuid, deleteDialog.sendChannelInfo!!.dialogUuid)
    }
}
