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
import io.olvid.engine.datatypes.DictionaryKey
import io.olvid.engine.datatypes.Identity
import io.olvid.engine.datatypes.PreKeyBlobOnServer
import io.olvid.engine.datatypes.Seed
import io.olvid.engine.datatypes.Session
import io.olvid.engine.datatypes.UID
import io.olvid.engine.datatypes.containers.ReceptionChannelInfo
import io.olvid.engine.datatypes.key.asymmetric.EncryptionEciesCurve25519KeyPair
import io.olvid.engine.datatypes.key.asymmetric.EncryptionPublicKey
import io.olvid.engine.datatypes.key.asymmetric.ServerAuthenticationECSdsaCurve25519KeyPair
import io.olvid.engine.datatypes.key.asymmetric.ServerAuthenticationPublicKey
import io.olvid.engine.encoder.Encoded
import io.olvid.engine.metamanager.ChannelDelegate
import io.olvid.engine.metamanager.IdentityDelegate
import io.olvid.engine.protocol.databases.ReceivedMessage
import io.olvid.engine.protocol.datatypes.ChildToParentProtocolMessageInputs
import io.olvid.engine.protocol.datatypes.ProtocolManagerSession
import io.olvid.engine.protocol.protocol_engine.ConcreteProtocol
import io.olvid.engine.protocol.protocol_engine.ConcreteProtocolState
import io.olvid.engine.storage.PlainFileIo
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.lang.reflect.Proxy

class KeycloakContactAdditionProtocolAddContactStepTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    private class TestPrngService(seed: Seed) : PRNGService, PRNG by PRNGHmacSHA256(seed) {
        override fun reseed(seed: Seed?) {
            // deterministic test PRNG
        }
    }

    private data class RecentlyOnlineCall(val ownedIdentity: Identity?, val contactIdentity: Identity?, val recentlyOnline: Boolean)
    private data class AddedDevice(val deviceUid: UID?, val preKeyBlob: PreKeyBlobOnServer?)

    private lateinit var prng: PRNGService
    private lateinit var aliceIdentity: Identity
    private lateinit var bobIdentity: Identity
    private lateinit var session: Session

    private val recentlyOnlineCalls = mutableListOf<RecentlyOnlineCall>()
    private val addedDevices = mutableListOf<AddedDevice>()
    private var bobIsContact = false

    @Before
    fun setUp() {
        prng = TestPrngService(Seed(ByteArray(32) { it.toByte() }))
        aliceIdentity = generateIdentity()
        bobIdentity = generateIdentity()
        session = Session.getSession(File(tempFolder.newFolder("keycloak-addition-db"), "test.db").absolutePath, null)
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
    ) { _, _, _ -> null } as ChannelDelegate

    private fun fakeIdentityDelegate(): IdentityDelegate = Proxy.newProxyInstance(
        IdentityDelegate::class.java.classLoader,
        arrayOf(IdentityDelegate::class.java)
    ) { _, method, args ->
        when (method.name) {
            "isIdentityAContactOfOwnedIdentity" -> bobIsContact
            "getOtherDeviceUidsOfOwnedIdentity" -> emptyArray<UID?>()
            "getDeviceUidsOfOwnedIdentity" -> arrayOf<UID?>(UID(prng))
            "addDeviceForContactIdentity" -> {
                addedDevices.add(AddedDevice(args!![3] as UID?, args[4] as PreKeyBlobOnServer?))
                false
            }

            "setContactRecentlyOnline" -> {
                recentlyOnlineCalls.add(RecentlyOnlineCall(args!![1] as Identity?, args[2] as Identity?, args[3] as Boolean))
                null
            }

            else -> null
        }
    } as IdentityDelegate

    private fun newProtocol(state: KeycloakContactAdditionProtocol.WaitingForDeviceDiscoveryState) =
        KeycloakContactAdditionProtocol(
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
            aliceIdentity,
            prng,
            ObjectMapper()
        )

    private fun runAddContactStep(
        recentlyOnline: Boolean,
        devicesAndPreKeys: Array<HashMap<DictionaryKey, Encoded>> = emptyArray()
    ): ConcreteProtocolState {
        val state = KeycloakContactAdditionProtocol.WaitingForDeviceDiscoveryState(bobIdentity, "{}", "https://keycloak.test", "signed.details.jwt")
        val protocol = newProtocol(state)
        // a server timestamp marks a successful discovery, so the step does not abort even with no device
        val discoveryResult = DeviceDiscoveryChildProtocol.DeviceUidsReceivedState(bobIdentity, recentlyOnline, 1L, devicesAndPreKeys)
        val message = KeycloakContactAdditionProtocol.DeviceDiscoveryDoneMessage(
            ReceivedMessage(
                protocolManagerSession = null,
                toIdentity = aliceIdentity,
                inputs = ChildToParentProtocolMessageInputs(UID(prng), discoveryResult).toEncodedInputs(),
                userDialogUuid = null,
                encodedResponse = null,
                protocolInstanceUid = protocol.protocolInstanceUid!!,
                protocolMessageId = KeycloakContactAdditionProtocol.DEVICE_DISCOVERY_DONE_MESSAGE_ID,
                protocolId = ConcreteProtocol.KEYCLOAK_CONTACT_ADDITION_PROTOCOL_ID,
                receptionChannelInfo = ReceptionChannelInfo.createLocalChannelInfo(),
                serverTimestamp = 0L,
                userDialogVersion = 0L,
                prng = prng
            )
        )
        return KeycloakContactAdditionProtocol.AddContactAndSendRequestStep(state, message, protocol).executeStep()
    }

    @Test
    fun newContactGetsTheServerRecentlyOnlineStatus() {
        runAddContactStep(recentlyOnline = false)

        assertEquals(listOf(RecentlyOnlineCall(aliceIdentity, bobIdentity, false)), recentlyOnlineCalls)
    }

    @Test
    fun existingContactGetsTheServerRecentlyOnlineStatus() {
        bobIsContact = true
        runAddContactStep(recentlyOnline = true)

        assertEquals(listOf(RecentlyOnlineCall(aliceIdentity, bobIdentity, true)), recentlyOnlineCalls)
    }

    @Test
    fun newContactDeviceWithoutPreKeyIsAddedWithoutPreKey() {
        val deviceUid = UID(prng)
        val endState = runAddContactStep(
            recentlyOnline = true,
            devicesAndPreKeys = arrayOf(hashMapOf(DictionaryKey("uid") to Encoded.of(deviceUid)))
        )

        assertEquals(listOf(AddedDevice(deviceUid, null)), addedDevices)
        assertTrue(endState is KeycloakContactAdditionProtocol.WaitingForConfirmationState)
    }
}
