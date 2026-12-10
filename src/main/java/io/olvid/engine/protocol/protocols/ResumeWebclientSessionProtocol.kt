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
import io.olvid.engine.crypto.PRNGService
import io.olvid.engine.datatypes.Identity
import io.olvid.engine.datatypes.UID
import io.olvid.engine.datatypes.containers.ReceptionChannelInfo
import io.olvid.engine.datatypes.notifications.ProtocolNotifications
import io.olvid.engine.encoder.Encoded
import io.olvid.engine.protocol.databases.ReceivedMessage
import io.olvid.engine.protocol.datatypes.CoreProtocolMessage
import io.olvid.engine.protocol.datatypes.ProtocolManagerSession
import io.olvid.engine.protocol.protocol_engine.ConcreteProtocol
import io.olvid.engine.protocol.protocol_engine.ConcreteProtocolMessage
import io.olvid.engine.protocol.protocol_engine.ConcreteProtocolState
import io.olvid.engine.protocol.protocol_engine.InitialProtocolState
import io.olvid.engine.protocol.protocol_engine.ProtocolStep

class ResumeWebclientSessionProtocol(
    protocolManagerSession: ProtocolManagerSession?,
    protocolInstanceUid: UID?,
    currentStateId: Int,
    encodedCurrentState: Encoded?,
    ownedIdentity: Identity?,
    prng: PRNGService,
    jsonObjectMapper: ObjectMapper
) : ConcreteProtocol(
    protocolManagerSession,
    protocolInstanceUid,
    currentStateId,
    encodedCurrentState,
    ownedIdentity,
    prng,
    jsonObjectMapper
) {
    override val protocolId: Int = ConcreteProtocol.RESUME_WEBCLIENT_SESSION_PROTOCOL_ID

    override val finalStateIds: IntArray = intArrayOf(FINISHED_STATE_ID)

    override fun getStateClass(stateId: Int): Class<*>? {
        when (stateId) {
            ConcreteProtocol.INITIAL_STATE_ID -> return InitialProtocolState::class.java
            FINISHED_STATE_ID -> return FinishedState::class.java
            else -> return null
        }
    }

    class FinishedState : ConcreteProtocolState {
        @Suppress("unused")
        constructor(encodedState: Encoded) : super(FINISHED_STATE_ID) {
            val list: Array<Encoded> = encodedState.decodeList()
            if (list.isNotEmpty()) {
                throw Exception()
            }
        }

        constructor() : super(FINISHED_STATE_ID)

        override fun encode(): Encoded {
            return Encoded.of(arrayOf<Encoded>())
        }
    }

    override fun getMessageClass(protocolMessageId: Int): Class<*>? {
        when (protocolMessageId) {
            RESUME_WEBCLIENT_SESSION_MESSAGE_ID -> return ResumeWebclientSessionMessage::class.java
            else -> return null
        }
    }

    class ResumeWebclientSessionMessage : ConcreteProtocolMessage {
        @JvmField val sessionIdentifier: ByteArray
        @JvmField val newConnectionIdentifier: String
        @JvmField val awsSessionCookieName: String
        @JvmField val awsSessionCookie: ByteArray
        @JvmField val confirmationNumber: Long

        @Suppress("unused")
        constructor(receivedMessage: ReceivedMessage?) : super(CoreProtocolMessage(receivedMessage!!)) {
            if (receivedMessage.inputs.size != 5) {
                throw Exception()
            }
            sessionIdentifier = receivedMessage.inputs[0].decodeBytes()
            newConnectionIdentifier = receivedMessage.inputs[1].decodeString()
            awsSessionCookieName = receivedMessage.inputs[2].decodeString()
            awsSessionCookie = receivedMessage.inputs[3].decodeBytes()
            confirmationNumber = receivedMessage.inputs[4].decodeLong()
        }

        override val protocolMessageId: Int = RESUME_WEBCLIENT_SESSION_MESSAGE_ID

        override val inputs: Array<Encoded>
            get() = arrayOf<Encoded>(
                Encoded.of(sessionIdentifier),
                Encoded.of(newConnectionIdentifier),
                Encoded.of(awsSessionCookieName),
                Encoded.of(awsSessionCookie),
                Encoded.of(confirmationNumber)
            )
    }

    override fun getPossibleStepClasses(stateId: Int): Array<Class<*>> {
        when (stateId) {
            ConcreteProtocol.INITIAL_STATE_ID -> return arrayOf(NotifyAppStep::class.java)
            else -> return arrayOf()
        }
    }

    class NotifyAppStep(
        @Suppress("unused") internal val startState: InitialProtocolState?,
        internal val receivedMessage: ResumeWebclientSessionMessage,
        protocol: ResumeWebclientSessionProtocol?
    ) : ProtocolStep(
        ReceptionChannelInfo.createAsymmetricChannelInfo(),
        receivedMessage, protocol!!
    ) {
        @Throws(Exception::class)
        override fun executeStep(): ConcreteProtocolState {
            val protocolManagerSession = protocolManagerSession!!

            protocolManagerSession.session.addSessionCommitListener {
                val userInfo = HashMap<String, Any>()
                userInfo[ProtocolNotifications.NOTIFICATION_RESUME_WEBCLIENT_SESSION_OWNED_IDENTITY_KEY] = ownedIdentity
                userInfo[ProtocolNotifications.NOTIFICATION_RESUME_WEBCLIENT_SESSION_SESSION_IDENTIFIER_KEY] = receivedMessage.sessionIdentifier
                userInfo[ProtocolNotifications.NOTIFICATION_RESUME_WEBCLIENT_SESSION_NEW_CONNECTION_IDENTIFIER_KEY] = receivedMessage.newConnectionIdentifier
                userInfo[ProtocolNotifications.NOTIFICATION_RESUME_WEBCLIENT_SESSION_AWS_SESSION_COOKIE_NAME_KEY] = receivedMessage.awsSessionCookieName
                userInfo[ProtocolNotifications.NOTIFICATION_RESUME_WEBCLIENT_SESSION_AWS_SESSION_COOKIE_KEY] = receivedMessage.awsSessionCookie
                userInfo[ProtocolNotifications.NOTIFICATION_RESUME_WEBCLIENT_SESSION_CONFIRMATION_NUMBER_KEY] = receivedMessage.confirmationNumber
                protocolManagerSession.notificationPostingDelegate?.postNotification(
                    ProtocolNotifications.NOTIFICATION_RESUME_WEBCLIENT_SESSION,
                    userInfo
                )
            }

            return FinishedState()
        }
    }

    companion object {
        const val FINISHED_STATE_ID: Int = 1

        const val RESUME_WEBCLIENT_SESSION_MESSAGE_ID: Int = 1
    }
}
