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
package io.olvid.engine.engine.types.identities

import org.jose4j.jwk.JsonWebKey
import org.jose4j.jwk.JsonWebKeySet
import org.jose4j.jwt.consumer.JwtConsumer
import org.jose4j.jwt.consumer.JwtConsumerBuilder
import org.jose4j.keys.resolvers.JwksVerificationKeyResolver

// Values of the "typ" header the Keycloak plugin (4.8.1+) puts in each kind of signed object
object ObvKeycloakJws {
    const val TYPE_USER_DETAILS = "olvid-user-details"
    const val TYPE_TRANSFER_PROOF = "olvid-transfer-proof"
    const val TYPE_REVOCATION = "olvid-revocation"
    const val TYPE_GROUP_BLOB = "olvid-group-blob"
    const val TYPE_GROUP_DELETION = "olvid-group-deletion"
    const val TYPE_GROUP_KICK = "olvid-group-kick"

    // once a signature key is pinned, it is the only one trusted
    @JvmStatic
    fun verificationKeys(jwks: JsonWebKeySet, signatureKey: JsonWebKey?): List<JsonWebKey> =
        signatureKey?.let { listOf(it) } ?: jwks.jsonWebKeys

    // the typ is optional: older plugins do not set it
    @JvmStatic
    fun verifyingConsumer(verificationKeys: List<JsonWebKey>, expectedType: String): JwtConsumer =
        JwtConsumerBuilder()
            .setExpectedAudience(false)
            .setVerificationKeyResolver(JwksVerificationKeyResolver(verificationKeys))
            .setExpectedType(false, expectedType)
            .build()
}
