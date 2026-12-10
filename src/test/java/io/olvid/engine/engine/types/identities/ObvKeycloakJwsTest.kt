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

import org.jose4j.jwk.EcJwkGenerator
import org.jose4j.jwk.EllipticCurveJsonWebKey
import org.jose4j.jws.AlgorithmIdentifiers
import org.jose4j.jws.JsonWebSignature
import org.jose4j.jwt.consumer.InvalidJwtException
import org.jose4j.keys.EllipticCurves
import org.jose4j.jwk.JsonWebKeySet
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class ObvKeycloakJwsTest {
    private val signingKey: EllipticCurveJsonWebKey =
        EcJwkGenerator.generateJwk(EllipticCurves.P256).apply { keyId = "realm-key" }
    // same kid, so the resolver picks the trusted key and the signature check itself fails
    private val otherKey: EllipticCurveJsonWebKey =
        EcJwkGenerator.generateJwk(EllipticCurves.P256).apply { keyId = "realm-key" }

    private fun sign(typ: String?, key: EllipticCurveJsonWebKey = signingKey): String =
        JsonWebSignature().apply {
            payload = """{"groupUid":"abc","timestamp":1764720000000}"""
            this.key = key.privateKey
            keyIdHeaderValue = key.keyId
            algorithmHeaderValue = AlgorithmIdentifiers.ECDSA_USING_P256_CURVE_AND_SHA256
            typ?.let { setHeader("typ", it) }
        }.compactSerialization

    private fun verify(signature: String, expectedType: String): String =
        ObvKeycloakJws.verifyingConsumer(listOf(signingKey), expectedType)
            .processToClaims(signature)
            .getStringClaimValue("groupUid")

    @Test
    fun acceptsTheExpectedType() {
        assertEquals(
            "abc",
            verify(sign(ObvKeycloakJws.TYPE_GROUP_KICK), ObvKeycloakJws.TYPE_GROUP_KICK)
        )
    }

    @Test
    fun acceptsSignaturesWithoutTypeFromOlderPlugins() {
        assertEquals("abc", verify(sign(null), ObvKeycloakJws.TYPE_GROUP_KICK))
    }

    @Test
    fun rejectsAnObjectSignedForAnotherPurpose() {
        val groupDeletion = sign(ObvKeycloakJws.TYPE_GROUP_DELETION)
        assertThrows(InvalidJwtException::class.java) {
            verify(groupDeletion, ObvKeycloakJws.TYPE_GROUP_KICK)
        }
    }

    @Test
    fun rejectsAnUnknownType() {
        assertThrows(InvalidJwtException::class.java) {
            verify(sign("JWT"), ObvKeycloakJws.TYPE_USER_DETAILS)
        }
    }

    @Test
    fun stillRejectsAWrongSignature() {
        assertThrows(InvalidJwtException::class.java) {
            verify(sign(ObvKeycloakJws.TYPE_REVOCATION, otherKey), ObvKeycloakJws.TYPE_REVOCATION)
        }
    }

    @Test
    fun aPinnedSignatureKeyIsTheOnlyOneTrusted() {
        val jwks = JsonWebKeySet(signingKey, otherKey)
        assertEquals(listOf(otherKey), ObvKeycloakJws.verificationKeys(jwks, otherKey))
        assertEquals(listOf(signingKey, otherKey), ObvKeycloakJws.verificationKeys(jwks, null))
    }
}
