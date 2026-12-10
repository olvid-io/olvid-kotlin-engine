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

package io.olvid.engine.crypto

import io.olvid.engine.datatypes.DictionaryKey
import io.olvid.engine.datatypes.EncryptedBytes
import io.olvid.engine.datatypes.key.asymmetric.EncryptionEciesCurve25519PrivateKey
import io.olvid.engine.datatypes.key.asymmetric.EncryptionEciesMDCPrivateKey
import io.olvid.engine.datatypes.key.asymmetric.EncryptionPrivateKey
import io.olvid.engine.datatypes.key.asymmetric.EncryptionPublicKey
import io.olvid.engine.datatypes.key.symmetric.AuthEncKey
import io.olvid.engine.encoder.Encoded
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.math.BigInteger

class ResumeWebclientSessionMessageUnitTest {
    companion object {
        private val CURVE25519_PRIVATE_KEY = "00000000000000000000000000000000000000000330f7f01403f94edb1812b1"
        private val CURVE25519_COMPACT_PUBLIC_KEY = "0114ce53bfc3028f8735da5138c8f00e0ddbc5b05a5a23cb39d13ac799d5b3a60a"
        private val CURVE25519_WRAPPED_KEY = "55b28c1047465137a909c3964b857c750ddf2e13addfb2d5bd2e43c262499a23dc30f27bab64406c190844c3c66c9aa7776f2a22b780a90b2bec17ea93b358d998b1804de81573aea75deffc623a45b9116e562463fa8cffa30e4e345474b2d63c1e7efa6268b41bc8615485cb75dc3dd78d96409e2da9284f3d78904bd7d5a85e1256e86dc879b8826422aa6eedcc9bc4e2959ac8057cbaa15f401ef88a53cbdfac59ab896695680fb7f6656bfb01170a8654cc9b91e4af49"
        private val CURVE25519_ENCRYPTED_CONTENT = "b57a2cf61c3df630d8a494256a23bc6929a998da645792e67c9d161e783939da76f809e0fe566772850b91e875f440e1cc9672a763dbe51381179850580f803f76846980c1aecaeb8d422e8ae2af4c823f6b6b97a5f9ea0f04be65e1845ccddcadaf8d2ca5bf8547ba6622dc9ba7ff30931fb356d2ab8e9d60ce9175966796c40fc6baaa6956d894e9f9b96671818802df84db30bf30e985536ed69b748b4350be14caa82d92f3793d44bc717b64654e085ae4e2594244e69f8774eef661b9d0a5c3022d108016ad5b90e01d2ddf97970ba2b88afa4299db870dd807b24e575db4ef9f54a83ed8f462a84d258524095793e6edced9414d7ac8a31f651e3d7920464ed84d330967810bde8aac688a9ad27d7965d01c4ed0d930e7e525cd7afa6580a4d37c3f6c4014d69b5450c41b1781af76900bdc7ce820754a6041ea17b5dac80857bc8dc2643c7d13c08fcb7354c9b59f5d541056b49add3af46805638698f667156e92994fe5b41b2b452e8417ec2ce0a5b56e181987b8903420ce2cd8e8312efc585d7b182ade0541b57c03f747cc81082cac3dd3ad51cce84cf6d8e409659231e1f2871f97db63783f3d14cef82b7d6817310cb7f83bdbbe5a3011a48d2eac66d2a9aff7d0934e714458a6860c0fa971b62ba4e175127c97405722a7f0cee2318ae843a558becfc3481420f86538464f792e2cb38fb6c6e7a637a02967bc0b573e99a87c22031c31478d592a4edf27b5c693fa7b21606ef4a628961015cbe9e36bbd8f6665"
        private val MDC_PRIVATE_KEY = "000000000000000000000000000000000000000000661efdf2e3b19f7c045f15"
        private val MDC_COMPACT_PUBLIC_KEY = "0036b187e25431b6045430dca74ea076d2297077d7c4b49e0e32b07ca86335613d"
        private val MDC_WRAPPED_KEY = "b132305ad612437a1e1a1809aecabe78d9b3dd06d5cfebe3ed6d28607fe5964657841489162e415285d9cf63825387215fff889f1e787cbd4851dbc628d56e234d528a254a2727bceb0cd0d61aa71e55e09d103a9ef943a7b9ce4f86ecc0e29239ba179bea534b920fc875cb064208a1712397ae619a8d139dbd90f237c917e5bd64aaaef7f6657513e8785dbc48ebb5deafe5a20fc24b8b36fcc153454770049f3f05dc7e7c90a1a0490b35f778b37786fb0658a737e5129b"
        private val MDC_ENCRYPTED_CONTENT = "f4c58d2b66bb6ee17be7a8ad23af68c61b90d48a68add5fab82b2a685cdd0a459c92f5bf3470393b196f20f40afcdab124094ac792a9dff8176b3c478c2b1323321993ca582bef569897c62e27e2124493c42ea3c1f393722f2591258b9341881fbfd201b44bdfefc8054ba5279307d6d5129bedfdf0bb85ab039d9be7df262fdfddeacee60a549415456d5e20ad50e1a383c882708e8bb42d9aff7bb8ac098556a8d08edc648a65e2090579a61cd0d334de8995b0403925acbb4435a10ff051756b52290f42a028a09302570c332164442643d93231b1533e37fa5f8586256e22be0f6311bf4088c313fb4876a04288a58c1247515b6e457c269742e9835515928753176240f218868fd3769634606d1a7c833cc9f2fe53714e555e5a250d80eafa48917a6fe80d644a5bbc708db77c778b5b8d0c09d97eed8206249984b5b76cf5f5217b5f51cd02e853d91449fe751294d45ec72fdb56d795f0d067390cd2e7cb1ce52d32b4ba19eeaf3f30dc5311589f9e582d43dd99bb6424547a6d01e47c1d16533d8658b3e43fa5e1e3ee0a27f140f56bda3c1cd8ba4aef351cabd9e60bc5502f241d305df3fb8df3894077a295a53ac4cb875834485f809f31476da52e849ac7e2798f554677baa56ac7a89afc604a1d3d28a3c6e7da7baa0204406fcc09873cff418a7ff867251107c4a6a9a48f0b380e6a228187108f98c895e5b4f37bfb07e0424f17f0a0cd5de32cc6aef0541340e9d5e296f46f01b08d3deb61f17adc18a155cb94"

        private fun fromHex(hex: String): ByteArray {
            return ByteArray(hex.length / 2) { hex.substring(2 * it, 2 * it + 2).toInt(16).toByte() }
        }

        private fun privateKeyEntries(hexSecret: String): HashMap<DictionaryKey, Encoded> {
            return hashMapOf(DictionaryKey("n") to Encoded.of(BigInteger(hexSecret, 16), 32))
        }
    }

    private fun openWebMessage(privateKey: EncryptionPrivateKey, compactPublicKey: String, wrappedKey: String, encryptedContent: String) {
        val publicKey = EncryptionPublicKey.of(fromHex(compactPublicKey))
        val unwrappedKey = Suite.getPublicKeyEncryption(publicKey)!!.decrypt(privateKey, EncryptedBytes(fromHex(wrappedKey)))!!
        val messageKey = Encoded(unwrappedKey).decodeSymmetricKey() as AuthEncKey

        val authEnc = Suite.getAuthEnc(messageKey)!!
        val decryptedContent = Encoded(authEnc.decrypt(messageKey, EncryptedBytes(fromHex(encryptedContent)))!!)
        assertTrue(authEnc.verifyMessageKey(messageKey, decryptedContent.bytes))

        val elements = decryptedContent.decodeListWithPadding()
        assertEquals(2, elements.size)
        assertEquals(0L, elements[0].decodeLong())

        val protocolMessage = elements[1].decodeList()
        assertEquals(4, protocolMessage.size)
        assertEquals(1001L, protocolMessage[0].decodeLong())
        assertArrayEquals(ByteArray(32) { 5 }, protocolMessage[1].decodeBytes())
        assertEquals(3L, protocolMessage[2].decodeLong())
        val inputs = protocolMessage[3].decodeList()
        assertEquals(2, inputs.size)
        assertEquals("secret", inputs[0].decodeString())
        assertEquals("nouvel-identifiant", inputs[1].decodeString())
    }

    @Test
    fun test_curve25519() {
        openWebMessage(
            EncryptionEciesCurve25519PrivateKey(privateKeyEntries(CURVE25519_PRIVATE_KEY)),
            CURVE25519_COMPACT_PUBLIC_KEY, CURVE25519_WRAPPED_KEY, CURVE25519_ENCRYPTED_CONTENT
        )
    }

    @Test
    fun test_mdc() {
        openWebMessage(
            EncryptionEciesMDCPrivateKey(privateKeyEntries(MDC_PRIVATE_KEY)),
            MDC_COMPACT_PUBLIC_KEY, MDC_WRAPPED_KEY, MDC_ENCRYPTED_CONTENT
        )
    }
}