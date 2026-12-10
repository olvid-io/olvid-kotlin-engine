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

package io.olvid.engine.engine.types.sync

import com.fasterxml.jackson.databind.JsonNode
import com.fasterxml.jackson.databind.ObjectMapper
import io.olvid.engine.encoder.Encoded
import io.olvid.engine.engine.types.sync.ObvSyncAtom.DiscussionIdentifier
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Base64

/**
 * Sync atom 27 against the threads spec's test vectors: TestVectorsThreads.json is a copy of
 * Olvid/specs threads/vectors.json @ 0a95605.
 */
class ThreadFollowVectorsTest {
    private val vectors: JsonNode =
        ObjectMapper().readTree(javaClass.classLoader.getResource("TestVectorsThreads.json"))

    private fun hex(s: String) = ByteArray(s.length / 2) { s.substring(it * 2, it * 2 + 2).toInt(16).toByte() }

    private fun tid(name: String): ByteArray =
        Base64.getDecoder().decode(vectors["encode"].first { it["name"].asText() == name }["base64"].asText())

    private fun discussion(node: JsonNode) = DiscussionIdentifier(node["type"].asInt(), hex(node["bytes"].asText()))

    @Test
    fun encodeCasesGiveTheExactBytes() {
        val cases = vectors["syncAtom27"]["encode"]
        assertTrue(cases.size() > 0)
        for (case in cases) {
            val input = case["input"]
            val atom = ObvSyncAtom.createThreadFollowChange(
                discussion(input["discussion"]),
                tid(input["tid"].asText()),
                input["followed"].asBoolean(),
            )
            assertArrayEquals(case["name"].asText(), hex(case["bytes"].asText()), atom.encode()!!.bytes)
        }
    }

    @Test
    fun decodeCasesGiveTheExpectedAtom() {
        val cases = vectors["syncAtom27"]["encode"].map { it["bytes"] to it["input"] } +
                vectors["syncAtom27"]["decode"].map { it["bytes"] to it["expect"] }
        for ((bytes, expect) in cases) {
            val atom = ObvSyncAtom.of(Encoded(hex(bytes.asText())))
            assertEquals(ObvSyncAtom.TYPE_THREAD_FOLLOW_CHANGE, atom.syncType)
            val discussion = atom.discussionIdentifiers!!.single()
            assertEquals(expect["discussion"]["type"].asInt(), discussion.type)
            assertArrayEquals(hex(expect["discussion"]["bytes"].asText()), discussion.bytesDiscussionIdentifier)
            assertArrayEquals(tid(expect["tid"].asText()), atom.bytesThreadIdentifier)
            assertEquals(expect["followed"].asBoolean(), atom.threadFollow!!.followed)
        }
    }

    @Test
    fun rejectCasesFailToDecode() {
        val cases = vectors["syncAtom27"]["decode_reject"]
        assertTrue(cases.size() > 0)
        for (case in cases) {
            assertTrue(case["name"].asText(), runCatching { ObvSyncAtom.of(Encoded(hex(case["bytes"].asText()))) }.isFailure)
        }
    }
}
