package com.wasl.secure

import android.content.Context
import android.telephony.SmsManager
import android.util.Base64
import androidx.room.Room
import androidx.sqlite.db.SupportSQLiteDatabase
import androidx.sqlite.db.SupportSQLiteOpenHelper
import androidx.sqlite.db.framework.FrameworkSQLiteOpenHelperFactory
import com.wasl.secure.core.crypto.Curve25519Engine
import com.wasl.secure.core.crypto.DirectionalKeyDerivation
import com.wasl.secure.core.crypto.IdentityManager
import com.wasl.secure.core.crypto.KeystoreManager
import com.wasl.secure.core.protocol.ChatMessageCodec
import com.wasl.secure.core.protocol.ChatMessagePacket
import com.wasl.secure.core.protocol.HandshakeManager
import com.wasl.secure.core.protocol.HandshakePacket
import com.wasl.secure.core.protocol.HandshakePacketCodec
import com.wasl.secure.core.protocol.HandshakeStateMachine
import com.wasl.secure.data.local.WaslDatabase
import com.wasl.secure.data.local.dao.AtomicTransactionAbortedException
import com.wasl.secure.data.local.dao.SharedPacketConvIdCollisionException
import com.wasl.secure.data.local.dao.WinningInitAdoptionData
import com.wasl.secure.data.local.entity.ConversationEntity
import com.wasl.secure.data.local.entity.HandshakeEntity
import com.wasl.secure.data.local.entity.MessageChunkEntity
import com.wasl.secure.data.local.entity.MessageEntity
import com.wasl.secure.data.local.entity.OutboundAttemptEntity
import com.wasl.secure.telephony.HandshakeSessionCoordinator
import com.wasl.secure.telephony.MessageChunkManager
import com.wasl.secure.telephony.SimCardManager
import com.wasl.secure.telephony.WaslSmsSender
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows
import org.robolectric.annotation.Config
import java.io.File

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34], manifest = Config.NONE)
class Phase9AckAndManualHandshakeTest {

    private lateinit var context: Context
    private lateinit var db: WaslDatabase
    private lateinit var aliceIdentity: IdentityManager
    private lateinit var bobIdentity: IdentityManager
    private lateinit var aliceHandshake: HandshakeManager
    private lateinit var bobHandshake: HandshakeManager

    @Before
    fun setUp() {
        context = RuntimeEnvironment.getApplication()
        db = Room.inMemoryDatabaseBuilder(context, WaslDatabase::class.java)
            .allowMainThreadQueries()
            .build()

        val aliceCtx = TestMockContext()
        val bobCtx = TestMockContext()
        val ks = KeystoreManager(keyStoreType = "TEST_JVM_FALLBACK")
        aliceIdentity = IdentityManager(aliceCtx, ks)
        bobIdentity = IdentityManager(bobCtx, ks)
        aliceHandshake = HandshakeManager(aliceIdentity)
        bobHandshake = HandshakeManager(bobIdentity)
    }

    @After
    fun tearDown() {
        db.close()
    }

    private fun b64(bytes: ByteArray): String = Base64.encodeToString(bytes, Base64.NO_WRAP)

    private fun seedReadyS1Conversation(
        convId: String,
        phone: String,
        reqId: String,
        sharedConvId: String,
        peerIdentityB64: String,
        ackPayload: String? = null,
        ackConfKeyB64: String? = null,
        isIncoming: Boolean = true
    ) = runBlocking {
        db.conversationDao().insertOrUpdate(
            ConversationEntity(
                id = convId,
                contactName = "Peer",
                phoneNumber = phone,
                lastMessage = "READY",
                lastMessageTimestamp = 1000L,
                handshakeStatus = "READY",
                defaultSubscriptionId = 1,
                rejectedAt = null,
                currentRequestId = reqId,
                peerIdentityKeyBase64 = peerIdentityB64,
                sessionKeyBase64 = b64(ByteArray(32) { 1 }),
                inboundSessionKeyBase64 = b64(ByteArray(32) { 2 }),
                nextOutboundCounter = 5L,
                identityState = "PINNED_TOFU",
                sharedPacketConvId = sharedConvId
            )
        )
        db.handshakeDao().insertNewStrict(
            HandshakeEntity(
                requestId = reqId,
                conversationId = convId,
                phoneNumber = phone,
                isIncoming = isIncoming,
                status = "READY",
                createdAt = 1000L,
                expiredAt = Long.MAX_VALUE,
                rejectedAt = null,
                ephemeralPrivateKeyBase64 = null,
                peerEphemeralPublicKeyBase64 = b64(ByteArray(32) { 3 }),
                ourEphemeralPublicKeyBase64 = b64(ByteArray(32) { 4 }),
                peerIdentityKeyBase64 = peerIdentityB64,
                isRekey = false,
                ackConfirmationKeyBase64 = ackConfKeyB64,
                ackPayload = ackPayload,
                ackSendStatus = if (ackPayload != null) "SENT" else null
            )
        )
    }

    @Test
    fun test_rollback_on_duplicate_sharedPacketConvId_in_s2_rekey() = runBlocking {
        val peerKeyB64 = b64(bobIdentity.getPublicIdentityKey())
        seedReadyS1Conversation(
            convId = "conv_a",
            phone = "+967770000001",
            reqId = "W_REQ_A1",
            sharedConvId = "aaaaaaaaaaaaaaaa",
            peerIdentityB64 = peerKeyB64
        )
        seedReadyS1Conversation(
            convId = "conv_b",
            phone = "+967770000002",
            reqId = "W_REQ_B1",
            sharedConvId = "bbbbbbbbbbbbbbbb",
            peerIdentityB64 = peerKeyB64
        )

        val rekeyReq = HandshakeEntity(
            requestId = "W_REKEY_B2",
            conversationId = "conv_b",
            phoneNumber = "+967770000002",
            isIncoming = true,
            status = "PENDING_REKEY",
            createdAt = 2000L,
            expiredAt = Long.MAX_VALUE,
            rejectedAt = null,
            ephemeralPrivateKeyBase64 = null,
            peerEphemeralPublicKeyBase64 = b64(ByteArray(32) { 9 }),
            peerIdentityKeyBase64 = peerKeyB64,
            isRekey = true
        )
        db.conversationDao().setPendingIncomingRekeyAtomic(db.handshakeDao(), "conv_b", rekeyReq)

        // Attempt to install S2 on conv_b with conv_a's sharedPacketConvId -> MUST throw & ROLLBACK
        try {
            db.conversationDao().promotePendingRekeyToAccepted(
                handshakeDao = db.handshakeDao(),
                conversationId = "conv_b",
                rekeyRequestId = "W_REKEY_B2",
                ourEphemeralPublicKeyBase64 = b64(ByteArray(32) { 8 }),
                sharedPacketConvId = "aaaaaaaaaaaaaaaa",
                sessionKeyBase64 = b64(ByteArray(32) { 5 }),
                inboundSessionKeyBase64 = b64(ByteArray(32) { 6 }),
                pendingConfirmationKeyBase64 = b64(ByteArray(32) { 7 }),
                sendAttemptId = "att1",
                totalParts = 1,
                sendStatus = "SENDING",
                payload = "WASL1:RESP:W_REKEY_B2:..."
            )
            fail("Expected SharedPacketConvIdCollisionException")
        } catch (_: SharedPacketConvIdCollisionException) {
            // Expected
        }

        // Verify complete ROLLBACK on both tables
        val convB = db.conversationDao().getConversationById("conv_b")!!
        val reqB2 = db.handshakeDao().getByRequestId("W_REKEY_B2")!!
        assertEquals("READY", convB.handshakeStatus)
        assertNull(convB.activeRekeyRequestId)
        assertNull(convB.pendingRekeySharedPacketConvId)
        assertEquals("W_REKEY_B2", convB.pendingIncomingRekeyRequestId)
        assertEquals("PENDING_REKEY", reqB2.status)
    }

    @Test
    fun test_rollback_on_atomic_guard_abort_preserves_s1_and_request() = runBlocking {
        val peerKeyB64 = b64(bobIdentity.getPublicIdentityKey())
        seedReadyS1Conversation(
            convId = "conv_guard",
            phone = "+967770000003",
            reqId = "W_REQ_G1",
            sharedConvId = "cccccccccccccccc",
            peerIdentityB64 = peerKeyB64
        )

        // Attempt to promote a non-existent/wrong-state S2 request -> MUST abort & rollback
        try {
            db.conversationDao().promoteResponderRekeyToReadyWithAckAtomic(
                handshakeDao = db.handshakeDao(),
                conversationId = "conv_guard",
                rekeyRequestId = "W_NON_EXISTENT",
                peerIdentityKeyBase64 = peerKeyB64,
                ackConfirmationKeyBase64 = b64(ByteArray(32) { 1 }),
                ackSendAttemptId = null,
                ackTotalParts = 0,
                ackSendStatus = "MANUAL_PENDING",
                ackPayload = "WASL1:ACK:W_NON_EXISTENT:...",
                lastMsg = "x",
                timestamp = 3000L
            )
            fail("Expected AtomicTransactionAbortedException")
        } catch (_: AtomicTransactionAbortedException) {
            // Expected
        }

        val conv = db.conversationDao().getConversationById("conv_guard")!!
        assertEquals("READY", conv.handshakeStatus)
        assertEquals("W_REQ_G1", conv.currentRequestId)
        assertEquals("cccccccccccccccc", conv.sharedPacketConvId)
        assertNull(conv.previousRequestId)
    }

    @Test
    fun test_v3_transitional_reference_lock_backfills_once_then_locks_permanently() = runBlocking {
        val convId = "conv_v3_backfill"
        val reqId = "W_V3_INCOMING"
        val peerIdB64 = b64(aliceIdentity.getPublicIdentityKey())
        val peerEphB64 = b64(ByteArray(32) { 11 })
        val sigB64 = b64(ByteArray(64) { 22 })

        db.conversationDao().insertOrUpdate(
            ConversationEntity(
                id = convId,
                contactName = "Legacy",
                phoneNumber = "+967770000004",
                lastMessage = null,
                lastMessageTimestamp = 1000L,
                handshakeStatus = "WAITING",
                defaultSubscriptionId = null,
                rejectedAt = null,
                currentRequestId = reqId,
                peerIdentityKeyBase64 = peerIdB64,
                sessionKeyBase64 = null,
                inboundSessionKeyBase64 = null,
                identityState = "PINNED_TOFU"
            )
        )
        db.handshakeDao().insertNewStrict(
            HandshakeEntity(
                requestId = reqId,
                conversationId = convId,
                phoneNumber = "+967770000004",
                isIncoming = true,
                status = "WAITING",
                createdAt = 1000L,
                expiredAt = Long.MAX_VALUE,
                rejectedAt = null,
                ephemeralPrivateKeyBase64 = null,
                peerEphemeralPublicKeyBase64 = peerEphB64,
                peerIdentityKeyBase64 = peerIdB64,
                peerInitTimestamp = null,
                peerInitSignatureBase64 = null
            )
        )

        val firstBackfill = db.handshakeDao().backfillLegacyInitProofOnce(
            requestId = reqId,
            conversationId = convId,
            peerIdentityKeyBase64 = peerIdB64,
            peerEphemeralPublicKeyBase64 = peerEphB64,
            peerInitTimestamp = 123456L,
            peerInitSignatureBase64 = sigB64
        )
        assertEquals(1, firstBackfill)

        // Second backfill attempt MUST be rejected (locked permanently)
        val secondBackfill = db.handshakeDao().backfillLegacyInitProofOnce(
            requestId = reqId,
            conversationId = convId,
            peerIdentityKeyBase64 = peerIdB64,
            peerEphemeralPublicKeyBase64 = peerEphB64,
            peerInitTimestamp = 999999L,
            peerInitSignatureBase64 = b64(ByteArray(64) { 33 })
        )
        assertEquals(0, secondBackfill)

        val stored = db.handshakeDao().getByRequestId(reqId)!!
        assertEquals(123456L, stored.peerInitTimestamp)
        assertEquals(sigB64, stored.peerInitSignatureBase64)
    }

    @Test
    fun test_migration_3_4_preserves_key_changed_alert_and_migrates_chunks() {
        val dbFile = File(context.cacheDir, "test_v3_to_v4_${System.nanoTime()}.db")
        if (dbFile.exists()) dbFile.delete()

        val factory = FrameworkSQLiteOpenHelperFactory()
        val helper = factory.create(
            SupportSQLiteOpenHelper.Configuration.builder(context)
                .name(dbFile.absolutePath)
                .callback(object : SupportSQLiteOpenHelper.Callback(3) {
                    override fun onCreate(db: SupportSQLiteDatabase) {
                        db.execSQL("""
                            CREATE TABLE IF NOT EXISTS conversations (
                                id TEXT NOT NULL PRIMARY KEY,
                                contactName TEXT NOT NULL,
                                phoneNumber TEXT NOT NULL,
                                lastMessage TEXT,
                                lastMessageTimestamp INTEGER NOT NULL,
                                unreadCount INTEGER NOT NULL,
                                handshakeStatus TEXT NOT NULL,
                                defaultSubscriptionId INTEGER,
                                rejectedAt INTEGER,
                                currentRequestId TEXT,
                                peerIdentityKeyBase64 TEXT,
                                sessionKeyBase64 TEXT,
                                inboundSessionKeyBase64 TEXT,
                                nextOutboundCounter INTEGER NOT NULL,
                                identityState TEXT NOT NULL,
                                pendingConfirmationKeyBase64 TEXT,
                                pendingConfirmMessageId TEXT,
                                pendingConfirmTotalParts INTEGER NOT NULL DEFAULT 0,
                                pendingConfirmSentIndices TEXT NOT NULL DEFAULT ''
                            )
                        """.trimIndent())
                        db.execSQL("""
                            CREATE TABLE IF NOT EXISTS handshake_requests (
                                requestId TEXT NOT NULL PRIMARY KEY,
                                conversationId TEXT NOT NULL,
                                phoneNumber TEXT NOT NULL,
                                isIncoming INTEGER NOT NULL,
                                status TEXT NOT NULL,
                                createdAt INTEGER NOT NULL,
                                expiredAt INTEGER NOT NULL,
                                rejectedAt INTEGER,
                                ephemeralPrivateKeyBase64 TEXT,
                                peerEphemeralPublicKeyBase64 TEXT
                            )
                        """.trimIndent())
                        db.execSQL("""
                            CREATE TABLE IF NOT EXISTS pending_message_chunks (
                                conversationId TEXT NOT NULL,
                                messageId TEXT NOT NULL,
                                attemptId TEXT NOT NULL,
                                chunkIndex INTEGER NOT NULL,
                                totalChunks INTEGER NOT NULL,
                                chunkPayloadBase64 TEXT NOT NULL,
                                nonceBase64 TEXT NOT NULL,
                                sequenceNumber INTEGER NOT NULL,
                                receivedAt INTEGER NOT NULL,
                                PRIMARY KEY(conversationId, messageId, attemptId, chunkIndex)
                            )
                        """.trimIndent())
                        db.execSQL("""
                            CREATE TABLE IF NOT EXISTS messages (
                                conversationId TEXT NOT NULL,
                                id TEXT NOT NULL,
                                direction TEXT NOT NULL,
                                content TEXT NOT NULL,
                                timestamp INTEGER NOT NULL,
                                status TEXT NOT NULL,
                                simSubscriptionId INTEGER,
                                totalParts INTEGER NOT NULL,
                                deliveredParts INTEGER NOT NULL,
                                nonceBase64 TEXT,
                                chunkSequence INTEGER NOT NULL,
                                attemptCount INTEGER NOT NULL,
                                currentAttemptId TEXT NOT NULL,
                                ciphertextBase64 TEXT,
                                PRIMARY KEY(conversationId, id),
                                FOREIGN KEY(conversationId) REFERENCES conversations(id) ON DELETE CASCADE
                            )
                        """.trimIndent())
                        db.execSQL("""
                            CREATE TABLE IF NOT EXISTS outbound_attempts (
                                conversationId TEXT NOT NULL,
                                messageId TEXT NOT NULL,
                                attemptId TEXT NOT NULL,
                                totalChunks INTEGER NOT NULL,
                                sentChunks INTEGER NOT NULL,
                                deliveredChunks INTEGER NOT NULL,
                                sentIndices TEXT NOT NULL,
                                deliveredIndices TEXT NOT NULL,
                                status TEXT NOT NULL,
                                createdAt INTEGER NOT NULL,
                                PRIMARY KEY(conversationId, messageId, attemptId),
                                FOREIGN KEY(conversationId, messageId) REFERENCES messages(conversationId, id) ON DELETE CASCADE
                            )
                        """.trimIndent())
                        db.execSQL("""
                            CREATE TABLE IF NOT EXISTS sim_preferences (
                                phoneNumber TEXT NOT NULL PRIMARY KEY,
                                subscriptionId INTEGER NOT NULL,
                                updatedAt INTEGER NOT NULL
                            )
                        """.trimIndent())

                        // v3 indices from MIGRATION_1_2
                        db.execSQL("CREATE INDEX IF NOT EXISTS index_pending_message_chunks_lookup ON pending_message_chunks (conversationId, messageId, attemptId)")
                        db.execSQL("CREATE INDEX IF NOT EXISTS index_pending_message_chunks_receivedAt ON pending_message_chunks (receivedAt)")
                        db.execSQL("CREATE INDEX IF NOT EXISTS index_messages_conversationId ON messages(conversationId)")
                        db.execSQL("CREATE INDEX IF NOT EXISTS index_messages_timestamp ON messages(timestamp)")
                        db.execSQL("CREATE INDEX IF NOT EXISTS index_outbound_attempts_conv_msg ON outbound_attempts (conversationId, messageId)")

                        // Seed 1: KEY_CHANGED_ALERT conversation + incoming WAITING request (must NOT be overwritten)
                        db.execSQL("""
                            INSERT INTO conversations VALUES (
                                'conv-alert-1', 'Alert', '+967770000010', NULL, 1000, 0,
                                'KEY_CHANGED_ALERT', NULL, NULL, 'REQ_ALERT', NULL, NULL, NULL, 1,
                                'KEY_CHANGED_ALERT', NULL, NULL, 0, ''
                            )
                        """.trimIndent())
                        db.execSQL("""
                            INSERT INTO handshake_requests VALUES (
                                'REQ_ALERT', 'conv-alert-1', '+967770000010', 1, 'WAITING', 1000, 9999, NULL, NULL, 'eph'
                            )
                        """.trimIndent())

                        // Seed 2: UNPINNED identityless incoming WAITING (MUST become EXPIRED)
                        db.execSQL("""
                            INSERT INTO conversations VALUES (
                                'conv-legacy-1', 'Legacy', '+967770000011', NULL, 1000, 0,
                                'WAITING', NULL, NULL, 'REQ_LEGACY', NULL, NULL, NULL, 1,
                                'UNPINNED', NULL, NULL, 0, ''
                            )
                        """.trimIndent())
                        db.execSQL("""
                            INSERT INTO handshake_requests VALUES (
                                'REQ_LEGACY', 'conv-legacy-1', '+967770000011', 1, 'WAITING', 1000, 9999, NULL, NULL, 'eph'
                            )
                        """.trimIndent())

                        // Seed 3: Conflicted chunk with synthetic chunkIndex = 0 marker + real chunkIndex = 1
                        db.execSQL("""
                            INSERT INTO pending_message_chunks VALUES (
                                'conv-alert-1', 'msg1', '0001', 0, 2, 'CONFLICT', 'nonce', 1, 1000
                            )
                        """.trimIndent())
                        db.execSQL("""
                            INSERT INTO pending_message_chunks VALUES (
                                'conv-alert-1', 'msg1', '0001', 1, 2, 'payload1', 'nonce', 1, 1000
                            )
                        """.trimIndent())
                    }

                    override fun onUpgrade(db: SupportSQLiteDatabase, oldVersion: Int, newVersion: Int) = Unit
                })
                .build()
        )
        val dbV4 = helper.writableDatabase
        try {
            WaslDatabase.MIGRATION_3_4.migrate(dbV4)
            dbV4.version = 4
            assertEquals(4, dbV4.version)
            dbV4.query(
                "SELECT chunkIndex, isConflicted, localConversationId FROM pending_message_chunks WHERE conversationId = 'conv-alert-1' AND messageId = 'msg1' AND attemptId = '0001'"
            ).use { cursor ->
                assertEquals(1, cursor.count)
                assertTrue(cursor.moveToFirst())
                assertEquals(1, cursor.getInt(0))
                assertEquals(1, cursor.getInt(1))
                assertEquals("conv-alert-1", cursor.getString(2))
            }
        } finally {
            dbV4.close()
            helper.close()
        }

        val migratedDb = Room.databaseBuilder(context, WaslDatabase::class.java, dbFile.absolutePath)
            .addMigrations(
                WaslDatabase.MIGRATION_1_2,
                WaslDatabase.MIGRATION_2_3,
                WaslDatabase.MIGRATION_3_4,
                WaslDatabase.MIGRATION_4_5
            )
            .allowMainThreadQueries()
            .build()

        try {
            runBlocking {
                val alertConv = migratedDb.conversationDao().getConversationById("conv-alert-1")!!
                val alertReq = migratedDb.handshakeDao().getByRequestId("REQ_ALERT")!!
                assertEquals("KEY_CHANGED_ALERT", alertConv.handshakeStatus)
                assertEquals("KEY_CHANGED_ALERT", alertConv.identityState)
                assertEquals("WAITING", alertReq.status)

                val legacyConv = migratedDb.conversationDao().getConversationById("conv-legacy-1")!!
                val legacyReq = migratedDb.handshakeDao().getByRequestId("REQ_LEGACY")!!
                assertEquals("EXPIRED", legacyConv.handshakeStatus)
                assertEquals("EXPIRED", legacyReq.status)

                assertTrue(migratedDb.messageChunkDao().getAllChunks().isEmpty())
            }
        } finally {
            migratedDb.close()
            dbFile.delete()
        }
    }

    @Test
    fun test_migration_3_4_expires_legacy_sessions_preserving_history_and_pinned_identity() {
        val dbFile = File(context.cacheDir, "test_v3_to_v4_sessions_${System.nanoTime()}.db")
        if (dbFile.exists()) dbFile.delete()

        val factory = FrameworkSQLiteOpenHelperFactory()
        val helper = factory.create(
            SupportSQLiteOpenHelper.Configuration.builder(context)
                .name(dbFile.absolutePath)
                .callback(object : SupportSQLiteOpenHelper.Callback(3) {
                    override fun onCreate(db: SupportSQLiteDatabase) {
                        db.execSQL("""
                            CREATE TABLE IF NOT EXISTS conversations (
                                id TEXT NOT NULL PRIMARY KEY,
                                contactName TEXT NOT NULL,
                                phoneNumber TEXT NOT NULL,
                                lastMessage TEXT,
                                lastMessageTimestamp INTEGER NOT NULL,
                                unreadCount INTEGER NOT NULL,
                                handshakeStatus TEXT NOT NULL,
                                defaultSubscriptionId INTEGER,
                                rejectedAt INTEGER,
                                currentRequestId TEXT,
                                peerIdentityKeyBase64 TEXT,
                                sessionKeyBase64 TEXT,
                                inboundSessionKeyBase64 TEXT,
                                nextOutboundCounter INTEGER NOT NULL,
                                identityState TEXT NOT NULL,
                                pendingConfirmationKeyBase64 TEXT,
                                pendingConfirmMessageId TEXT,
                                pendingConfirmTotalParts INTEGER NOT NULL DEFAULT 0,
                                pendingConfirmSentIndices TEXT NOT NULL DEFAULT ''
                            )
                        """.trimIndent())
                        db.execSQL("""
                            CREATE TABLE IF NOT EXISTS handshake_requests (
                                requestId TEXT NOT NULL PRIMARY KEY,
                                conversationId TEXT NOT NULL,
                                phoneNumber TEXT NOT NULL,
                                isIncoming INTEGER NOT NULL,
                                status TEXT NOT NULL,
                                createdAt INTEGER NOT NULL,
                                expiredAt INTEGER NOT NULL,
                                rejectedAt INTEGER,
                                ephemeralPrivateKeyBase64 TEXT,
                                peerEphemeralPublicKeyBase64 TEXT
                            )
                        """.trimIndent())
                        db.execSQL("""
                            CREATE TABLE IF NOT EXISTS pending_message_chunks (
                                conversationId TEXT NOT NULL,
                                messageId TEXT NOT NULL,
                                attemptId TEXT NOT NULL,
                                chunkIndex INTEGER NOT NULL,
                                totalChunks INTEGER NOT NULL,
                                chunkPayloadBase64 TEXT NOT NULL,
                                nonceBase64 TEXT NOT NULL,
                                sequenceNumber INTEGER NOT NULL,
                                receivedAt INTEGER NOT NULL,
                                PRIMARY KEY(conversationId, messageId, attemptId, chunkIndex)
                            )
                        """.trimIndent())
                        db.execSQL("""
                            CREATE TABLE IF NOT EXISTS messages (
                                conversationId TEXT NOT NULL,
                                id TEXT NOT NULL,
                                direction TEXT NOT NULL,
                                content TEXT NOT NULL,
                                timestamp INTEGER NOT NULL,
                                status TEXT NOT NULL,
                                simSubscriptionId INTEGER,
                                totalParts INTEGER NOT NULL,
                                deliveredParts INTEGER NOT NULL,
                                nonceBase64 TEXT,
                                chunkSequence INTEGER NOT NULL,
                                attemptCount INTEGER NOT NULL,
                                currentAttemptId TEXT NOT NULL,
                                ciphertextBase64 TEXT,
                                PRIMARY KEY(conversationId, id),
                                FOREIGN KEY(conversationId) REFERENCES conversations(id) ON DELETE CASCADE
                            )
                        """.trimIndent())
                        db.execSQL("""
                            CREATE TABLE IF NOT EXISTS outbound_attempts (
                                conversationId TEXT NOT NULL,
                                messageId TEXT NOT NULL,
                                attemptId TEXT NOT NULL,
                                totalChunks INTEGER NOT NULL,
                                sentChunks INTEGER NOT NULL,
                                deliveredChunks INTEGER NOT NULL,
                                sentIndices TEXT NOT NULL,
                                deliveredIndices TEXT NOT NULL,
                                status TEXT NOT NULL,
                                createdAt INTEGER NOT NULL,
                                PRIMARY KEY(conversationId, messageId, attemptId),
                                FOREIGN KEY(conversationId, messageId) REFERENCES messages(conversationId, id) ON DELETE CASCADE
                            )
                        """.trimIndent())
                        db.execSQL("""
                            CREATE TABLE IF NOT EXISTS sim_preferences (
                                phoneNumber TEXT NOT NULL PRIMARY KEY,
                                subscriptionId INTEGER NOT NULL,
                                updatedAt INTEGER NOT NULL
                            )
                        """.trimIndent())

                        db.execSQL("CREATE INDEX IF NOT EXISTS index_pending_message_chunks_lookup ON pending_message_chunks (conversationId, messageId, attemptId)")
                        db.execSQL("CREATE INDEX IF NOT EXISTS index_pending_message_chunks_receivedAt ON pending_message_chunks (receivedAt)")
                        db.execSQL("CREATE INDEX IF NOT EXISTS index_messages_conversationId ON messages(conversationId)")
                        db.execSQL("CREATE INDEX IF NOT EXISTS index_messages_timestamp ON messages(timestamp)")
                        db.execSQL("CREATE INDEX IF NOT EXISTS index_outbound_attempts_conv_msg ON outbound_attempts (conversationId, messageId)")

                        // 1. Legacy v3 READY conversation with PINNED_TOFU, active & historical requests, messages, and outbound_attempts
                        db.execSQL("""
                            INSERT INTO conversations VALUES (
                                'conv-ready-v3', 'Ali', '+967770000020', 'hi', 2000, 0,
                                'READY', 1, NULL, 'REQ_ACTIVE_READY', 'peer-ik-pinned', 'sk-old', 'ik-old', 15,
                                'PINNED_TOFU', 'conf-old', 'cmid', 1, '0'
                            )
                        """.trimIndent())
                        db.execSQL("""
                            INSERT INTO handshake_requests VALUES
                                ('REQ_ACTIVE_READY', 'conv-ready-v3', '+967770000020', 0, 'READY', 1500, 9999, NULL, NULL, 'eph1'),
                                ('REQ_HIST_READY', 'conv-ready-v3', '+967770000020', 0, 'READY', 1000, 9999, NULL, NULL, 'eph0'),
                                ('REQ_HIST_REJECTED', 'conv-ready-v3', '+967770000020', 1, 'REJECTED', 1100, 9999, 1150, NULL, 'eph2'),
                                ('REQ_HIST_EXPIRED', 'conv-ready-v3', '+967770000020', 1, 'EXPIRED', 1200, 9999, NULL, NULL, 'eph3')
                        """.trimIndent())
                        db.execSQL("""
                            INSERT INTO messages VALUES (
                                'conv-ready-v3', 'msg-v3-1', 'OUTGOING', 'legacy message', 2000, 'DELIVERED',
                                1, 1, 1, 'nonce1', 1, 1, '0001', 'cipher1'
                            )
                        """.trimIndent())
                        db.execSQL("""
                            INSERT INTO outbound_attempts VALUES (
                                'conv-ready-v3', 'msg-v3-1', '0001', 1, 1, 1, '0', '0', 'DELIVERED', 2000
                            )
                        """.trimIndent())

                        // 2. Legacy v3 AWAITING_ACK conversation (with non-null rejectedAt to verify clearing)
                        db.execSQL("""
                            INSERT INTO conversations VALUES (
                                'conv-ack-v3', 'Sara', '+967770000021', NULL, 2000, 0,
                                'AWAITING_ACK', NULL, 1500, 'REQ_AWAITING_ACK', 'peer-ik-sara', 'sk-ack', 'ik-ack', 1,
                                'PINNED_TOFU', 'conf-ack', NULL, 0, ''
                            )
                        """.trimIndent())
                        db.execSQL("""
                            INSERT INTO handshake_requests VALUES (
                                'REQ_AWAITING_ACK', 'conv-ack-v3', '+967770000021', 0, 'AWAITING_ACK', 2000, 9999, NULL, 'eph-priv-ack', 'eph-peer'
                            )
                        """.trimIndent())

                        // 3. KEY_CHANGED_ALERT conversation (must remain untouched)
                        db.execSQL("""
                            INSERT INTO conversations VALUES (
                                'conv-alert-v3', 'Alert2', '+967770000022', NULL, 2000, 0,
                                'KEY_CHANGED_ALERT', NULL, NULL, 'REQ_ALERT_2', 'peer-ik-alert', NULL, NULL, 1,
                                'KEY_CHANGED_ALERT', NULL, NULL, 0, ''
                            )
                        """.trimIndent())
                        db.execSQL("""
                            INSERT INTO handshake_requests VALUES (
                                'REQ_ALERT_2', 'conv-alert-v3', '+967770000022', 1, 'WAITING', 2000, 9999, NULL, 'eph-priv-alert', 'eph-peer-alert'
                            )
                        """.trimIndent())

                        // 4. Remaining 4 target statuses: PENDING_CONFIRM_SEND, ESTABLISHING, RESPONSE_RECEIVED, WAITING (PINNED_TOFU)
                        db.execSQL("""
                            INSERT INTO conversations VALUES
                                ('conv-pconf-v3', 'PConf', '+967770000023', NULL, 2000, 0, 'PENDING_CONFIRM_SEND', NULL, NULL, 'REQ_PCONF', 'peer-ik-pconf', NULL, NULL, 1, 'PINNED_TOFU', NULL, 'cmid-p', 2, '0'),
                                ('conv-est-v3', 'Est', '+967770000024', NULL, 2000, 0, 'ESTABLISHING', NULL, NULL, 'REQ_EST', 'peer-ik-est', NULL, NULL, 1, 'PINNED_TOFU', NULL, NULL, 0, ''),
                                ('conv-resp-v3', 'Resp', '+967770000025', NULL, 2000, 0, 'RESPONSE_RECEIVED', NULL, NULL, 'REQ_RESP', 'peer-ik-resp', NULL, NULL, 1, 'PINNED_TOFU', NULL, NULL, 0, ''),
                                ('conv-wait-pinned-v3', 'WaitPin', '+967770000026', NULL, 2000, 0, 'WAITING', NULL, NULL, 'REQ_WAIT_PINNED', 'peer-ik-wait', NULL, NULL, 1, 'PINNED_TOFU', NULL, NULL, 0, '')
                        """.trimIndent())
                        db.execSQL("""
                            INSERT INTO handshake_requests VALUES
                                ('REQ_PCONF', 'conv-pconf-v3', '+967770000023', 0, 'PENDING_CONFIRM_SEND', 2000, 9999, NULL, 'eph-priv-pconf', 'eph-peer'),
                                ('REQ_EST', 'conv-est-v3', '+967770000024', 0, 'ESTABLISHING', 2000, 9999, NULL, 'eph-priv-est', 'eph-peer'),
                                ('REQ_RESP', 'conv-resp-v3', '+967770000025', 1, 'ACCEPTED', 2000, 9999, NULL, 'eph-priv-acc', 'eph-peer'),
                                ('REQ_WAIT_PINNED', 'conv-wait-pinned-v3', '+967770000026', 0, 'WAITING', 2000, 9999, NULL, 'eph-priv-waitp', NULL),
                                ('REQ_UNLINKED_WAITING', 'conv-ready-v3', '+967770000020', 1, 'WAITING', 1400, 9999, NULL, 'eph-priv-unlinked', 'eph-peer')
                        """.trimIndent())

                        // 5. Conversations whose currentRequestId points to REJECTED / EXPIRED request rows
                        db.execSQL("""
                            INSERT INTO conversations VALUES
                                ('conv-wait-rej-ptr', 'PtrRej', '+967770000027', NULL, 2000, 0, 'WAITING', NULL, NULL, 'REQ_PTR_REJECTED', 'peer-ik-pr', NULL, NULL, 1, 'PINNED_TOFU', NULL, NULL, 0, ''),
                                ('conv-wait-exp-ptr', 'PtrExp', '+967770000028', NULL, 2000, 0, 'WAITING', NULL, NULL, 'REQ_PTR_EXPIRED', 'peer-ik-pe', NULL, NULL, 1, 'PINNED_TOFU', NULL, NULL, 0, '')
                        """.trimIndent())
                        db.execSQL("""
                            INSERT INTO handshake_requests VALUES
                                ('REQ_PTR_REJECTED', 'conv-wait-rej-ptr', '+967770000027', 1, 'REJECTED', 2000, 9999, 2100, NULL, 'eph-peer'),
                                ('REQ_PTR_EXPIRED', 'conv-wait-exp-ptr', '+967770000028', 1, 'EXPIRED', 2000, 9999, NULL, NULL, 'eph-peer')
                        """.trimIndent())

                        // 6. Conversation already in REJECTED state (must remain untouched)
                        db.execSQL("""
                            INSERT INTO conversations VALUES (
                                'conv-rej-v3', 'RejConv', '+967770000029', 'rejected', 1800, 0,
                                'REJECTED', NULL, 1800, 'REQ_CONV_REJ', 'peer-ik-rej', NULL, NULL, 1,
                                'PINNED_TOFU', NULL, NULL, 0, ''
                            )
                        """.trimIndent())
                        db.execSQL("""
                            INSERT INTO handshake_requests VALUES (
                                'REQ_CONV_REJ', 'conv-rej-v3', '+967770000029', 0, 'REJECTED', 1700, 9999, 1800, NULL, NULL
                            )
                        """.trimIndent())
                    }

                    override fun onUpgrade(db: SupportSQLiteDatabase, oldVersion: Int, newVersion: Int) = Unit
                })
                .build()
        )
        helper.writableDatabase.close()
        helper.close()

        val migratedDb = Room.databaseBuilder(context, WaslDatabase::class.java, dbFile.absolutePath)
            .addMigrations(
                WaslDatabase.MIGRATION_1_2,
                WaslDatabase.MIGRATION_2_3,
                WaslDatabase.MIGRATION_3_4,
                WaslDatabase.MIGRATION_4_5
            )
            .allowMainThreadQueries()
            .build()

        try {
            runBlocking {
                val readyConv = migratedDb.conversationDao().getConversationById("conv-ready-v3")!!
                assertEquals("EXPIRED", readyConv.handshakeStatus)
                assertNull(readyConv.currentRequestId)
                assertNull(readyConv.rejectedAt)
                assertNull(readyConv.sessionKeyBase64)
                assertNull(readyConv.inboundSessionKeyBase64)
                assertNull(readyConv.pendingConfirmationKeyBase64)
                assertNull(readyConv.pendingConfirmMessageId)
                assertEquals(0, readyConv.pendingConfirmTotalParts)
                assertEquals("", readyConv.pendingConfirmSentIndices)
                assertNull(readyConv.sharedPacketConvId)
                assertEquals(1L, readyConv.nextOutboundCounter)
                assertEquals("MANUAL", readyConv.handshakeMode)
                assertEquals("peer-ik-pinned", readyConv.peerIdentityKeyBase64)
                assertEquals("PINNED_TOFU", readyConv.identityState)

                val msg = migratedDb.messageDao().getMessageByConversationAndId("conv-ready-v3", "msg-v3-1")
                assertNotNull(msg)
                assertEquals("legacy message", msg!!.content)

                val attempt = migratedDb.outboundAttemptDao().getAttempt("conv-ready-v3", "msg-v3-1", "0001")
                assertNotNull(attempt)
                assertEquals("DELIVERED", attempt!!.status)

                assertEquals("EXPIRED", migratedDb.handshakeDao().getByRequestId("REQ_ACTIVE_READY")!!.status)
                assertEquals("READY", migratedDb.handshakeDao().getByRequestId("REQ_HIST_READY")!!.status)
                assertEquals("REJECTED", migratedDb.handshakeDao().getByRequestId("REQ_HIST_REJECTED")!!.status)
                assertEquals("EXPIRED", migratedDb.handshakeDao().getByRequestId("REQ_HIST_EXPIRED")!!.status)

                val ackConv = migratedDb.conversationDao().getConversationById("conv-ack-v3")!!
                assertEquals("EXPIRED", ackConv.handshakeStatus)
                assertNull(ackConv.currentRequestId)
                assertNull(ackConv.rejectedAt)
                assertNull(ackConv.sessionKeyBase64)
                val ackReq = migratedDb.handshakeDao().getByRequestId("REQ_AWAITING_ACK")!!
                assertEquals("EXPIRED", ackReq.status)
                assertNull(ackReq.ephemeralPrivateKeyBase64)

                val alertConv = migratedDb.conversationDao().getConversationById("conv-alert-v3")!!
                assertEquals("KEY_CHANGED_ALERT", alertConv.handshakeStatus)
                assertEquals("KEY_CHANGED_ALERT", alertConv.identityState)
                assertEquals("peer-ik-alert", alertConv.peerIdentityKeyBase64)
                val alertReq2 = migratedDb.handshakeDao().getByRequestId("REQ_ALERT_2")!!
                assertEquals("WAITING", alertReq2.status)
                assertEquals("eph-priv-alert", alertReq2.ephemeralPrivateKeyBase64)
                assertEquals("eph-peer-alert", alertReq2.peerEphemeralPublicKeyBase64)

                // Verify remaining 4 conversation statuses + pending requests cleanup & ephemeral key clearing
                val pconfConv = migratedDb.conversationDao().getConversationById("conv-pconf-v3")!!
                assertEquals("EXPIRED", pconfConv.handshakeStatus)
                assertNull(pconfConv.currentRequestId)
                assertNull(pconfConv.pendingConfirmMessageId)
                assertEquals(0, pconfConv.pendingConfirmTotalParts)
                assertEquals("", pconfConv.pendingConfirmSentIndices)
                val pconfReq = migratedDb.handshakeDao().getByRequestId("REQ_PCONF")!!
                assertEquals("EXPIRED", pconfReq.status)
                assertNull(pconfReq.ephemeralPrivateKeyBase64)

                val estConv = migratedDb.conversationDao().getConversationById("conv-est-v3")!!
                assertEquals("EXPIRED", estConv.handshakeStatus)
                val estReq = migratedDb.handshakeDao().getByRequestId("REQ_EST")!!
                assertEquals("EXPIRED", estReq.status)
                assertNull(estReq.ephemeralPrivateKeyBase64)

                val respConv = migratedDb.conversationDao().getConversationById("conv-resp-v3")!!
                assertEquals("EXPIRED", respConv.handshakeStatus)
                val accReq = migratedDb.handshakeDao().getByRequestId("REQ_RESP")!!
                assertEquals("EXPIRED", accReq.status)
                assertNull(accReq.ephemeralPrivateKeyBase64)

                val waitPinConv = migratedDb.conversationDao().getConversationById("conv-wait-pinned-v3")!!
                assertEquals("EXPIRED", waitPinConv.handshakeStatus)
                assertEquals("PINNED_TOFU", waitPinConv.identityState)
                assertEquals("peer-ik-wait", waitPinConv.peerIdentityKeyBase64)
                val waitPinReq = migratedDb.handshakeDao().getByRequestId("REQ_WAIT_PINNED")!!
                assertEquals("EXPIRED", waitPinReq.status)
                assertNull(waitPinReq.ephemeralPrivateKeyBase64)

                val unlinkedWaitReq = migratedDb.handshakeDao().getByRequestId("REQ_UNLINKED_WAITING")!!
                assertEquals("EXPIRED", unlinkedWaitReq.status)
                assertNull(unlinkedWaitReq.ephemeralPrivateKeyBase64)

                // Verify REJECTED / EXPIRED request rows referenced by currentRequestId stay untouched
                assertEquals("REJECTED", migratedDb.handshakeDao().getByRequestId("REQ_PTR_REJECTED")!!.status)
                assertEquals("EXPIRED", migratedDb.handshakeDao().getByRequestId("REQ_PTR_EXPIRED")!!.status)

                // Verify REJECTED conversation stays untouched
                val rejConv = migratedDb.conversationDao().getConversationById("conv-rej-v3")!!
                assertEquals("REJECTED", rejConv.handshakeStatus)
                assertEquals(1800L, rejConv.rejectedAt)
                assertEquals("REQ_CONV_REJ", rejConv.currentRequestId)
                assertEquals("REJECTED", migratedDb.handshakeDao().getByRequestId("REQ_CONV_REJ")!!.status)
            }
        } finally {
            migratedDb.close()
            dbFile.delete()
        }
    }

    @Test
    fun test_handshake_packet_codec_bounds_and_divideMessage_compatibility() {
        val initRes = aliceHandshake.createInitRequest(fixedTimestamp = 1700000000000L)
        assertTrue(initRes.smsPayload.length <= HandshakePacketCodec.MAX_HANDSHAKE_PACKET_CHARS)
        val decodedInit = HandshakePacketCodec.decode(initRes.smsPayload) as? HandshakePacket.Init
        assertNotNull(decodedInit)

        val (_, rejNormPayload) = bobHandshake.createRejectPacket(initRes.packet.requestId, fixedTimestamp = 1700000001000L)
        assertTrue(rejNormPayload.length <= 230)
        assertEquals(7, rejNormPayload.split(":").size)

        val bobInitForTie = bobHandshake.createInitRequest(fixedTimestamp = 1700000001500L)
        val (_, rejTiePayload) = bobHandshake.createTieBreakRejectPacket("W_LOSER_1234", bobInitForTie.packet, fixedTimestamp = 1700000002000L)
        assertTrue(rejTiePayload.length <= HandshakePacketCodec.MAX_HANDSHAKE_PACKET_CHARS)
        assertEquals(11, rejTiePayload.split(":").size)

        val ackPacket = HandshakePacket.Ack(initRes.packet.requestId, ByteArray(32) { 7 })
        val ackPayload = HandshakePacketCodec.encode(ackPacket)
        assertEquals(4, ackPayload.split(":").size)
        assertTrue(HandshakePacketCodec.decode(ackPayload) is HandshakePacket.Ack)

        // Verify ChatMessageCodec 1-based chunking + SmsManager.divideMessage() single-segment fit
        val smsManager = SmsManager.getSmsManagerForSubscriptionId(1)
        val packets = MessageChunkManager.fragmentCiphertext(
            conversationId = "0123456789abcdef",
            messageId = "fedcba9876543210",
            attemptId = "0001",
            sequenceNumber = 1L,
            nonce = ByteArray(12) { 1 },
            ciphertextWithTag = ByteArray(140) { 2 }
        )
        assertEquals(3, packets.size)
        assertEquals(listOf(1, 2, 3), packets.map { it.chunkIndex })
        for (pkt in packets) {
            val encoded = ChatMessageCodec.encode(pkt)
            assertEquals(1, smsManager.divideMessage(encoded).size)
            assertNotNull(ChatMessageCodec.decode(encoded))
        }
    }

    @Test
    fun test_request_id_generation_uniqueness_and_format() {
        val ids = HashSet<String>()
        for (i in 1..200) {
            val id = HandshakeStateMachine.generateNewRequestId()
            assertTrue("Invalid requestId format: $id", HandshakePacketCodec.isValidRequestId(id))
            assertTrue("Expected W + 16 hex chars: $id", id.startsWith("W") && id.length == 17)
            assertTrue("Duplicate requestId generated: $id", ids.add(id))
        }
    }

    @Test
    fun test_s1_stays_ready_during_s2_and_duplicate_confirm1_returns_ack1_after_s2_promotion() = runBlocking {
        val convId = "conv_s1_s2"
        val aliceIdB64 = b64(aliceIdentity.getPublicIdentityKey())
        val bobIdB64 = b64(bobIdentity.getPublicIdentityKey())

        // 1. Seed Bob's READY(S1) with ACK1 & K_conf1
        val kConf1 = ByteArray(32) { 0x11 }
        val (confirm1Pkt, _) = aliceHandshake.createConfirmPacket("W_S1_REQ", kConf1)
        val transcript1 = bobHandshake.computeTranscriptHash(
            "W_S1_REQ",
            aliceIdentity.getPublicIdentityKey(),
            ByteArray(32) { 0x21 },
            bobIdentity.getPublicIdentityKey(),
            ByteArray(32) { 0x22 }
        )
        val (_, ack1Payload) = bobHandshake.createAckPacket("W_S1_REQ", kConf1, transcript1, confirm1Pkt.confirmationMac)
        seedReadyS1Conversation(
            convId = convId,
            phone = "+967770000020",
            reqId = "W_S1_REQ",
            sharedConvId = "1111111111111111",
            peerIdentityB64 = aliceIdB64,
            ackPayload = ack1Payload,
            ackConfKeyB64 = b64(kConf1),
            isIncoming = true
        )

        // 2. Alice initiates INIT2 -> Bob receives & accepts PENDING_REKEY
        val init2 = aliceHandshake.createInitRequest(fixedTimestamp = 1700000010000L)
        val req2Id = init2.packet.requestId
        db.conversationDao().setPendingIncomingRekeyAtomic(
            handshakeDao = db.handshakeDao(),
            conversationId = convId,
            rekeyRequest = HandshakeEntity(
                requestId = req2Id,
                conversationId = convId,
                phoneNumber = "+967770000020",
                isIncoming = true,
                status = "PENDING_REKEY",
                createdAt = 2000L,
                expiredAt = Long.MAX_VALUE,
                rejectedAt = null,
                ephemeralPrivateKeyBase64 = null,
                peerEphemeralPublicKeyBase64 = b64(init2.packet.ephemeralPublicKey),
                peerIdentityKeyBase64 = aliceIdB64,
                peerInitTimestamp = init2.packet.timestamp,
                peerInitSignatureBase64 = b64(init2.packet.signature),
                isRekey = true
            )
        )

        val bobResp2 = bobHandshake.acceptInitRequest(
            requestId = req2Id,
            peerIdentityKey = aliceIdentity.getPublicIdentityKey(),
            persistedPeerEphemeralKey = init2.packet.ephemeralPublicKey,
            incomingPeerEphemeralKey = init2.packet.ephemeralPublicKey
        )
        db.conversationDao().promotePendingRekeyToAccepted(
            handshakeDao = db.handshakeDao(),
            conversationId = convId,
            rekeyRequestId = req2Id,
            ourEphemeralPublicKeyBase64 = b64(bobResp2.packet.ephemeralPublicKey),
            sharedPacketConvId = bobResp2.sharedPacketConvId,
            sessionKeyBase64 = b64(bobResp2.sessionKeys.outboundKey),
            inboundSessionKeyBase64 = b64(bobResp2.sessionKeys.inboundKey),
            pendingConfirmationKeyBase64 = b64(bobResp2.sessionKeys.confirmationKey),
            sendAttemptId = "att_resp2",
            totalParts = 1,
            sendStatus = "SENT",
            payload = bobResp2.smsPayload
        )

        // S1 MUST still be READY & usable for outbound send while S2 is WAITING
        val s1Slot = db.conversationDao().reserveOutboundSessionSlotAtomic(convId)
        assertEquals("W_S1_REQ", s1Slot.currentRequestId)
        assertEquals("1111111111111111", s1Slot.sharedPacketConvId)
        assertEquals(5L, s1Slot.counter)

        // 3. Alice processes RESP2 -> generates CONFIRM2, Bob verifies & promotes to READY(S2)
        assertTrue(bobIdentity.getPublicIdentityKey().contentEquals(bobResp2.packet.identityPublicKey))
        val aliceConfirm2 = aliceHandshake.processResponse(
            packet = bobResp2.packet
        )
        assertTrue(bobHandshake.verifyConfirm(aliceConfirm2.packet, bobResp2.sessionKeys.confirmationKey))
        val (_, ack2Payload) = bobHandshake.createAckPacket(
            requestId = req2Id,
            confirmationKey = bobResp2.sessionKeys.confirmationKey,
            transcriptHash = aliceConfirm2.transcriptHash,
            confirmMac = aliceConfirm2.packet.confirmationMac
        )

        db.conversationDao().promoteResponderRekeyToReadyWithAckAtomic(
            handshakeDao = db.handshakeDao(),
            conversationId = convId,
            rekeyRequestId = req2Id,
            peerIdentityKeyBase64 = aliceIdB64,
            ackConfirmationKeyBase64 = b64(bobResp2.sessionKeys.confirmationKey),
            ackSendAttemptId = null,
            ackTotalParts = 0,
            ackSendStatus = "MANUAL_PENDING",
            ackPayload = ack2Payload,
            lastMsg = "S2 READY",
            timestamp = 3000L
        )

        val bobConvAfter = db.conversationDao().getConversationById(convId)!!
        assertEquals("READY", bobConvAfter.handshakeStatus)
        assertEquals(req2Id, bobConvAfter.currentRequestId)
        assertEquals(bobResp2.sharedPacketConvId, bobConvAfter.sharedPacketConvId)
        assertEquals(1L, bobConvAfter.nextOutboundCounter)
        assertEquals("W_S1_REQ", bobConvAfter.previousRequestId)
        assertEquals("1111111111111111", bobConvAfter.previousSharedPacketConvId)
        assertEquals(3000L, bobConvAfter.previousSessionRetiredAt)
        assertNull(bobConvAfter.activeRekeyRequestId)

        // Verify BOTH ACK1 (on req1) and ACK2 (on req2) remain independently recoverable!
        val req1After = db.handshakeDao().getByRequestId("W_S1_REQ")!!
        val req2After = db.handshakeDao().getByRequestId(req2Id)!!
        assertEquals(ack1Payload, req1After.ackPayload)
        assertEquals(ack2Payload, req2After.ackPayload)
        assertTrue(bobHandshake.verifyConfirm(confirm1Pkt, Base64.decode(req1After.ackConfirmationKeyBase64, Base64.NO_WRAP)))
    }

    @Test
    fun test_s2_normal_reject_keeps_s1_ready_and_enforces_cooldown_while_tiebreak_does_not() = runBlocking {
        val convId = "conv_s2_reject"
        val peerKeyB64 = b64(bobIdentity.getPublicIdentityKey())
        seedReadyS1Conversation(
            convId = convId,
            phone = "+967770000030",
            reqId = "W_S1_BASE",
            sharedConvId = "2222222222222222",
            peerIdentityB64 = peerKeyB64
        )

        // Start S2 #1 -> Normal Reject -> S1 stays READY, req2 has rejectedAt != null
        db.conversationDao().promoteExplicitReestablishment(
            handshakeDao = db.handshakeDao(),
            conversationId = convId,
            requestEntity = HandshakeEntity(
                requestId = "W_S2_NORM_REJ",
                conversationId = convId,
                phoneNumber = "+967770000030",
                isIncoming = false,
                status = "WAITING",
                createdAt = 2000L,
                expiredAt = Long.MAX_VALUE,
                rejectedAt = null,
                ephemeralPrivateKeyBase64 = b64(ByteArray(32) { 1 }),
                peerEphemeralPublicKeyBase64 = null,
                isRekey = true
            ),
            pendingPayload = "WASL1:INIT:W_S2_NORM_REJ:...",
            sendAttemptId = "a1",
            totalParts = 1,
            sendStatus = "SENT"
        )
        db.conversationDao().applyIncomingNormalRejectRekeyAtomic(
            handshakeDao = db.handshakeDao(),
            conversationId = convId,
            rekeyRequestId = "W_S2_NORM_REJ",
            localReceiptTimeMs = 5000L
        )

        val convAfterNorm = db.conversationDao().getConversationById(convId)!!
        assertEquals("READY", convAfterNorm.handshakeStatus)
        assertEquals("W_S1_BASE", convAfterNorm.currentRequestId)
        assertNull(convAfterNorm.activeRekeyRequestId)
        val latestRej = db.handshakeDao().getLatestOutgoingRekeyNormalRejection(convId)!!
        assertEquals(5000L, latestRej.rejectedAt)
        assertTrue(HandshakeStateMachine.checkRejectionCooldown(latestRej.rejectedAt, 6000L) > 0)

        // Start S2 #2 -> Tiebreak loss -> rejectedAt = NULL (no cooldown) & adopts winning INIT
        db.conversationDao().promoteExplicitReestablishment(
            handshakeDao = db.handshakeDao(),
            conversationId = convId,
            requestEntity = HandshakeEntity(
                requestId = "W_S2_TIE_LOSS",
                conversationId = convId,
                phoneNumber = "+967770000030",
                isIncoming = false,
                status = "WAITING",
                createdAt = 200000L,
                expiredAt = Long.MAX_VALUE,
                rejectedAt = null,
                ephemeralPrivateKeyBase64 = b64(ByteArray(32) { 2 }),
                peerEphemeralPublicKeyBase64 = null,
                isRekey = true
            ),
            pendingPayload = "WASL1:INIT:W_S2_TIE_LOSS:...",
            sendAttemptId = "a2",
            totalParts = 1,
            sendStatus = "SENT"
        )
        db.conversationDao().applyIncomingTieBreakRejectRekeyAtomic(
            handshakeDao = db.handshakeDao(),
            conversationId = convId,
            losingRequestId = "W_S2_TIE_LOSS",
            winningInit = WinningInitAdoptionData(
                requestId = "W_S2_WINNER",
                phoneNumber = "+967770000030",
                peerIdentityKeyBase64 = peerKeyB64,
                peerEphemeralPublicKeyBase64 = b64(ByteArray(32) { 3 }),
                peerInitTimestamp = 200001L,
                peerInitSignatureBase64 = b64(ByteArray(64) { 4 }),
                expiredAt = Long.MAX_VALUE
            ),
            localReceiptTimeMs = 200002L
        )
        val tieReq = db.handshakeDao().getByRequestId("W_S2_TIE_LOSS")!!
        assertEquals("REJECTED", tieReq.status)
        assertNull(tieReq.rejectedAt)
        assertEquals("W_S2_WINNER", db.conversationDao().getConversationById(convId)!!.pendingIncomingRekeyRequestId)
    }

    @Test
    fun test_ack_cleanup_after_message_save_and_startup_recovery_blocks_late_sms_reports() = runBlocking {
        val convId = "conv_ack_late"
        val peerKeyB64 = b64(bobIdentity.getPublicIdentityKey())
        seedReadyS1Conversation(
            convId = convId,
            phone = "+967770000040",
            reqId = "W_REQ_ACK1",
            sharedConvId = "3333333333333333",
            peerIdentityB64 = peerKeyB64,
            ackPayload = "WASL1:ACK:W_REQ_ACK1:...",
            ackConfKeyB64 = b64(ByteArray(32) { 9 })
        )

        // 1. Insert incoming message -> clears ACK for W_REQ_ACK1 atomically
        val msg = MessageEntity(
            conversationId = convId,
            id = "msg_in_1",
            direction = "INCOMING",
            content = "Hello",
            timestamp = 1000L,
            status = "DECRYPTED",
            simSubscriptionId = null,
            nonceBase64 = null,
            sessionPacketConvId = "3333333333333333",
            handshakeRequestId = "W_REQ_ACK1"
        )
        val inserted = db.messageDao().insertReassembledMessageAndClearAckIfNew(
            handshakeDao = db.handshakeDao(),
            conversationId = convId,
            message = msg,
            conversationSnippet = "Hello",
            timestamp = 1000L,
            sessionRequestId = "W_REQ_ACK1"
        )
        assertTrue(inserted)
        assertNull(db.handshakeDao().getByRequestId("W_REQ_ACK1")!!.ackPayload)
        assertNull(db.handshakeDao().getByRequestId("W_REQ_ACK1")!!.ackConfirmationKeyBase64)

        // 2. Startup recovery fails orphaned SENDING attempt -> late Sent/Delivery reports MUST NOT revive FAILED
        db.messageDao().insertStrict(
            MessageEntity(
                conversationId = convId,
                id = "msg_out_1",
                direction = "OUTGOING",
                content = "Pending",
                timestamp = 2000L,
                status = "SENDING",
                simSubscriptionId = null,
                totalParts = 2,
                nonceBase64 = null,
                currentAttemptId = "0001",
                sessionPacketConvId = "3333333333333333",
                handshakeRequestId = "W_REQ_ACK1"
            )
        )
        db.outboundAttemptDao().insert(
            OutboundAttemptEntity(
                conversationId = convId,
                messageId = "msg_out_1",
                attemptId = "0001",
                totalChunks = 2,
                status = "SENDING",
                sessionPacketConvId = "3333333333333333",
                handshakeRequestId = "W_REQ_ACK1"
            )
        )

        val (attemptsFailed, messagesFailed) = db.messageDao().failOrphanedSendingAttemptsOnStartupAtomic(db.outboundAttemptDao())
        assertEquals(1, attemptsFailed)
        assertEquals(1, messagesFailed)

        // Late SentIntent & DeliveryIntent must be rejected
        assertEquals(Pair(false, false), db.outboundAttemptDao().recordChunkSentAtomic(convId, "msg_out_1", "0001", 1))
        assertEquals(Pair(false, false), db.outboundAttemptDao().recordChunkDeliveredAtomic(convId, "msg_out_1", "0001", 1))
        assertEquals(0, db.messageDao().recordDeliveryReportForAttempt(convId, "msg_out_1", "0001"))
        assertEquals("FAILED", db.messageDao().getMessageByConversationAndId(convId, "msg_out_1")!!.status)
    }

    @Test
    fun test_flag_key_changed_alert_clears_all_ack_recovery_and_7day_cleanup_respects_pending_chunks() = runBlocking {
        val convId = "conv_7day"
        val peerKeyB64 = b64(bobIdentity.getPublicIdentityKey())
        db.conversationDao().insertOrUpdate(
            ConversationEntity(
                id = convId,
                contactName = "Peer",
                phoneNumber = "+967770000050",
                lastMessage = "S2",
                lastMessageTimestamp = 1000L,
                handshakeStatus = "READY",
                defaultSubscriptionId = 1,
                rejectedAt = null,
                currentRequestId = "W_REQ_2",
                peerIdentityKeyBase64 = peerKeyB64,
                sessionKeyBase64 = b64(ByteArray(32) { 1 }),
                inboundSessionKeyBase64 = b64(ByteArray(32) { 2 }),
                identityState = "PINNED_TOFU",
                sharedPacketConvId = "4444444444444444",
                previousRequestId = "W_REQ_1",
                previousSharedPacketConvId = "5555555555555555",
                previousInboundSessionKeyBase64 = b64(ByteArray(32) { 3 }),
                previousSessionRetiredAt = 1000L
            )
        )
        db.handshakeDao().insertNewStrict(
            HandshakeEntity(
                requestId = "W_REQ_1",
                conversationId = convId,
                phoneNumber = "+967770000050",
                isIncoming = true,
                status = "READY",
                createdAt = 500L,
                expiredAt = Long.MAX_VALUE,
                rejectedAt = null,
                ephemeralPrivateKeyBase64 = null,
                peerEphemeralPublicKeyBase64 = null,
                ackConfirmationKeyBase64 = b64(ByteArray(32) { 5 }),
                ackPayload = "WASL1:ACK:W_REQ_1:..."
            )
        )

        // Pending S1 chunk blocks 7-day retirement
        db.messageChunkDao().insertChunk(
            MessageChunkEntity(
                conversationId = "5555555555555555",
                messageId = "m_s1",
                attemptId = "0001",
                senderKey = "770000001",
                chunkIndex = 1,
                totalChunks = 2,
                chunkPayloadBase64 = "abc",
                nonceBase64 = "nonce",
                sequenceNumber = 1L,
                localConversationId = convId
            )
        )
        assertFalse(
            db.conversationDao().clearPreviousSessionIfEligibleAtomic(
                handshakeDao = db.handshakeDao(),
                conversationId = convId,
                expectedPreviousPacketConvId = "5555555555555555",
                cutoffTimestampMs = 2000L
            )
        )

        // Delete pending S1 chunk -> now 7-day retirement succeeds and clears W_REQ_1 ACK!
        db.messageChunkDao().deleteChunksForAttempt("5555555555555555", "m_s1", "0001")
        assertTrue(
            db.conversationDao().clearPreviousSessionIfEligibleAtomic(
                handshakeDao = db.handshakeDao(),
                conversationId = convId,
                expectedPreviousPacketConvId = "5555555555555555",
                cutoffTimestampMs = 2000L
            )
        )
        assertNull(db.conversationDao().getConversationById(convId)!!.previousRequestId)
        assertNull(db.handshakeDao().getByRequestId("W_REQ_1")!!.ackPayload)

        // Seed ACK on W_REQ_2 and trigger KEY_CHANGED_ALERT -> MUST clear ALL ACK recovery including READY requests
        db.handshakeDao().insertOrUpdate(
            HandshakeEntity(
                requestId = "W_REQ_2",
                conversationId = convId,
                phoneNumber = "+967770000050",
                isIncoming = true,
                status = "READY",
                createdAt = 1000L,
                expiredAt = Long.MAX_VALUE,
                rejectedAt = null,
                ephemeralPrivateKeyBase64 = null,
                peerEphemeralPublicKeyBase64 = null,
                ackConfirmationKeyBase64 = b64(ByteArray(32) { 6 }),
                ackPayload = "WASL1:ACK:W_REQ_2:..."
            )
        )
        db.conversationDao().flagKeyChangedAlertAtomic(db.handshakeDao(), convId, "ALERT", 5000L)
        assertNull(db.handshakeDao().getByRequestId("W_REQ_2")!!.ackPayload)
        assertNull(db.handshakeDao().getByRequestId("W_REQ_2")!!.ackConfirmationKeyBase64)
    }

    @Test
    fun test_coordinator_duplicate_confirm1_after_s2_promotion_recovers_ack1_without_mutating_s1_or_s2() = runBlocking {
        val convId = "conv_coord_dup_c1"
        val phone = "+967770000060"
        val aliceIdB64 = b64(aliceIdentity.getPublicIdentityKey())
        Shadows.shadowOf(context as android.app.Application).grantPermissions(android.Manifest.permission.READ_PHONE_STATE)
        val subInfo = org.robolectric.shadows.ShadowSubscriptionManager.SubscriptionInfoBuilder.newBuilder()
            .setId(1)
            .setSimSlotIndex(0)
            .buildSubscriptionInfo()
        Shadows.shadowOf(context.getSystemService(android.telephony.SubscriptionManager::class.java))
            .setActiveSubscriptionInfoList(listOf(subInfo))

        // 1. Seed Bob READY(S1) in AUTO_SMS mode with ACK1 & K_conf1
        val kConf1 = ByteArray(32) { 0x31 }
        val (confirm1Pkt, _) = aliceHandshake.createConfirmPacket("W_S1_C1", kConf1)
        val transcript1 = bobHandshake.computeTranscriptHash(
            "W_S1_C1",
            aliceIdentity.getPublicIdentityKey(),
            ByteArray(32) { 0x41 },
            bobIdentity.getPublicIdentityKey(),
            ByteArray(32) { 0x42 }
        )
        val (_, ack1Payload) = bobHandshake.createAckPacket("W_S1_C1", kConf1, transcript1, confirm1Pkt.confirmationMac)
        db.conversationDao().insertOrUpdate(
            ConversationEntity(
                id = convId,
                contactName = "Alice",
                phoneNumber = phone,
                lastMessage = "READY",
                lastMessageTimestamp = 1000L,
                handshakeStatus = "READY",
                defaultSubscriptionId = 1,
                rejectedAt = null,
                currentRequestId = "W_S1_C1",
                peerIdentityKeyBase64 = aliceIdB64,
                sessionKeyBase64 = b64(ByteArray(32) { 1 }),
                inboundSessionKeyBase64 = b64(ByteArray(32) { 2 }),
                nextOutboundCounter = 5L,
                identityState = "PINNED_TOFU",
                sharedPacketConvId = "6666666666666666",
                handshakeMode = "AUTO_SMS"
            )
        )
        db.handshakeDao().insertNewStrict(
            HandshakeEntity(
                requestId = "W_S1_C1",
                conversationId = convId,
                phoneNumber = phone,
                isIncoming = true,
                status = "READY",
                createdAt = 1000L,
                expiredAt = Long.MAX_VALUE,
                rejectedAt = null,
                ephemeralPrivateKeyBase64 = null,
                peerEphemeralPublicKeyBase64 = b64(ByteArray(32) { 0x41 }),
                ourEphemeralPublicKeyBase64 = b64(ByteArray(32) { 0x42 }),
                peerIdentityKeyBase64 = aliceIdB64,
                isRekey = false,
                ackConfirmationKeyBase64 = b64(kConf1),
                ackPayload = ack1Payload,
                ackSendStatus = "SENT"
            )
        )

        // 2. Complete S2 promotion at Bob via HandshakeSessionCoordinator
        val init2 = aliceHandshake.createInitRequest(fixedTimestamp = 1700000020000L)
        val req2Id = init2.packet.requestId
        val coordinator = HandshakeSessionCoordinator(
            context = context,
            database = db,
            handshakeManager = bobHandshake,
            simCardManager = SimCardManager(context, db),
            smsSender = WaslSmsSender(context, db)
        )
        coordinator.handleIncomingHandshakePacket(init2.packet, phone)
        val acceptRes = coordinator.acceptIncomingRequest(convId, req2Id)
        assertTrue("acceptIncomingRequest failed: ${acceptRes.exceptionOrNull()?.stackTraceToString()}", acceptRes.isSuccess)
        val resp2Pkt = HandshakePacketCodec.decode(acceptRes.getOrThrow()) as HandshakePacket.Response
        assertTrue(bobIdentity.getPublicIdentityKey().contentEquals(resp2Pkt.identityPublicKey))
        val aliceConfirm2 = aliceHandshake.processResponse(
            packet = resp2Pkt
        )
        coordinator.handleIncomingHandshakePacket(aliceConfirm2.packet, phone)

        val convAfterS2 = db.conversationDao().getConversationById(convId)!!
        assertEquals(req2Id, convAfterS2.currentRequestId)
        assertEquals("W_S1_C1", convAfterS2.previousRequestId)
        val s2KeyBefore = convAfterS2.sessionKeyBase64
        val s2ConvBefore = convAfterS2.sharedPacketConvId
        val ack2Before = db.handshakeDao().getByRequestId(req2Id)!!.ackPayload
        assertNotNull(ack2Before)

        // 3. Clear ShadowSmsManager, then pass duplicate CONFIRM1 in AUTO_SMS after S2 promotion
        val shadowSmsManager = Shadows.shadowOf(SmsManager.getSmsManagerForSubscriptionId(1))
        shadowSmsManager.clearLastSentTextMessageParams()

        coordinator.handleIncomingHandshakePacket(confirm1Pkt, phone)

        // 4. Handshake is strictly MANUAL; verify ACK1 is NOT auto-dispatched via SmsManager
        val sentParams = shadowSmsManager.lastSentTextMessageParams
        assertNull("Handshake is strictly MANUAL; ACK1 must NOT be auto-dispatched via SmsManager", sentParams)

        // 5. Verify S1/S2 keys, counter, and stored ACK payloads remain intact for manual recovery
        val convAfterDup = db.conversationDao().getConversationById(convId)!!
        assertEquals(req2Id, convAfterDup.currentRequestId)
        assertEquals("W_S1_C1", convAfterDup.previousRequestId)
        assertEquals(s2KeyBefore, convAfterDup.sessionKeyBase64)
        assertEquals(s2ConvBefore, convAfterDup.sharedPacketConvId)
        assertEquals(1L, convAfterDup.nextOutboundCounter)

        val req1After = db.handshakeDao().getByRequestId("W_S1_C1")!!
        assertEquals(ack1Payload, req1After.ackPayload)
        assertEquals("SENT", req1After.ackSendStatus)
        assertEquals(ack2Before, db.handshakeDao().getByRequestId(req2Id)!!.ackPayload)
    }

    @Test
    fun test_coordinator_alice_ack2_promotes_to_ready_s2_and_rejects_invalid_ack() = runBlocking {
        val convId = "conv_alice_ack2"
        val phone = "+967770000070"
        val bobIdB64 = b64(bobIdentity.getPublicIdentityKey())

        // 1. Seed Alice READY(S1)
        val s1InKeyB64 = b64(ByteArray(32) { 0x51 })
        seedReadyS1Conversation(
            convId = convId,
            phone = phone,
            reqId = "W_ALICE_S1",
            sharedConvId = "7777777777777777",
            peerIdentityB64 = bobIdB64,
            isIncoming = false
        )
        db.conversationDao().update(
            db.conversationDao().getConversationById(convId)!!.copy(inboundSessionKeyBase64 = s1InKeyB64)
        )

        // 2. Alice initiates S2 -> Bob accepts -> Alice processes RESP2 -> AWAITING_ACK
        val aliceCoordinator = HandshakeSessionCoordinator(
            context = context,
            database = db,
            handshakeManager = aliceHandshake,
            simCardManager = SimCardManager(context, db),
            smsSender = WaslSmsSender(context, db)
        )
        // Switch Alice to MANUAL so startOutgoingHandshake & handleIncomingResponse don't invoke SmsManager
        db.conversationDao().updateHandshakeMode(convId, "MANUAL")

        val init2Res = aliceCoordinator.startOutgoingHandshake(convId, phone)
        assertTrue(init2Res.isSuccess)
        val init2Pkt = HandshakePacketCodec.decode(init2Res.getOrThrow()) as HandshakePacket.Init
        val req2Id = init2Pkt.requestId

        val bobResp2 = bobHandshake.acceptInitRequest(
            requestId = req2Id,
            peerIdentityKey = aliceIdentity.getPublicIdentityKey(),
            persistedPeerEphemeralKey = init2Pkt.ephemeralPublicKey,
            incomingPeerEphemeralKey = init2Pkt.ephemeralPublicKey
        )
        aliceCoordinator.handleIncomingHandshakePacket(bobResp2.packet, phone)

        val aliceBeforeAck = db.conversationDao().getConversationById(convId)!!
        assertEquals("READY", aliceBeforeAck.handshakeStatus)
        assertEquals("W_ALICE_S1", aliceBeforeAck.currentRequestId)
        assertEquals(req2Id, aliceBeforeAck.activeRekeyRequestId)
        assertEquals("AWAITING_ACK", aliceBeforeAck.activeRekeyStatus)

        // 3. Invalid ACK2 (tampered MAC) MUST NOT promote Alice to S2
        val badAck2 = HandshakePacket.Ack(req2Id, ByteArray(32) { 0x7F })
        aliceCoordinator.handleIncomingHandshakePacket(badAck2, phone)
        val aliceAfterBadAck = db.conversationDao().getConversationById(convId)!!
        assertEquals("W_ALICE_S1", aliceAfterBadAck.currentRequestId)
        assertEquals(req2Id, aliceAfterBadAck.activeRekeyRequestId)
        assertEquals("AWAITING_ACK", aliceAfterBadAck.activeRekeyStatus)
        assertNull(aliceAfterBadAck.previousRequestId)

        // 4. Valid ACK2 MUST promote Alice to READY(S2), archive S1 in previous*, and reset counter to 1
        val conf2Pkt = HandshakePacketCodec.decode(aliceBeforeAck.pendingRekeyPayload!!) as HandshakePacket.Confirm
        val transcript2 = bobHandshake.computeTranscriptHash(
            req2Id,
            aliceIdentity.getPublicIdentityKey(),
            init2Pkt.ephemeralPublicKey,
            bobIdentity.getPublicIdentityKey(),
            bobResp2.packet.ephemeralPublicKey
        )
        val (validAck2, _) = bobHandshake.createAckPacket(
            requestId = req2Id,
            confirmationKey = bobResp2.sessionKeys.confirmationKey,
            transcriptHash = transcript2,
            confirmMac = conf2Pkt.confirmationMac
        )
        aliceCoordinator.handleIncomingHandshakePacket(validAck2, phone)

        val aliceAfterAck2 = db.conversationDao().getConversationById(convId)!!
        assertEquals("READY", aliceAfterAck2.handshakeStatus)
        assertEquals(req2Id, aliceAfterAck2.currentRequestId)
        assertEquals(bobResp2.sharedPacketConvId, aliceAfterAck2.sharedPacketConvId)
        assertEquals(1L, aliceAfterAck2.nextOutboundCounter)
        assertEquals("W_ALICE_S1", aliceAfterAck2.previousRequestId)
        assertEquals("7777777777777777", aliceAfterAck2.previousSharedPacketConvId)
        assertEquals(s1InKeyB64, aliceAfterAck2.previousInboundSessionKeyBase64)
        assertNotNull(aliceAfterAck2.previousSessionRetiredAt)
        assertNull(aliceAfterAck2.activeRekeyRequestId)
        assertNull(aliceAfterAck2.activeRekeyStatus)
        assertEquals("READY", db.handshakeDao().getByRequestId(req2Id)!!.status)
    }

    @Test
    fun test_real_mid_transaction_rollback_after_first_update_succeeds() = runBlocking {
        val convId = "conv_mid_tx_rb"
        val peerKeyB64 = b64(bobIdentity.getPublicIdentityKey())
        seedReadyS1Conversation(
            convId = convId,
            phone = "+967770000080",
            reqId = "W_RB_S1",
            sharedConvId = "8888888888888888",
            peerIdentityB64 = peerKeyB64
        )
        db.handshakeDao().insertNewStrict(
            HandshakeEntity(
                requestId = "W_RB_S2",
                conversationId = convId,
                phoneNumber = "+967770000080",
                isIncoming = true,
                status = "PENDING_REKEY",
                createdAt = 2000L,
                expiredAt = Long.MAX_VALUE,
                rejectedAt = null,
                ephemeralPrivateKeyBase64 = null,
                peerEphemeralPublicKeyBase64 = b64(ByteArray(32) { 8 }),
                peerIdentityKeyBase64 = peerKeyB64,
                isRekey = true
            )
        )
        db.conversationDao().update(
            db.conversationDao().getConversationById(convId)!!.copy(pendingIncomingRekeyRequestId = "W_RB_S2")
        )
        db.conversationDao().promotePendingRekeyToAccepted(
            handshakeDao = db.handshakeDao(),
            conversationId = convId,
            rekeyRequestId = "W_RB_S2",
            ourEphemeralPublicKeyBase64 = b64(ByteArray(32) { 9 }),
            sharedPacketConvId = "9999999999999999",
            sessionKeyBase64 = b64(ByteArray(32) { 10 }),
            inboundSessionKeyBase64 = b64(ByteArray(32) { 11 }),
            pendingConfirmationKeyBase64 = b64(ByteArray(32) { 12 }),
            sendAttemptId = "att_rb",
            totalParts = 1,
            sendStatus = "SENT",
            payload = "WASL1:RESP:W_RB_S2:..."
        )

        // Inject a SQLite trigger so the FIRST update (handshake_requests -> READY + ACK2) succeeds,
        // and the SECOND update (conversations promotion) aborts mid-transaction.
        val sqliteDb = db.openHelper.writableDatabase
        sqliteDb.execSQL(
            """
            CREATE TEMP TRIGGER test_abort_conv_update
            BEFORE UPDATE ON conversations
            WHEN NEW.id = '$convId'
            BEGIN
                SELECT RAISE(ABORT, 'simulated_mid_tx_failure');
            END
            """.trimIndent()
        )
        try {
            db.conversationDao().promoteResponderRekeyToReadyWithAckAtomic(
                handshakeDao = db.handshakeDao(),
                conversationId = convId,
                rekeyRequestId = "W_RB_S2",
                peerIdentityKeyBase64 = peerKeyB64,
                ackConfirmationKeyBase64 = b64(ByteArray(32) { 12 }),
                ackSendAttemptId = "att_ack_rb",
                ackTotalParts = 1,
                ackSendStatus = "SENDING",
                ackPayload = "WASL1:ACK:W_RB_S2:...",
                lastMsg = "S2",
                timestamp = 5000L
            )
            fail("Expected mid-transaction SQLite abort")
        } catch (_: Exception) {
            // Expected SQLiteException from trigger
        } finally {
            sqliteDb.execSQL("DROP TRIGGER IF EXISTS test_abort_conv_update")
        }

        // Verify the first update on handshake_requests was completely rolled back!
        val req2After = db.handshakeDao().getByRequestId("W_RB_S2")!!
        assertEquals("ACCEPTED", req2After.status)
        assertNull(req2After.ackPayload)
        assertNull(req2After.ackConfirmationKeyBase64)

        val convAfter = db.conversationDao().getConversationById(convId)!!
        assertEquals("W_RB_S1", convAfter.currentRequestId)
        assertEquals("8888888888888888", convAfter.sharedPacketConvId)
        assertEquals("W_RB_S2", convAfter.activeRekeyRequestId)
        assertEquals("WAITING", convAfter.activeRekeyStatus)
        assertNull(convAfter.previousRequestId)
    }

    @Test
    fun test_late_sent_and_delivered_reports_for_old_attempt_do_not_affect_new_attempt_or_message() = runBlocking {
        val convId = "conv_old_attempt"
        val msgId = "msg_retry_1"
        val peerKeyB64 = b64(bobIdentity.getPublicIdentityKey())
        seedReadyS1Conversation(
            convId = convId,
            phone = "+967770000090",
            reqId = "W_ATT_S1",
            sharedConvId = "abababababababab",
            peerIdentityB64 = peerKeyB64
        )

        db.messageDao().insertStrict(
            MessageEntity(
                conversationId = convId,
                id = msgId,
                direction = "OUTGOING",
                content = "Retry Test",
                timestamp = 1000L,
                status = "FAILED",
                simSubscriptionId = null,
                totalParts = 2,
                deliveredParts = 0,
                nonceBase64 = null,
                attemptCount = 1,
                currentAttemptId = "0001",
                sessionPacketConvId = "abababababababab",
                handshakeRequestId = "W_ATT_S1"
            )
        )
        db.outboundAttemptDao().insert(
            OutboundAttemptEntity(
                conversationId = convId,
                messageId = msgId,
                attemptId = "0001",
                totalChunks = 2,
                status = "FAILED",
                sessionPacketConvId = "abababababababab",
                handshakeRequestId = "W_ATT_S1"
            )
        )

        // Start attempt 0002
        val (_, newAttemptId) = db.messageDao().reserveNextAttemptAtomic(convId, msgId)
        assertEquals("0002", newAttemptId)
        db.outboundAttemptDao().insert(
            OutboundAttemptEntity(
                conversationId = convId,
                messageId = msgId,
                attemptId = newAttemptId,
                totalChunks = 2,
                sentChunks = 0,
                deliveredChunks = 0,
                status = "SENDING",
                sessionPacketConvId = "abababababababab",
                handshakeRequestId = "W_ATT_S1"
            )
        )

        // Late SENT & DELIVERED reports arrive for old attempt 0001
        assertEquals(Pair(false, false), db.outboundAttemptDao().recordChunkSentAtomic(convId, msgId, "0001", 1))
        assertEquals(Pair(false, false), db.outboundAttemptDao().recordChunkDeliveredAtomic(convId, msgId, "0001", 1))
        assertEquals(0, db.messageDao().recordDeliveryReportForAttempt(convId, msgId, "0001"))

        // Verify attempt 0002 and parent message remain completely untouched
        val att2 = db.outboundAttemptDao().getAttempt(convId, msgId, "0002")!!
        assertEquals("SENDING", att2.status)
        assertEquals(0, att2.sentChunks)
        assertEquals(0, att2.deliveredChunks)

        val msgAfter = db.messageDao().getMessageByConversationAndId(convId, msgId)!!
        assertEquals("0002", msgAfter.currentAttemptId)
        assertEquals("SENDING", msgAfter.status)
        assertEquals(0, msgAfter.deliveredParts)
    }
}
