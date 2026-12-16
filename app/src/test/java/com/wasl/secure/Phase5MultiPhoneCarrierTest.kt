package com.wasl.secure

import android.Manifest
import android.app.Application
import android.content.Context
import android.net.Uri
import android.provider.ContactsContract
import android.telephony.SubscriptionManager
import android.util.Base64
import androidx.room.Room
import androidx.sqlite.db.SupportSQLiteDatabase
import androidx.sqlite.db.SupportSQLiteOpenHelper
import androidx.sqlite.db.framework.FrameworkSQLiteOpenHelperFactory
import com.wasl.secure.core.crypto.AesGcmCipher
import com.wasl.secure.core.crypto.IdentityManager
import com.wasl.secure.core.crypto.KeystoreManager
import com.wasl.secure.core.protocol.ChatMessageCodec
import com.wasl.secure.core.protocol.HandshakeManager
import com.wasl.secure.core.protocol.HandshakePacket
import com.wasl.secure.core.protocol.HandshakePacketCodec
import com.wasl.secure.core.util.YemenPhoneUtils
import com.wasl.secure.data.local.WaslDatabase
import com.wasl.secure.data.local.dao.MessageChunkDao
import com.wasl.secure.data.local.dao.ProcessChunkResult
import com.wasl.secure.data.local.entity.ConversationEntity
import com.wasl.secure.data.local.entity.HandshakeEntity
import com.wasl.secure.data.local.entity.MessageChunkEntity
import com.wasl.secure.data.local.entity.MessageEntity
import com.wasl.secure.data.local.entity.OutboundAttemptEntity
import com.wasl.secure.domain.model.HandshakeMode
import com.wasl.secure.domain.model.MessageStatus
import com.wasl.secure.domain.usecase.RetrySendMessageUseCase
import com.wasl.secure.domain.usecase.SendMessageUseCase
import com.wasl.secure.telephony.HandshakeSessionCoordinator
import com.wasl.secure.telephony.MessageChunkManager
import com.wasl.secure.telephony.SimCardManager
import com.wasl.secure.telephony.WaslSmsReceiver
import com.wasl.secure.telephony.WaslSmsSender
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows
import org.robolectric.annotation.Config
import org.robolectric.fakes.RoboCursor
import org.robolectric.shadows.ShadowContentResolver
import org.robolectric.shadows.ShadowSubscriptionManager
import java.io.File
import java.lang.reflect.InvocationTargetException
import java.nio.ByteBuffer
import kotlin.coroutines.Continuation
import kotlin.coroutines.intrinsics.suspendCoroutineUninterceptedOrReturn

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
class Phase5MultiPhoneCarrierTest {

    private lateinit var context: Context
    private lateinit var database: WaslDatabase
    private lateinit var simCardManager: SimCardManager
    private lateinit var subscriptionManager: SubscriptionManager

    @Before
    fun setup() {
        context = RuntimeEnvironment.getApplication()
        Shadows.shadowOf(context as Application).grantPermissions(
            Manifest.permission.READ_PHONE_STATE,
            Manifest.permission.READ_CONTACTS
        )
        subscriptionManager = context.getSystemService(Context.TELEPHONY_SUBSCRIPTION_SERVICE) as SubscriptionManager
        database = Room.inMemoryDatabaseBuilder(context, WaslDatabase::class.java)
            .allowMainThreadQueries()
            .build()
        simCardManager = SimCardManager(context, database)
    }

    @After
    fun tearDown() {
        database.close()
    }

    private fun setActiveSims(vararg sims: Triple<Int, String, String>) {
        val infos = sims.mapIndexed { idx, (subId, displayName, carrierName) ->
            ShadowSubscriptionManager.SubscriptionInfoBuilder.newBuilder()
                .setId(subId)
                .setSimSlotIndex(idx)
                .setDisplayName(displayName)
                .setCarrierName(carrierName)
                .buildSubscriptionInfo()
        }
        Shadows.shadowOf(subscriptionManager).setActiveSubscriptionInfoList(infos)
    }

    private fun attachDbToWaslApp(targetDb: WaslDatabase): WaslApplication {
        val app = context.applicationContext as WaslApplication
        WaslApplication::class.java.getDeclaredField("database").apply {
            isAccessible = true
            set(app, targetDb)
        }
        return app
    }

    private suspend fun invokeProcessIncomingEncryptedMessage(
        receiver: WaslSmsReceiver,
        app: WaslApplication,
        smsBody: String,
        fromPhone: String
    ) {
        val method = WaslSmsReceiver::class.java.getDeclaredMethod(
            "processIncomingEncryptedMessage",
            Context::class.java,
            WaslApplication::class.java,
            String::class.java,
            String::class.java,
            Continuation::class.java
        ).apply { isAccessible = true }

        suspendCoroutineUninterceptedOrReturn<Unit> { cont ->
            try {
                method.invoke(receiver, context, app, smsBody, fromPhone, cont)
            } catch (e: InvocationTargetException) {
                throw e.targetException
            }
        }
    }

    private fun encodeEncryptedSms(
        packetConvId: String,
        messageId: String,
        attemptId: String,
        sequenceNumber: Long,
        inboundKey: ByteArray,
        plainText: String
    ): String {
        val nonce = ByteBuffer.allocate(12).putInt(0x11223344).putLong(sequenceNumber).array()
        val plainBytes = plainText.toByteArray(Charsets.UTF_8)
        val aad = "$packetConvId:$messageId:$sequenceNumber:1/1".toByteArray(Charsets.UTF_8)
        val encrypted = AesGcmCipher.encrypt(inboundKey, nonce, plainBytes, aad)
        val packets = MessageChunkManager.fragmentCiphertext(
            conversationId = packetConvId,
            messageId = messageId,
            attemptId = attemptId,
            sequenceNumber = sequenceNumber,
            nonce = nonce,
            ciphertextWithTag = encrypted.ciphertextWithTag
        )
        return ChatMessageCodec.encode(packets.first())
    }

    @Test
    fun test_migration_4_5_drops_only_legacy_chunks_and_preserves_conversations_messages_and_keys() {
        val dbFile = File(context.cacheDir, "test_v4_to_v5_${System.nanoTime()}.db")
        if (dbFile.exists()) dbFile.delete()

        val helper = FrameworkSQLiteOpenHelperFactory().create(
            SupportSQLiteOpenHelper.Configuration.builder(context)
                .name(dbFile.absolutePath)
                .callback(object : SupportSQLiteOpenHelper.Callback(4) {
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
                                pendingConfirmTotalParts INTEGER NOT NULL,
                                pendingConfirmSentIndices TEXT NOT NULL,
                                sharedPacketConvId TEXT,
                                handshakeMode TEXT NOT NULL,
                                pendingHandshakeType TEXT,
                                pendingHandshakeSendAttemptId TEXT,
                                pendingHandshakeTotalParts INTEGER NOT NULL,
                                pendingHandshakeSentIndices TEXT NOT NULL,
                                pendingHandshakeSendStatus TEXT,
                                pendingHandshakePayload TEXT,
                                pendingIncomingRekeyRequestId TEXT,
                                activeRekeyRequestId TEXT,
                                activeRekeyStatus TEXT,
                                pendingRekeySharedPacketConvId TEXT,
                                pendingRekeySessionKeyBase64 TEXT,
                                pendingRekeyInboundSessionKeyBase64 TEXT,
                                pendingRekeyConfirmationKeyBase64 TEXT,
                                pendingRekeySendType TEXT,
                                pendingRekeySendAttemptId TEXT,
                                pendingRekeyTotalParts INTEGER NOT NULL,
                                pendingRekeySentIndices TEXT NOT NULL,
                                pendingRekeySendStatus TEXT,
                                pendingRekeyPayload TEXT,
                                previousRequestId TEXT,
                                previousSharedPacketConvId TEXT,
                                previousInboundSessionKeyBase64 TEXT,
                                previousSessionRetiredAt INTEGER
                            )
                        """.trimIndent())
                        db.execSQL("CREATE UNIQUE INDEX IF NOT EXISTS index_conversations_sharedPacketConvId ON conversations(sharedPacketConvId)")
                        db.execSQL("CREATE UNIQUE INDEX IF NOT EXISTS index_conversations_pendingRekeySharedPacketConvId ON conversations(pendingRekeySharedPacketConvId)")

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
                                sessionPacketConvId TEXT,
                                handshakeRequestId TEXT,
                                PRIMARY KEY(conversationId, id),
                                FOREIGN KEY(conversationId) REFERENCES conversations(id) ON DELETE CASCADE
                            )
                        """.trimIndent())
                        db.execSQL("CREATE INDEX IF NOT EXISTS index_messages_conversationId ON messages(conversationId)")
                        db.execSQL("CREATE INDEX IF NOT EXISTS index_messages_timestamp ON messages(timestamp)")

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
                                peerEphemeralPublicKeyBase64 TEXT,
                                ourEphemeralPublicKeyBase64 TEXT,
                                peerIdentityKeyBase64 TEXT,
                                peerInitTimestamp INTEGER,
                                peerInitSignatureBase64 TEXT,
                                rejectPacketTimestamp INTEGER,
                                rejectPayload TEXT,
                                rejectSendAttemptId TEXT,
                                rejectTotalParts INTEGER NOT NULL,
                                rejectSentIndices TEXT NOT NULL,
                                rejectSendStatus TEXT,
                                isRekey INTEGER NOT NULL,
                                ackConfirmationKeyBase64 TEXT,
                                ackPayload TEXT,
                                ackSendAttemptId TEXT,
                                ackTotalParts INTEGER NOT NULL,
                                ackSentIndices TEXT NOT NULL,
                                ackSendStatus TEXT
                            )
                        """.trimIndent())
                        db.execSQL("CREATE INDEX IF NOT EXISTS index_handshake_requests_conversationId ON handshake_requests(conversationId)")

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
                                sessionPacketConvId TEXT,
                                handshakeRequestId TEXT,
                                PRIMARY KEY(conversationId, messageId, attemptId),
                                FOREIGN KEY(conversationId, messageId) REFERENCES messages(conversationId, id) ON DELETE CASCADE
                            )
                        """.trimIndent())
                        db.execSQL("CREATE INDEX IF NOT EXISTS index_outbound_attempts_conv_msg ON outbound_attempts(conversationId, messageId)")

                        db.execSQL("""
                            CREATE TABLE IF NOT EXISTS sim_preferences (
                                phoneNumber TEXT NOT NULL PRIMARY KEY,
                                subscriptionId INTEGER NOT NULL,
                                updatedAt INTEGER NOT NULL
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
                                localConversationId TEXT NOT NULL,
                                isConflicted INTEGER NOT NULL,
                                PRIMARY KEY(conversationId, messageId, attemptId, chunkIndex)
                            )
                        """.trimIndent())
                        db.execSQL("CREATE INDEX IF NOT EXISTS index_pending_message_chunks_lookup ON pending_message_chunks(conversationId, messageId, attemptId)")
                        db.execSQL("CREATE INDEX IF NOT EXISTS index_pending_message_chunks_receivedAt ON pending_message_chunks(receivedAt)")
                        db.execSQL("CREATE INDEX IF NOT EXISTS index_pending_message_chunks_localConversationId ON pending_message_chunks(localConversationId)")

                        db.execSQL("""
                            INSERT INTO conversations VALUES (
                                'conv-v4-1', 'أحمد', '+967770000001', 'رسالة قديمة', 1000, 0,
                                'READY', 1, NULL, 'W_REQ_1', 'peer-ik', 'sk-1', 'ik-1', 5,
                                'PINNED_TOFU', NULL, NULL, 0, '',
                                '1122334455667788', 'MANUAL',
                                NULL, NULL, 0, '', NULL, NULL,
                                NULL, NULL, NULL,
                                NULL, NULL, NULL, NULL,
                                NULL, NULL, 0, '', NULL, NULL,
                                NULL, NULL, NULL, NULL
                            )
                        """.trimIndent())
                        db.execSQL("""
                            INSERT INTO messages VALUES (
                                'conv-v4-1', 'm1', 'OUTGOING', 'رسالة قديمة', 1000, 'DELIVERED',
                                1, 1, 1, 'nonce', 1, 1, '0001', 'cipher', '1122334455667788', 'W_REQ_1'
                            )
                        """.trimIndent())
                        db.execSQL("""
                            INSERT INTO handshake_requests VALUES (
                                'W_REQ_1', 'conv-v4-1', '+967770000001', 0, 'READY', 900, 999999, NULL,
                                NULL, 'eph-peer', 'eph-our', 'peer-ik', 900, 'sig',
                                NULL, NULL, NULL, 0, '', NULL,
                                0, 'kconf', 'ack-payload', NULL, 0, '', 'SENT'
                            )
                        """.trimIndent())
                        db.execSQL("""
                            INSERT INTO outbound_attempts VALUES (
                                'conv-v4-1', 'm1', '0001', 1, 1, 1, '1', '1',
                                'DELIVERED', 1000, '1122334455667788', 'W_REQ_1'
                            )
                        """.trimIndent())
                        db.execSQL("""
                            INSERT INTO pending_message_chunks VALUES (
                                '1122334455667788', 'legacy-chunk-msg', '0001', 1, 2,
                                'cGF5bG9hZA', 'bm9uY2U', 1, 1000, 'conv-v4-1', 0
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
            .addMigrations(WaslDatabase.MIGRATION_1_2, WaslDatabase.MIGRATION_2_3, WaslDatabase.MIGRATION_3_4, WaslDatabase.MIGRATION_4_5)
            .allowMainThreadQueries()
            .build()

        try {
            runBlocking {
                // Legacy pending chunks must be dropped
                assertTrue(migratedDb.messageChunkDao().getAllChunks().isEmpty())

                // Conversations, messages, and keys must be preserved
                val conv = migratedDb.conversationDao().getConversationById("conv-v4-1")!!
                assertEquals("READY", conv.handshakeStatus)
                assertEquals("sk-1", conv.sessionKeyBase64)
                assertEquals("peer-ik", conv.peerIdentityKeyBase64)
                val msg = migratedDb.messageDao().getMessageByConversationAndId("conv-v4-1", "m1")!!
                assertEquals("رسالة قديمة", msg.content)
                assertNull(msg.senderPhone)
                assertNull(msg.peerPhone)
                assertNull(msg.carrierName)

                val req = migratedDb.handshakeDao().getByRequestId("W_REQ_1")!!
                assertEquals("READY", req.status)
                assertEquals("peer-ik", req.peerIdentityKeyBase64)
                assertEquals("ack-payload", req.ackPayload)

                val attempt = migratedDb.outboundAttemptDao().getAttempt("conv-v4-1", "m1", "0001")!!
                assertEquals("DELIVERED", attempt.status)
                assertEquals("1122334455667788", attempt.sessionPacketConvId)
                assertEquals("W_REQ_1", attempt.handshakeRequestId)

                // New alternate-phone table & 5-column pending_message_chunks PK work seamlessly
                migratedDb.conversationAlternatePhoneDao().upsertVerifiedAlternatePhone(
                    conversationId = "conv-v4-1",
                    phoneNumber = "+967730000002",
                    comparableDigits = "730000002",
                    contactDisplayName = null,
                    verifiedAt = 2000L
                )
                assertEquals(1, migratedDb.conversationAlternatePhoneDao().getForConversation("conv-v4-1").size)
            }
        } finally {
            migratedDb.close()
            dbFile.delete()
        }
    }

    @Test
    fun test_yemen_carrier_classification_and_normalization() {
        assertEquals("Yemen Mobile", YemenPhoneUtils.classifyYemeniCarrier("+967770000001"))
        assertEquals("Yemen Mobile", YemenPhoneUtils.classifyYemeniCarrier("00967780000002"))
        assertEquals("YOU", YemenPhoneUtils.classifyYemeniCarrier("730000003"))
        assertEquals("YOU", YemenPhoneUtils.classifyYemeniCarrier("0730000004"))
        assertEquals("Sabafon", YemenPhoneUtils.classifyYemeniCarrier("+967 71-000-0005"))
        assertEquals("Y", YemenPhoneUtils.classifyYemeniCarrier("00967700000006"))
        assertNull(YemenPhoneUtils.classifyYemeniCarrier("+967790000007"))
        assertNull(YemenPhoneUtils.classifyYemeniCarrier("+15551234567"))
    }

    @Test
    fun test_chunk_senderKey_isolation_limits_and_attempt_eviction() = runBlocking {
        val dao = database.messageChunkDao()
        val packetConvId = "aaaaaaaaaaaaaaaa"

        // 1. Blank senderKey must be rejected
        val blankRes = dao.processAndCheckChunkAtomic(
            MessageChunkEntity(
                conversationId = packetConvId,
                messageId = "msg-blank",
                attemptId = "0001",
                senderKey = "",
                chunkIndex = 1,
                totalChunks = 1,
                chunkPayloadBase64 = "cGF5",
                nonceBase64 = "bm9u",
                sequenceNumber = 1L,
                localConversationId = "conv-1"
            ),
            verifiedSenderKeys = setOf("770000001")
        )
        assertTrue(blankRes is ProcessChunkResult.Conflicted)

        // 2. Two different senderKeys with identical (conversationId, messageId, attemptId) stay isolated
        val resA1 = dao.processAndCheckChunkAtomic(
            MessageChunkEntity(
                conversationId = packetConvId,
                messageId = "shared-msg",
                attemptId = "0001",
                senderKey = "770000001",
                chunkIndex = 1,
                totalChunks = 2,
                chunkPayloadBase64 = "QQ",
                nonceBase64 = "bm9u",
                sequenceNumber = 1L,
                localConversationId = "conv-1",
                senderPhone = "+967770000001"
            ),
            verifiedSenderKeys = setOf("770000001")
        )
        val resB1 = dao.processAndCheckChunkAtomic(
            MessageChunkEntity(
                conversationId = packetConvId,
                messageId = "shared-msg",
                attemptId = "0001",
                senderKey = "730000002",
                chunkIndex = 1,
                totalChunks = 2,
                chunkPayloadBase64 = "Qg",
                nonceBase64 = "bm9u",
                sequenceNumber = 1L,
                localConversationId = "conv-1",
                senderPhone = "+967730000002"
            ),
            verifiedSenderKeys = setOf("770000001")
        )
        assertTrue(resA1 is ProcessChunkResult.Incomplete)
        assertTrue(resB1 is ProcessChunkResult.Incomplete)

        // Completing sender A succeeds without poisoning by sender B
        val resA2 = dao.processAndCheckChunkAtomic(
            MessageChunkEntity(
                conversationId = packetConvId,
                messageId = "shared-msg",
                attemptId = "0001",
                senderKey = "770000001",
                chunkIndex = 2,
                totalChunks = 2,
                chunkPayloadBase64 = "QTI",
                nonceBase64 = "bm9u",
                sequenceNumber = 1L,
                localConversationId = "conv-1",
                senderPhone = "+967770000001"
            ),
            verifiedSenderKeys = setOf("770000001")
        )
        assertTrue(resA2 is ProcessChunkResult.Complete)

        // 3. Unverified cap (50) returns CapacityExceeded when filled with complete undrained attempts & never evicts verified chunks
        for (i in 1..25) {
            dao.processAndCheckChunkAtomic(
                MessageChunkEntity(
                    conversationId = packetConvId,
                    messageId = "uv-msg-$i",
                    attemptId = "0001",
                    senderKey = "710000003",
                    chunkIndex = 1,
                    totalChunks = 2,
                    chunkPayloadBase64 = "MQ",
                    nonceBase64 = "bm9u",
                    sequenceNumber = i.toLong(),
                    localConversationId = "conv-cap",
                    senderPhone = "+967710000003"
                ),
                verifiedSenderKeys = setOf("770000001")
            )
            dao.processAndCheckChunkAtomic(
                MessageChunkEntity(
                    conversationId = packetConvId,
                    messageId = "uv-msg-$i",
                    attemptId = "0001",
                    senderKey = "710000003",
                    chunkIndex = 2,
                    totalChunks = 2,
                    chunkPayloadBase64 = "Mg",
                    nonceBase64 = "bm9u",
                    sequenceNumber = i.toLong(),
                    localConversationId = "conv-cap",
                    senderPhone = "+967710000003"
                ),
                verifiedSenderKeys = setOf("770000001")
            )
        }
        val capExceeded = dao.processAndCheckChunkAtomic(
            MessageChunkEntity(
                conversationId = packetConvId,
                messageId = "uv-overflow",
                attemptId = "0001",
                senderKey = "710000003",
                chunkIndex = 1,
                totalChunks = 1,
                chunkPayloadBase64 = "T1Y",
                nonceBase64 = "bm9u",
                sequenceNumber = 99L,
                localConversationId = "conv-cap",
                senderPhone = "+967710000003"
            ),
            verifiedSenderKeys = setOf("770000001")
        )
        assertTrue(capExceeded is ProcessChunkResult.CapacityExceeded)
        // Verified sender chunks in conv-1 remain untouched
        assertEquals(2, dao.getChunksForAttemptBySender(packetConvId, "shared-msg", "0001", "770000001").size)

        // 4. Attempt-level eviction of incomplete unverified attempt (50 incomplete chunks -> evicts oldest attempt as a whole)
        for (i in 1..25) {
            for (idx in 1..2) {
                dao.processAndCheckChunkAtomic(
                    MessageChunkEntity(
                        conversationId = packetConvId,
                        messageId = "uv-inc-$i",
                        attemptId = "0001",
                        senderKey = "710000003",
                        chunkIndex = idx,
                        totalChunks = 3, // incomplete (needs 3)
                        chunkPayloadBase64 = "P$idx",
                        nonceBase64 = "bm9u",
                        sequenceNumber = i.toLong(),
                        receivedAt = 1000L + i,
                        localConversationId = "conv-evict",
                        senderPhone = "+967710000003"
                    ),
                    verifiedSenderKeys = setOf("770000001")
                )
            }
        }
        val afterEvict = dao.processAndCheckChunkAtomic(
            MessageChunkEntity(
                conversationId = packetConvId,
                messageId = "uv-inc-new",
                attemptId = "0001",
                senderKey = "710000003",
                chunkIndex = 1,
                totalChunks = 2,
                chunkPayloadBase64 = "TkVX",
                nonceBase64 = "bm9u",
                sequenceNumber = 26L,
                receivedAt = 2000L,
                localConversationId = "conv-evict",
                senderPhone = "+967710000003"
            ),
            verifiedSenderKeys = setOf("770000001")
        )
        assertTrue(afterEvict is ProcessChunkResult.Incomplete)
        assertTrue(dao.getChunksForAttemptBySender(packetConvId, "uv-inc-1", "0001", "710000003").isEmpty())

        // 5. MAX_AMBIGUOUS_CHUNKS = 100 cap (localConversationId = "")
        val ambPacketConv = "bbbbbbbbbbbbbbbb"
        for (i in 1..50) {
            for (idx in 1..2) {
                dao.processAndCheckChunkAtomic(
                    MessageChunkEntity(
                        conversationId = ambPacketConv,
                        messageId = "amb-$i",
                        attemptId = "0001",
                        senderKey = "700000004",
                        chunkIndex = idx,
                        totalChunks = 2,
                        chunkPayloadBase64 = "Q$idx",
                        nonceBase64 = "bm9u",
                        sequenceNumber = i.toLong(),
                        localConversationId = "",
                        senderPhone = "+967700000004"
                    ),
                    verifiedSenderKeys = emptySet()
                )
            }
        }
        val ambOverflow = dao.processAndCheckChunkAtomic(
            MessageChunkEntity(
                conversationId = ambPacketConv,
                messageId = "amb-overflow",
                attemptId = "0001",
                senderKey = "700000004",
                chunkIndex = 1,
                totalChunks = 1,
                chunkPayloadBase64 = "T1Y",
                nonceBase64 = "bm9u",
                sequenceNumber = 51L,
                localConversationId = "",
                senderPhone = "+967700000004"
            ),
            verifiedSenderKeys = emptySet()
        )
        assertTrue(ambOverflow is ProcessChunkResult.CapacityExceeded)

        // 6. Unverified sender cannot evict verified sender's incomplete chunks at MAX_CHUNKS_PER_CONVERSATION (200)
        val conv200 = "conv-200-verified"
        for (i in 1..100) {
            for (idx in 1..2) {
                dao.processAndCheckChunkAtomic(
                    MessageChunkEntity(
                        conversationId = packetConvId,
                        messageId = "ver-$i",
                        attemptId = "0001",
                        senderKey = "770000001",
                        chunkIndex = idx,
                        totalChunks = 3, // incomplete
                        chunkPayloadBase64 = "V$idx",
                        nonceBase64 = "bm9u",
                        sequenceNumber = i.toLong(),
                        localConversationId = conv200,
                        senderPhone = "+967770000001"
                    ),
                    verifiedSenderKeys = setOf("770000001")
                )
            }
        }
        val unverifiedBlocked = dao.processAndCheckChunkAtomic(
            MessageChunkEntity(
                conversationId = packetConvId,
                messageId = "uv-blocked",
                attemptId = "0001",
                senderKey = "710000003",
                chunkIndex = 1,
                totalChunks = 2,
                chunkPayloadBase64 = "Qkw",
                nonceBase64 = "bm9u",
                sequenceNumber = 201L,
                localConversationId = conv200,
                senderPhone = "+967710000003"
            ),
            verifiedSenderKeys = setOf("770000001")
        )
        assertTrue(unverifiedBlocked is ProcessChunkResult.CapacityExceeded)
        assertEquals(200, dao.getChunkCountForLocalConversation(conv200))
    }

    @Test
    fun test_waslSmsReceiver_binds_alternate_phone_atomically_only_after_gcm_verification() = runBlocking {
        val app = attachDbToWaslApp(database)
        val receiver = WaslSmsReceiver()
        val inboundKey = ByteArray(32) { 0x2A }
        val inboundKeyB64 = Base64.encodeToString(inboundKey, Base64.NO_WRAP)
        val dummyKeyB64 = Base64.encodeToString(ByteArray(32) { 0x11 }, Base64.NO_WRAP)
        val packetConvId = "1234567890abcdef"

        database.conversationDao().insertOrUpdate(
            ConversationEntity(
                id = "conv-alt-rx",
                contactName = "أحمد",
                phoneNumber = "+967770000001",
                lastMessage = null,
                lastMessageTimestamp = 1000L,
                handshakeStatus = "READY",
                defaultSubscriptionId = 1,
                rejectedAt = null,
                currentRequestId = "W1111222233334444",
                peerIdentityKeyBase64 = dummyKeyB64,
                sessionKeyBase64 = dummyKeyB64,
                inboundSessionKeyBase64 = inboundKeyB64,
                nextOutboundCounter = 1L,
                identityState = "PINNED_TOFU",
                sharedPacketConvId = packetConvId,
                handshakeMode = HandshakeMode.MANUAL.name
            )
        )

        // Seed an independent sibling chunk from another senderKey with the SAME messageId to verify 4-part deletion isolation
        database.messageChunkDao().insertChunk(
            MessageChunkEntity(
                conversationId = packetConvId,
                messageId = "a1b2c3d4e5f60001",
                attemptId = "0001",
                senderKey = "770000001",
                chunkIndex = 1,
                totalChunks = 2,
                chunkPayloadBase64 = "c2libGluZw",
                nonceBase64 = "bm9uY2UxMjM0NTY",
                sequenceNumber = 9L,
                localConversationId = "conv-alt-rx",
                senderPhone = "+967770000001"
            )
        )

        // 1. Valid encrypted message from alternate number YOU (+967730000002)
        val validSms = encodeEncryptedSms(
            packetConvId = packetConvId,
            messageId = "a1b2c3d4e5f60001",
            attemptId = "0001",
            sequenceNumber = 1L,
            inboundKey = inboundKey,
            plainText = "مرحباً من شريحة يو"
        )
        invokeProcessIncomingEncryptedMessage(receiver, app, validSms, "+967730000002")

        val storedMsgs = database.messageDao().getMessagesForConversation("conv-alt-rx").first()
        assertEquals(1, storedMsgs.size)
        assertEquals("+967730000002", storedMsgs.first().senderPhone)
        assertEquals("YOU", storedMsgs.first().carrierName)
        assertNull(storedMsgs.first().peerPhone)

        // Alternate phone must now be bound, consumed chunks deleted, and sibling attempt untouched
        val altPhones = database.conversationAlternatePhoneDao().getForConversation("conv-alt-rx")
        assertEquals(1, altPhones.size)
        assertEquals("730000002", altPhones.first().comparableDigits)
        assertTrue(database.messageChunkDao().getChunksForAttemptBySender(packetConvId, "a1b2c3d4e5f60001", "0001", "730000002").isEmpty())
        assertEquals(1, database.messageChunkDao().getChunksForAttemptBySender(packetConvId, "a1b2c3d4e5f60001", "0001", "770000001").size)

        // 2. Forged/wrong-key message from unknown Sabafon number (+967710000003) must NOT bind
        val forgedSms = encodeEncryptedSms(
            packetConvId = packetConvId,
            messageId = "a1b2c3d4e5f60002",
            attemptId = "0001",
            sequenceNumber = 2L,
            inboundKey = ByteArray(32) { 0x7F },
            plainText = "رسالة مزورة"
        )
        invokeProcessIncomingEncryptedMessage(receiver, app, forgedSms, "+967710000003")

        assertNull(database.conversationAlternatePhoneDao().getByConversationAndDigits("conv-alt-rx", "710000003"))
        assertTrue(database.messageChunkDao().getChunksForAttemptBySender(packetConvId, "a1b2c3d4e5f60002", "0001", "710000003").isEmpty())

        // 3. KEY_CHANGED_ALERT conversation must reject even valid-key SMS and NEVER bind alternate phone
        val alertPacketConvId = "0011223344556677"
        database.conversationDao().insertOrUpdate(
            ConversationEntity(
                id = "conv-alert-rx",
                contactName = "تنبيه",
                phoneNumber = "+967770000050",
                lastMessage = null,
                lastMessageTimestamp = 1000L,
                handshakeStatus = "KEY_CHANGED_ALERT",
                defaultSubscriptionId = 1,
                rejectedAt = null,
                currentRequestId = "W1111222233335555",
                peerIdentityKeyBase64 = dummyKeyB64,
                sessionKeyBase64 = dummyKeyB64,
                inboundSessionKeyBase64 = inboundKeyB64,
                nextOutboundCounter = 1L,
                identityState = "KEY_CHANGED_ALERT",
                sharedPacketConvId = alertPacketConvId,
                handshakeMode = HandshakeMode.MANUAL.name
            )
        )
        val alertSms = encodeEncryptedSms(
            packetConvId = alertPacketConvId,
            messageId = "a1b2c3d4e5f60003",
            attemptId = "0001",
            sequenceNumber = 1L,
            inboundKey = inboundKey,
            plainText = "رسالة مرفوضة"
        )
        invokeProcessIncomingEncryptedMessage(receiver, app, alertSms, "+967730000099")
        assertTrue(database.messageDao().getMessagesForConversation("conv-alert-rx").first().isEmpty())
        assertNull(database.conversationAlternatePhoneDao().getByConversationAndDigits("conv-alert-rx", "730000099"))
    }

    @Test
    fun test_multi_candidate_previousSharedPacketConvId_and_rekey_s1_s2_ack2_with_restart() = runBlocking {
        val dbFile = File(context.cacheDir, "test_rekey_restart_${System.nanoTime()}.db")
        if (dbFile.exists()) dbFile.delete()
        val diskDb = Room.databaseBuilder(context, WaslDatabase::class.java, dbFile.absolutePath)
            .allowMainThreadQueries()
            .build()

        try {
            val app = attachDbToWaslApp(diskDb)
            val receiver = WaslSmsReceiver()

            // A) Multi-candidate previousSharedPacketConvId test
            val prevPacketConvId = "9999888877776666"
            val keyConvA = ByteArray(32) { 0x31 }
            val keyConvB = ByteArray(32) { 0x42 }
            val dummyKeyB64 = Base64.encodeToString(ByteArray(32) { 0x05 }, Base64.NO_WRAP)

            diskDb.conversationDao().insertOrUpdate(
                ConversationEntity(
                    id = "conv-prev-a",
                    contactName = "مرشح أ",
                    phoneNumber = "+967770000010",
                    lastMessage = null,
                    lastMessageTimestamp = 1000L,
                    handshakeStatus = "READY",
                    defaultSubscriptionId = 1,
                    rejectedAt = null,
                    currentRequestId = "W_CURR_A",
                    peerIdentityKeyBase64 = dummyKeyB64,
                    sessionKeyBase64 = dummyKeyB64,
                    inboundSessionKeyBase64 = dummyKeyB64,
                    identityState = "PINNED_TOFU",
                    sharedPacketConvId = "aaaa111122223333",
                    previousRequestId = "W_PREV_A",
                    previousSharedPacketConvId = prevPacketConvId,
                    previousInboundSessionKeyBase64 = Base64.encodeToString(keyConvA, Base64.NO_WRAP),
                    previousSessionRetiredAt = System.currentTimeMillis(),
                    handshakeMode = HandshakeMode.MANUAL.name
                )
            )
            diskDb.conversationDao().insertOrUpdate(
                ConversationEntity(
                    id = "conv-prev-b",
                    contactName = "مرشح ب",
                    phoneNumber = "+967770000011",
                    lastMessage = null,
                    lastMessageTimestamp = 1000L,
                    handshakeStatus = "READY",
                    defaultSubscriptionId = 1,
                    rejectedAt = null,
                    currentRequestId = "W_CURR_B",
                    peerIdentityKeyBase64 = dummyKeyB64,
                    sessionKeyBase64 = dummyKeyB64,
                    inboundSessionKeyBase64 = dummyKeyB64,
                    identityState = "PINNED_TOFU",
                    sharedPacketConvId = "bbbb111122223333",
                    previousRequestId = "W_PREV_B",
                    previousSharedPacketConvId = prevPacketConvId,
                    previousInboundSessionKeyBase64 = Base64.encodeToString(keyConvB, Base64.NO_WRAP),
                    previousSessionRetiredAt = System.currentTimeMillis(),
                    handshakeMode = HandshakeMode.MANUAL.name
                )
            )

            val prevSmsForB = encodeEncryptedSms(
                packetConvId = prevPacketConvId,
                messageId = "b1b2c3d4e5f60001",
                attemptId = "0001",
                sequenceNumber = 1L,
                inboundKey = keyConvB,
                plainText = "رسالة S1 متأخرة لمرشح ب"
            )
            invokeProcessIncomingEncryptedMessage(receiver, app, prevSmsForB, "+967700000004")

            assertTrue(diskDb.messageDao().getMessagesForConversation("conv-prev-a").first().isEmpty())
            assertNull(diskDb.conversationAlternatePhoneDao().getByConversationAndDigits("conv-prev-a", "700000004"))
            val msgsB = diskDb.messageDao().getMessagesForConversation("conv-prev-b").first()
            assertEquals(1, msgsB.size)
            assertEquals("Y", msgsB.first().carrierName)
            assertNotNull(diskDb.conversationAlternatePhoneDao().getByConversationAndDigits("conv-prev-b", "700000004"))

            // B) Early S2 chunks from alternate phone buffered before ACK2, surviving DB close/reopen, then drained after ACK2
            val aliceId = IdentityManager(context, KeystoreManager())
            val aliceHs = HandshakeManager(aliceId)
            val s2InKey = ByteArray(32) { 0x55 }
            val s2PacketConvId = "2222333344445555"
            val s2ReqId = "W1122334455667788"
            val kConf2 = ByteArray(32) { 0x66 }
            val ourEphPub = ByteArray(32) { 0x71 }
            val peerEphPub = ByteArray(32) { 0x72 }
            val peerIdPub = ByteArray(32) { 0x73 }

            diskDb.conversationDao().insertOrUpdate(
                ConversationEntity(
                    id = "conv-s2-drain",
                    contactName = "سعيد",
                    phoneNumber = "+967710000020",
                    lastMessage = null,
                    lastMessageTimestamp = 1000L,
                    handshakeStatus = "READY",
                    defaultSubscriptionId = 1,
                    rejectedAt = null,
                    currentRequestId = "W_S1_CURR",
                    peerIdentityKeyBase64 = Base64.encodeToString(peerIdPub, Base64.NO_WRAP),
                    sessionKeyBase64 = dummyKeyB64,
                    inboundSessionKeyBase64 = dummyKeyB64,
                    identityState = "PINNED_TOFU",
                    sharedPacketConvId = "1111000011110000",
                    activeRekeyRequestId = s2ReqId,
                    activeRekeyStatus = "AWAITING_ACK",
                    pendingRekeySharedPacketConvId = s2PacketConvId,
                    pendingRekeySessionKeyBase64 = dummyKeyB64,
                    pendingRekeyInboundSessionKeyBase64 = Base64.encodeToString(s2InKey, Base64.NO_WRAP),
                    pendingRekeyConfirmationKeyBase64 = Base64.encodeToString(kConf2, Base64.NO_WRAP),
                    handshakeMode = HandshakeMode.MANUAL.name
                )
            )
            diskDb.handshakeDao().insertNewStrict(
                HandshakeEntity(
                    requestId = s2ReqId,
                    conversationId = "conv-s2-drain",
                    phoneNumber = "+967710000020",
                    isIncoming = false,
                    status = "AWAITING_ACK",
                    createdAt = 1000L,
                    expiredAt = Long.MAX_VALUE,
                    rejectedAt = null,
                    ephemeralPrivateKeyBase64 = Base64.encodeToString(ByteArray(32) { 0x70 }, Base64.NO_WRAP),
                    peerEphemeralPublicKeyBase64 = Base64.encodeToString(peerEphPub, Base64.NO_WRAP),
                    ourEphemeralPublicKeyBase64 = Base64.encodeToString(ourEphPub, Base64.NO_WRAP),
                    peerIdentityKeyBase64 = Base64.encodeToString(peerIdPub, Base64.NO_WRAP),
                    isRekey = true
                )
            )

            val earlyS2Sms = encodeEncryptedSms(
                packetConvId = s2PacketConvId,
                messageId = "c1b2c3d4e5f60001",
                attemptId = "0001",
                sequenceNumber = 1L,
                inboundKey = s2InKey,
                plainText = "رسالة S2 مبكرة من رقم بديل"
            )
            invokeProcessIncomingEncryptedMessage(receiver, app, earlyS2Sms, "+967730000005")

            // Before ACK2: must be buffered ONLY, not decrypted and not bound
            assertTrue(diskDb.messageDao().getMessagesForConversation("conv-s2-drain").first().isEmpty())
            assertNull(diskDb.conversationAlternatePhoneDao().getByConversationAndDigits("conv-s2-drain", "730000005"))

            // Simulate app restart by closing & reopening database
            diskDb.close()
            val reopenedDb = Room.databaseBuilder(context, WaslDatabase::class.java, dbFile.absolutePath)
                .allowMainThreadQueries()
                .build()
            try {
                val coordinator = HandshakeSessionCoordinator(
                    context = context,
                    database = reopenedDb,
                    handshakeManager = aliceHs,
                    simCardManager = SimCardManager(context, reopenedDb),
                    smsSender = WaslSmsSender(context, reopenedDb)
                )
                val transcript2 = aliceHs.computeTranscriptHash(
                    s2ReqId,
                    aliceHs.getPublicIdentityKey(),
                    ourEphPub,
                    peerIdPub,
                    peerEphPub
                )
                val (confirm2Pkt, _) = aliceHs.createConfirmPacket(s2ReqId, kConf2)
                val (ack2Pkt, _) = aliceHs.createAckPacket(s2ReqId, kConf2, transcript2, confirm2Pkt.confirmationMac)
                coordinator.handleIncomingHandshakePacket(ack2Pkt, "+967710000020")

                val drainedMsgs = reopenedDb.messageDao().getMessagesForConversation("conv-s2-drain").first()
                assertEquals(1, drainedMsgs.size)
                assertEquals("رسالة S2 مبكرة من رقم بديل", drainedMsgs.first().content)
                assertEquals("+967730000005", drainedMsgs.first().senderPhone)
                assertEquals("YOU", drainedMsgs.first().carrierName)
                assertNotNull(reopenedDb.conversationAlternatePhoneDao().getByConversationAndDigits("conv-s2-drain", "730000005"))
                assertTrue(reopenedDb.messageChunkDao().getChunksForAttemptBySender(s2PacketConvId, "c1b2c3d4e5f60001", "0001", "730000005").isEmpty())
            } finally {
                reopenedDb.close()
            }
        } finally {
            if (diskDb.isOpen) diskDb.close()
            dbFile.delete()
        }
    }

    @Test
    fun test_send_retry_carrier_and_phoneLookup() = runBlocking {
        // 1. PhoneLookup with Robolectric MatrixCursor
        val shadowResolver: ShadowContentResolver = Shadows.shadowOf(context.contentResolver)
        val lookupUri = Uri.withAppendedPath(ContactsContract.PhoneLookup.CONTENT_FILTER_URI, Uri.encode("+967770000099"))
        val cursor = RoboCursor().apply {
            setColumnNames(listOf(ContactsContract.PhoneLookup.DISPLAY_NAME))
            setResults(arrayOf(arrayOf<Any?>("سعيد اليمن")))
        }
        shadowResolver.setCursor(lookupUri, cursor)
        assertEquals("سعيد اليمن", YemenPhoneUtils.lookupContactDisplayName(context, "+967770000099"))
        assertNull(YemenPhoneUtils.lookupContactDisplayName(context, "+967730000088"))

        // 2. Reliable vs generic outgoing carrierName + alternate phone preferredSubscriptionId + retry preservation
        setActiveSims(
            Triple(1, "SIM 1", "شبكة خلوية"), // Generic/unreliable -> must store null
            Triple(2, "SIM 2", "YOU")         // Reliable carrier -> must store "YOU"
        )
        val dummyKeyB64 = Base64.encodeToString(ByteArray(32) { 7 }, Base64.NO_WRAP)
        database.conversationDao().insertOrUpdate(
            ConversationEntity(
                id = "conv-send-p5",
                contactName = "أحمد",
                phoneNumber = "+967770000001",
                lastMessage = null,
                lastMessageTimestamp = 1000L,
                handshakeStatus = "READY",
                defaultSubscriptionId = 1,
                rejectedAt = null,
                currentRequestId = "W1111222233334444",
                peerIdentityKeyBase64 = dummyKeyB64,
                sessionKeyBase64 = dummyKeyB64,
                inboundSessionKeyBase64 = dummyKeyB64,
                nextOutboundCounter = 1L,
                identityState = "PINNED_TOFU",
                sharedPacketConvId = "fedcba9876543210",
                handshakeMode = HandshakeMode.MANUAL.name
            )
        )
        database.conversationAlternatePhoneDao().upsertVerifiedAlternatePhone(
            conversationId = "conv-send-p5",
            phoneNumber = "+967730000002",
            comparableDigits = "730000002",
            contactDisplayName = null,
            verifiedAt = 1000L
        )
        database.conversationAlternatePhoneDao().updatePreferredSubscriptionId("conv-send-p5", "730000002", 2)

        val dispatchedTargets = mutableListOf<String>()
        var failNextDispatch = false
        val smsSender = WaslSmsSender(
            context = context,
            database = database,
            simCardManager = simCardManager,
            sendSmsPart = { _, dst, _, _, _ ->
                dispatchedTargets.add(dst)
                if (failNextDispatch) throw RuntimeException("Simulated failure")
            }
        )
        val sendUseCase = SendMessageUseCase(smsSender, simCardManager, database)
        val retryUseCase = RetrySendMessageUseCase(smsSender, database)

        // Send to primary on SIM 1 (generic "شبكة خلوية") -> carrierName must be null (no guessing)
        val resPrimary = sendUseCase("conv-send-p5", "على الأساسي", "+967770000001", requestedSubId = 1)
        assertTrue(resPrimary.isSuccess)
        val primaryMsg = database.messageDao().getMessageByConversationAndId("conv-send-p5", resPrimary.getOrThrow())!!
        assertEquals("+967770000001", primaryMsg.peerPhone)
        assertNull(primaryMsg.carrierName)

        // Send to alternate phone with requestedSubId = null -> uses preferredSubscriptionId (2 -> "YOU") and fails dispatch
        failNextDispatch = true
        val resAltFail = sendUseCase("conv-send-p5", "على البديل", "+967730000002", requestedSubId = null)
        assertTrue(resAltFail.isFailure)
        val msgsAfterFail = database.messageDao().getMessagesForConversation("conv-send-p5").first()
        val failedAltMsg = msgsAfterFail.first { it.peerPhone == "+967730000002" }
        assertEquals(MessageStatus.FAILED.name, failedAltMsg.status)
        assertEquals(2, failedAltMsg.simSubscriptionId)
        assertEquals("YOU", failedAltMsg.carrierName)

        // Retry with conversation primary phone passed as fallback arg -> must still dispatch to original peerPhone (+967730000002) & SIM 2
        failNextDispatch = false
        dispatchedTargets.clear()
        val retryRes = retryUseCase("conv-send-p5", failedAltMsg.id, "+967770000001")
        assertTrue(retryRes.isSuccess)
        assertEquals(listOf("+967730000002"), dispatchedTargets)
    }
}
