package com.wasl.secure.data.local

import android.content.Context
import androidx.room.Database
import androidx.room.Room
import androidx.room.RoomDatabase
import androidx.room.migration.Migration
import androidx.sqlite.db.SupportSQLiteDatabase
import com.wasl.secure.data.local.dao.ConversationAlternatePhoneDao
import com.wasl.secure.data.local.dao.ConversationDao
import com.wasl.secure.data.local.dao.HandshakeDao
import com.wasl.secure.data.local.dao.MessageChunkDao
import com.wasl.secure.data.local.dao.MessageDao
import com.wasl.secure.data.local.dao.OutboundAttemptDao
import com.wasl.secure.data.local.entity.ConversationAlternatePhoneEntity
import com.wasl.secure.data.local.entity.ConversationEntity
import com.wasl.secure.data.local.entity.HandshakeEntity
import com.wasl.secure.data.local.entity.MessageChunkEntity
import com.wasl.secure.data.local.entity.MessageEntity
import com.wasl.secure.data.local.entity.OutboundAttemptEntity
import com.wasl.secure.data.local.entity.SimPreferenceEntity
import net.sqlcipher.database.SupportFactory

@Database(
    entities = [
        ConversationEntity::class,
        ConversationAlternatePhoneEntity::class,
        MessageEntity::class,
        HandshakeEntity::class,
        SimPreferenceEntity::class,
        MessageChunkEntity::class,
        OutboundAttemptEntity::class
    ],
    version = 5,
    exportSchema = false
)
abstract class WaslDatabase : RoomDatabase() {

    abstract fun conversationDao(): ConversationDao
    abstract fun conversationAlternatePhoneDao(): ConversationAlternatePhoneDao
    abstract fun messageDao(): MessageDao
    abstract fun handshakeDao(): HandshakeDao
    abstract fun messageChunkDao(): MessageChunkDao
    abstract fun outboundAttemptDao(): OutboundAttemptDao

    companion object {
        const val DATABASE_NAME = "wasl_encrypted.db"

        @Volatile
        private var INSTANCE: WaslDatabase? = null

        /**
         * Safe migration from Version 1 to Version 2:
         * - Rebuilds pending_message_chunks with composite PK (conversationId, messageId, attemptId, chunkIndex).
         * - Rebuilds messages with composite PK (conversationId, id) and adds attempt tracking + ciphertextBase64.
         * - Creates outbound_attempts table with composite PK (conversationId, messageId, attemptId) and index tracking.
         * - Strictly preserves all existing data without data loss.
         */
        val MIGRATION_1_2 = object : Migration(1, 2) {
            override fun migrate(db: SupportSQLiteDatabase) {
                // 1. Rebuild pending_message_chunks with composite PK
                db.execSQL("""
                    CREATE TABLE IF NOT EXISTS pending_message_chunks_new (
                        conversationId TEXT NOT NULL,
                        messageId TEXT NOT NULL,
                        attemptId TEXT NOT NULL DEFAULT '0001',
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
                    INSERT INTO pending_message_chunks_new (
                        conversationId, messageId, attemptId, chunkIndex, totalChunks,
                        chunkPayloadBase64, nonceBase64, sequenceNumber, receivedAt
                    )
                    SELECT
                        conversationId, messageId, '0001', chunkIndex, totalChunks,
                        chunkPayloadBase64, nonceBase64, sequenceNumber, receivedAt
                    FROM pending_message_chunks
                """.trimIndent())

                db.execSQL("DROP TABLE pending_message_chunks")
                db.execSQL("ALTER TABLE pending_message_chunks_new RENAME TO pending_message_chunks")
                db.execSQL("CREATE INDEX IF NOT EXISTS index_pending_message_chunks_lookup ON pending_message_chunks (conversationId, messageId, attemptId)")
                db.execSQL("CREATE INDEX IF NOT EXISTS index_pending_message_chunks_receivedAt ON pending_message_chunks (receivedAt)")

                // 2. Rebuild messages with composite PK (conversationId, id)
                db.execSQL("""
                    CREATE TABLE IF NOT EXISTS messages_new (
                        conversationId TEXT NOT NULL,
                        id TEXT NOT NULL,
                        direction TEXT NOT NULL,
                        content TEXT NOT NULL,
                        timestamp INTEGER NOT NULL,
                        status TEXT NOT NULL,
                        simSubscriptionId INTEGER,
                        totalParts INTEGER NOT NULL DEFAULT 1,
                        deliveredParts INTEGER NOT NULL DEFAULT 0,
                        nonceBase64 TEXT,
                        chunkSequence INTEGER NOT NULL DEFAULT 0,
                        attemptCount INTEGER NOT NULL DEFAULT 1,
                        currentAttemptId TEXT NOT NULL DEFAULT '0001',
                        ciphertextBase64 TEXT,
                        PRIMARY KEY(conversationId, id),
                        FOREIGN KEY(conversationId) REFERENCES conversations(id) ON DELETE CASCADE
                    )
                """.trimIndent())

                db.execSQL("""
                    INSERT INTO messages_new (
                        conversationId, id, direction, content, timestamp, status,
                        simSubscriptionId, totalParts, deliveredParts, nonceBase64,
                        chunkSequence, attemptCount, currentAttemptId, ciphertextBase64
                    )
                    SELECT
                        conversationId, id, direction, content, timestamp, status,
                        simSubscriptionId, totalParts, deliveredParts, nonceBase64,
                        chunkSequence, 1, '0001', NULL
                    FROM messages
                """.trimIndent())

                db.execSQL("DROP TABLE messages")
                db.execSQL("ALTER TABLE messages_new RENAME TO messages")
                db.execSQL("CREATE INDEX IF NOT EXISTS index_messages_conversationId ON messages(conversationId)")
                db.execSQL("CREATE INDEX IF NOT EXISTS index_messages_timestamp ON messages(timestamp)")

                // 3. Create outbound_attempts table with sentIndices and deliveredIndices
                db.execSQL("""
                    CREATE TABLE IF NOT EXISTS outbound_attempts (
                        conversationId TEXT NOT NULL,
                        messageId TEXT NOT NULL,
                        attemptId TEXT NOT NULL,
                        totalChunks INTEGER NOT NULL,
                        sentChunks INTEGER NOT NULL DEFAULT 0,
                        deliveredChunks INTEGER NOT NULL DEFAULT 0,
                        sentIndices TEXT NOT NULL DEFAULT '',
                        deliveredIndices TEXT NOT NULL DEFAULT '',
                        status TEXT NOT NULL,
                        createdAt INTEGER NOT NULL,
                        PRIMARY KEY(conversationId, messageId, attemptId),
                        FOREIGN KEY(conversationId, messageId) REFERENCES messages(conversationId, id) ON DELETE CASCADE
                    )
                """.trimIndent())
                db.execSQL("CREATE INDEX IF NOT EXISTS index_outbound_attempts_conv_msg ON outbound_attempts (conversationId, messageId)")
            }
        }

        /**
         * Safe migration from Version 2 to Version 3:
         * - Persists CONFIRM send progress columns on conversations across process restarts.
         */
        val MIGRATION_2_3 = object : Migration(2, 3) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("ALTER TABLE conversations ADD COLUMN pendingConfirmMessageId TEXT")
                db.execSQL("ALTER TABLE conversations ADD COLUMN pendingConfirmTotalParts INTEGER NOT NULL DEFAULT 0")
                db.execSQL("ALTER TABLE conversations ADD COLUMN pendingConfirmSentIndices TEXT NOT NULL DEFAULT ''")
            }
        }

        val MIGRATION_3_4 = object : Migration(3, 4) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("ALTER TABLE conversations ADD COLUMN sharedPacketConvId TEXT")
                db.execSQL("ALTER TABLE conversations ADD COLUMN handshakeMode TEXT NOT NULL DEFAULT 'MANUAL'")
                db.execSQL("ALTER TABLE conversations ADD COLUMN pendingHandshakeType TEXT")
                db.execSQL("ALTER TABLE conversations ADD COLUMN pendingHandshakeSendAttemptId TEXT")
                db.execSQL("ALTER TABLE conversations ADD COLUMN pendingHandshakeTotalParts INTEGER NOT NULL DEFAULT 0")
                db.execSQL("ALTER TABLE conversations ADD COLUMN pendingHandshakeSentIndices TEXT NOT NULL DEFAULT ''")
                db.execSQL("ALTER TABLE conversations ADD COLUMN pendingHandshakeSendStatus TEXT")
                db.execSQL("ALTER TABLE conversations ADD COLUMN pendingHandshakePayload TEXT")
                db.execSQL("ALTER TABLE conversations ADD COLUMN pendingIncomingRekeyRequestId TEXT")
                db.execSQL("ALTER TABLE conversations ADD COLUMN activeRekeyRequestId TEXT")
                db.execSQL("ALTER TABLE conversations ADD COLUMN activeRekeyStatus TEXT")
                db.execSQL("ALTER TABLE conversations ADD COLUMN pendingRekeySharedPacketConvId TEXT")
                db.execSQL("ALTER TABLE conversations ADD COLUMN pendingRekeySessionKeyBase64 TEXT")
                db.execSQL("ALTER TABLE conversations ADD COLUMN pendingRekeyInboundSessionKeyBase64 TEXT")
                db.execSQL("ALTER TABLE conversations ADD COLUMN pendingRekeyConfirmationKeyBase64 TEXT")
                db.execSQL("ALTER TABLE conversations ADD COLUMN pendingRekeySendType TEXT")
                db.execSQL("ALTER TABLE conversations ADD COLUMN pendingRekeySendAttemptId TEXT")
                db.execSQL("ALTER TABLE conversations ADD COLUMN pendingRekeyTotalParts INTEGER NOT NULL DEFAULT 0")
                db.execSQL("ALTER TABLE conversations ADD COLUMN pendingRekeySentIndices TEXT NOT NULL DEFAULT ''")
                db.execSQL("ALTER TABLE conversations ADD COLUMN pendingRekeySendStatus TEXT")
                db.execSQL("ALTER TABLE conversations ADD COLUMN pendingRekeyPayload TEXT")
                db.execSQL("ALTER TABLE conversations ADD COLUMN previousRequestId TEXT")
                db.execSQL("ALTER TABLE conversations ADD COLUMN previousSharedPacketConvId TEXT")
                db.execSQL("ALTER TABLE conversations ADD COLUMN previousInboundSessionKeyBase64 TEXT")
                db.execSQL("ALTER TABLE conversations ADD COLUMN previousSessionRetiredAt INTEGER")
                db.execSQL(
                    "CREATE UNIQUE INDEX IF NOT EXISTS index_conversations_sharedPacketConvId ON conversations(sharedPacketConvId)"
                )
                db.execSQL(
                    "CREATE UNIQUE INDEX IF NOT EXISTS index_conversations_pendingRekeySharedPacketConvId ON conversations(pendingRekeySharedPacketConvId)"
                )

                db.execSQL("ALTER TABLE handshake_requests ADD COLUMN ourEphemeralPublicKeyBase64 TEXT")
                db.execSQL("ALTER TABLE handshake_requests ADD COLUMN peerIdentityKeyBase64 TEXT")
                db.execSQL("ALTER TABLE handshake_requests ADD COLUMN peerInitTimestamp INTEGER")
                db.execSQL("ALTER TABLE handshake_requests ADD COLUMN peerInitSignatureBase64 TEXT")
                db.execSQL("ALTER TABLE handshake_requests ADD COLUMN rejectPacketTimestamp INTEGER")
                db.execSQL("ALTER TABLE handshake_requests ADD COLUMN rejectPayload TEXT")
                db.execSQL("ALTER TABLE handshake_requests ADD COLUMN rejectSendAttemptId TEXT")
                db.execSQL("ALTER TABLE handshake_requests ADD COLUMN rejectTotalParts INTEGER NOT NULL DEFAULT 0")
                db.execSQL("ALTER TABLE handshake_requests ADD COLUMN rejectSentIndices TEXT NOT NULL DEFAULT ''")
                db.execSQL("ALTER TABLE handshake_requests ADD COLUMN rejectSendStatus TEXT")
                db.execSQL("ALTER TABLE handshake_requests ADD COLUMN isRekey INTEGER NOT NULL DEFAULT 0")
                db.execSQL("ALTER TABLE handshake_requests ADD COLUMN ackConfirmationKeyBase64 TEXT")
                db.execSQL("ALTER TABLE handshake_requests ADD COLUMN ackPayload TEXT")
                db.execSQL("ALTER TABLE handshake_requests ADD COLUMN ackSendAttemptId TEXT")
                db.execSQL("ALTER TABLE handshake_requests ADD COLUMN ackTotalParts INTEGER NOT NULL DEFAULT 0")
                db.execSQL("ALTER TABLE handshake_requests ADD COLUMN ackSentIndices TEXT NOT NULL DEFAULT ''")
                db.execSQL("ALTER TABLE handshake_requests ADD COLUMN ackSendStatus TEXT")

                // Close v3 UNPINNED identityless incoming WAITING conversations safely to EXPIRED
                // without touching KEY_CHANGED_ALERT, pinned conversations, or outgoing WAITING requests.
                db.execSQL(
                    """
                    UPDATE conversations
                    SET handshakeStatus = 'EXPIRED',
                        rejectedAt = NULL
                    WHERE COALESCE(handshakeStatus, '') = 'WAITING'
                      AND COALESCE(identityState, '') = 'UNPINNED'
                      AND (peerIdentityKeyBase64 IS NULL OR length(trim(peerIdentityKeyBase64)) = 0)
                      AND currentRequestId IS NOT NULL
                      AND EXISTS (
                          SELECT 1
                          FROM handshake_requests AS hr
                          WHERE hr.requestId = conversations.currentRequestId
                            AND hr.conversationId = conversations.id
                            AND hr.isIncoming = 1
                            AND COALESCE(hr.status, '') = 'WAITING'
                            AND (hr.peerIdentityKeyBase64 IS NULL OR length(trim(hr.peerIdentityKeyBase64)) = 0)
                      )
                    """.trimIndent()
                )

                // Close orphaned or identityless v3 incoming WAITING handshake_requests to EXPIRED,
                // explicitly excluding ANY conversation in KEY_CHANGED_ALERT state.
                db.execSQL(
                    """
                    UPDATE handshake_requests
                    SET status = 'EXPIRED',
                        rejectedAt = NULL,
                        ephemeralPrivateKeyBase64 = NULL
                    WHERE isIncoming = 1
                      AND COALESCE(status, '') = 'WAITING'
                      AND NOT EXISTS (
                          SELECT 1
                          FROM conversations AS c_alert
                          WHERE c_alert.id = handshake_requests.conversationId
                            AND (
                                COALESCE(c_alert.identityState, '') = 'KEY_CHANGED_ALERT'
                                OR COALESCE(c_alert.handshakeStatus, '') = 'KEY_CHANGED_ALERT'
                            )
                      )
                      AND NOT EXISTS (
                          SELECT 1
                          FROM conversations AS c
                          WHERE c.id = handshake_requests.conversationId
                            AND c.currentRequestId = handshake_requests.requestId
                            AND COALESCE(c.handshakeStatus, '') = 'WAITING'
                            AND COALESCE(c.identityState, '') != 'KEY_CHANGED_ALERT'
                            AND (
                                (handshake_requests.peerIdentityKeyBase64 IS NOT NULL AND length(trim(handshake_requests.peerIdentityKeyBase64)) > 0)
                                OR (c.peerIdentityKeyBase64 IS NOT NULL AND length(trim(c.peerIdentityKeyBase64)) > 0)
                            )
                      )
                    """.trimIndent()
                )

                // Expire active/pending handshake_requests belonging to legacy v3 conversations lacking sharedPacketConvId,
                // preserving historical READY rows (not equal to currentRequestId), REJECTED/EXPIRED rows, and KEY_CHANGED_ALERT.
                db.execSQL(
                    """
                    UPDATE handshake_requests
                    SET status = 'EXPIRED',
                        ephemeralPrivateKeyBase64 = NULL
                    WHERE COALESCE(status, '') NOT IN ('REJECTED', 'EXPIRED')
                      AND EXISTS (
                          SELECT 1
                          FROM conversations AS c
                          WHERE c.id = handshake_requests.conversationId
                            AND COALESCE(c.identityState, '') != 'KEY_CHANGED_ALERT'
                            AND COALESCE(c.handshakeStatus, '') != 'KEY_CHANGED_ALERT'
                            AND (c.sharedPacketConvId IS NULL OR length(trim(c.sharedPacketConvId)) = 0)
                            AND COALESCE(c.handshakeStatus, '') IN (
                                'READY', 'AWAITING_ACK', 'PENDING_CONFIRM_SEND',
                                'ESTABLISHING', 'RESPONSE_RECEIVED', 'WAITING'
                            )
                            AND (
                                handshake_requests.requestId = c.currentRequestId
                                OR COALESCE(handshake_requests.status, '') IN (
                                    'WAITING', 'ACCEPTED', 'ESTABLISHING',
                                    'PENDING_CONFIRM_SEND', 'AWAITING_ACK'
                                )
                            )
                      )
                    """.trimIndent()
                )

                // Transition legacy v3 conversations lacking sharedPacketConvId to EXPIRED and clear old session keys,
                // while preserving peerIdentityKeyBase64, identityState, messages, outbound_attempts, and KEY_CHANGED_ALERT.
                db.execSQL(
                    """
                    UPDATE conversations
                    SET handshakeStatus = 'EXPIRED',
                        currentRequestId = NULL,
                        rejectedAt = NULL,
                        sessionKeyBase64 = NULL,
                        inboundSessionKeyBase64 = NULL,
                        pendingConfirmationKeyBase64 = NULL,
                        pendingConfirmMessageId = NULL,
                        pendingConfirmTotalParts = 0,
                        pendingConfirmSentIndices = '',
                        nextOutboundCounter = 1,
                        handshakeMode = 'MANUAL'
                    WHERE COALESCE(identityState, '') != 'KEY_CHANGED_ALERT'
                      AND COALESCE(handshakeStatus, '') != 'KEY_CHANGED_ALERT'
                      AND (sharedPacketConvId IS NULL OR length(trim(sharedPacketConvId)) = 0)
                      AND COALESCE(handshakeStatus, '') IN (
                          'READY', 'AWAITING_ACK', 'PENDING_CONFIRM_SEND',
                          'ESTABLISHING', 'RESPONSE_RECEIVED', 'WAITING'
                      )
                    """.trimIndent()
                )

                db.execSQL("ALTER TABLE pending_message_chunks ADD COLUMN localConversationId TEXT NOT NULL DEFAULT ''")
                db.execSQL("ALTER TABLE pending_message_chunks ADD COLUMN isConflicted INTEGER NOT NULL DEFAULT 0")
                db.execSQL(
                    "CREATE INDEX IF NOT EXISTS index_pending_message_chunks_localConversationId ON pending_message_chunks(localConversationId)"
                )

                // Mark any conflicted attempts using v3 synthetic chunkIndex = 0 marker before deleting redundant marker rows.
                db.execSQL(
                    """
                    UPDATE pending_message_chunks
                    SET isConflicted = 1
                    WHERE EXISTS (
                        SELECT 1
                        FROM pending_message_chunks AS conflict_row
                        WHERE conflict_row.conversationId = pending_message_chunks.conversationId
                          AND conflict_row.messageId = pending_message_chunks.messageId
                          AND conflict_row.attemptId = pending_message_chunks.attemptId
                          AND conflict_row.chunkIndex = 0
                    )
                    """.trimIndent()
                )

                // Delete synthetic chunkIndex = 0 conflict marker rows only when at least one real chunkIndex >= 1 row remains.
                db.execSQL(
                    """
                    DELETE FROM pending_message_chunks
                    WHERE chunkIndex = 0
                      AND EXISTS (
                          SELECT 1
                          FROM pending_message_chunks AS real_row
                          WHERE real_row.conversationId = pending_message_chunks.conversationId
                            AND real_row.messageId = pending_message_chunks.messageId
                            AND real_row.attemptId = pending_message_chunks.attemptId
                            AND real_row.chunkIndex >= 1
                      )
                    """.trimIndent()
                )

                // Link chunks that already use exact conversations.id first.
                db.execSQL(
                    """
                    UPDATE pending_message_chunks
                    SET localConversationId = conversationId
                    WHERE localConversationId = ''
                      AND EXISTS (
                          SELECT 1
                          FROM conversations AS c
                          WHERE c.id = pending_message_chunks.conversationId
                      )
                    """.trimIndent()
                )

                // Link remaining case-normalized full-ID or legacy packetConvId chunks ONLY when
                // exactly 1 conversation matches literal case-folded prefix (no LIKE wildcards).
                db.execSQL(
                    """
                    UPDATE pending_message_chunks
                    SET localConversationId = (
                        SELECT c.id
                        FROM conversations AS c
                        WHERE length(pending_message_chunks.conversationId) > 0
                          AND (
                              (length(lower(c.id)) >= length(lower(pending_message_chunks.conversationId))
                               AND substr(lower(c.id), 1, length(lower(pending_message_chunks.conversationId))) = lower(pending_message_chunks.conversationId))
                              OR
                              (length(lower(replace(c.id, '-', ''))) >= length(lower(pending_message_chunks.conversationId))
                               AND substr(lower(replace(c.id, '-', '')), 1, length(lower(pending_message_chunks.conversationId))) = lower(pending_message_chunks.conversationId))
                          )
                        LIMIT 1
                    )
                    WHERE localConversationId = ''
                      AND length(conversationId) > 0
                      AND (
                          SELECT COUNT(*)
                          FROM conversations AS c
                          WHERE (length(lower(c.id)) >= length(lower(pending_message_chunks.conversationId))
                                 AND substr(lower(c.id), 1, length(lower(pending_message_chunks.conversationId))) = lower(pending_message_chunks.conversationId))
                             OR (length(lower(replace(c.id, '-', ''))) >= length(lower(pending_message_chunks.conversationId))
                                 AND substr(lower(replace(c.id, '-', '')), 1, length(lower(pending_message_chunks.conversationId))) = lower(pending_message_chunks.conversationId))
                      ) = 1
                    """.trimIndent()
                )

                // Delete only unlinked orphan (0 matches) or ambiguous (>1 matches) chunks.
                db.execSQL("DELETE FROM pending_message_chunks WHERE localConversationId = ''")

                db.execSQL("ALTER TABLE messages ADD COLUMN sessionPacketConvId TEXT")
                db.execSQL("ALTER TABLE messages ADD COLUMN handshakeRequestId TEXT")
                db.execSQL("ALTER TABLE outbound_attempts ADD COLUMN sessionPacketConvId TEXT")
                db.execSQL("ALTER TABLE outbound_attempts ADD COLUMN handshakeRequestId TEXT")
            }
        }

        /**
         * Safe migration from Version 4 to Version 5:
         * - Drops only legacy incomplete pending_message_chunks and recreates the table with senderKey/senderPhone.
         * - Preserves all conversations, messages, handshake_requests, outbound_attempts, identities, and keys.
         * - Adds senderPhone, peerPhone, carrierName to messages and creates conversation_alternate_phones.
         */
        val MIGRATION_4_5 = object : Migration(4, 5) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("DROP TABLE IF EXISTS pending_message_chunks")
                db.execSQL(
                    """
                    CREATE TABLE IF NOT EXISTS pending_message_chunks (
                        conversationId TEXT NOT NULL,
                        messageId TEXT NOT NULL,
                        attemptId TEXT NOT NULL,
                        senderKey TEXT NOT NULL,
                        chunkIndex INTEGER NOT NULL,
                        totalChunks INTEGER NOT NULL,
                        chunkPayloadBase64 TEXT NOT NULL,
                        nonceBase64 TEXT NOT NULL,
                        sequenceNumber INTEGER NOT NULL,
                        receivedAt INTEGER NOT NULL,
                        localConversationId TEXT NOT NULL,
                        isConflicted INTEGER NOT NULL,
                        senderPhone TEXT,
                        PRIMARY KEY(conversationId, messageId, attemptId, senderKey, chunkIndex)
                    )
                    """.trimIndent()
                )
                db.execSQL(
                    "CREATE INDEX IF NOT EXISTS index_pending_message_chunks_lookup ON pending_message_chunks (conversationId, messageId, attemptId, senderKey)"
                )
                db.execSQL(
                    "CREATE INDEX IF NOT EXISTS index_pending_message_chunks_receivedAt ON pending_message_chunks (receivedAt)"
                )
                db.execSQL(
                    "CREATE INDEX IF NOT EXISTS index_pending_message_chunks_localConversationId ON pending_message_chunks (localConversationId)"
                )

                db.execSQL("ALTER TABLE messages ADD COLUMN senderPhone TEXT")
                db.execSQL("ALTER TABLE messages ADD COLUMN peerPhone TEXT")
                db.execSQL("ALTER TABLE messages ADD COLUMN carrierName TEXT")

                db.execSQL(
                    """
                    CREATE TABLE IF NOT EXISTS conversation_alternate_phones (
                        conversationId TEXT NOT NULL,
                        phoneNumber TEXT NOT NULL,
                        comparableDigits TEXT NOT NULL,
                        contactDisplayName TEXT,
                        preferredSubscriptionId INTEGER,
                        verifiedAt INTEGER NOT NULL,
                        PRIMARY KEY(conversationId, comparableDigits),
                        FOREIGN KEY(conversationId) REFERENCES conversations(id) ON DELETE CASCADE
                    )
                    """.trimIndent()
                )
                db.execSQL(
                    "CREATE INDEX IF NOT EXISTS index_conversation_alternate_phones_comparableDigits ON conversation_alternate_phones (comparableDigits)"
                )
            }
        }

        fun getInstance(
            context: Context,
            encryptionPassphrase: ByteArray,
            databaseSecurityManager: DatabaseSecurityManager? = null
        ): WaslDatabase {
            require(encryptionPassphrase.isNotEmpty()) {
                "انتهاك أمني حرج: لا يمكن فتح قاعدة بيانات وصل المشفرة دون مفتاح SQLCipher صالح وغير فارغ!"
            }
            return INSTANCE ?: synchronized(this) {
                INSTANCE ?: buildDatabase(
                    context,
                    encryptionPassphrase,
                    databaseSecurityManager
                ).also { INSTANCE = it }
            }
        }

        internal fun createInitializationCallback(
            databaseSecurityManager: DatabaseSecurityManager
        ): Callback {
            return object : Callback() {
                override fun onOpen(db: SupportSQLiteDatabase) {
                    super.onOpen(db)
                    databaseSecurityManager.markDatabaseInitialized()
                }
            }
        }

        private fun buildDatabase(
            context: Context,
            encryptionPassphrase: ByteArray,
            databaseSecurityManager: DatabaseSecurityManager? = null
        ): WaslDatabase {
            require(encryptionPassphrase.isNotEmpty()) {
                "انتهاك أمني حرج: لا يمكن بناء قاعدة بيانات وصل دون مفتاح SQLCipher صالح!"
            }

            val builder = Room.databaseBuilder(
                context.applicationContext,
                WaslDatabase::class.java,
                DATABASE_NAME
            ).addMigrations(MIGRATION_1_2, MIGRATION_2_3, MIGRATION_3_4, MIGRATION_4_5)

            // Strictly disable destructive migration to protect user data from accidental drops
            // builder.fallbackToDestructiveMigration() is purposefully OMITTED.

            if (databaseSecurityManager != null) {
                builder.addCallback(createInitializationCallback(databaseSecurityManager))
            }

            // Enforce SQLCipher database encryption with automatic passphrase array wiping
            val factory = SupportFactory(encryptionPassphrase, null, true)
            builder.openHelperFactory(factory)

            return builder.build()
        }

        /**
         * Closes the active database instance, useful during safe file operations and testing.
         */
        fun closeDatabase() {
            synchronized(this) {
                INSTANCE?.let { db ->
                    if (db.isOpen) {
                        db.close()
                    }
                }
                INSTANCE = null
            }
        }
    }
}
