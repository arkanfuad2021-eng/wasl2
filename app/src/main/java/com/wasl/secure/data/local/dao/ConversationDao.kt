package com.wasl.secure.data.local.dao

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import androidx.room.Transaction
import androidx.room.Update
import com.wasl.secure.data.local.entity.ConversationEntity
import com.wasl.secure.data.local.entity.HandshakeEntity
import kotlinx.coroutines.flow.Flow

open class AtomicTransactionAbortedException(message: String) : IllegalStateException(message)

/**
 * Distinct subtype of [AtomicTransactionAbortedException] thrown when installing a session hits a
 * `sharedPacketConvId` uniqueness violation (pre-check or SQLite/SQLCipher UNIQUE index collision).
 * Preserves Room transaction ROLLBACK while letting callers distinguish collisions from guard aborts.
 */
class SharedPacketConvIdCollisionException(
    val sharedPacketConvId: String,
    message: String,
    cause: Throwable? = null
) : AtomicTransactionAbortedException(message) {
    init {
        if (cause != null) initCause(cause)
    }
}

private suspend fun runCheckingSharedPacketConvIdCollision(
    conversationDao: ConversationDao,
    excludeConversationId: String,
    sharedPacketConvId: String,
    block: suspend () -> Int
): Int {
    return try {
        block()
    } catch (e: android.database.sqlite.SQLiteConstraintException) {
        val isSharedCollision = e.message?.contains("sharedPacketConvId", ignoreCase = true) == true ||
            conversationDao.countOtherConversationsWithSharedPacketConvId(
                excludeConversationId,
                sharedPacketConvId
            ) > 0
        if (isSharedCollision) {
            throw SharedPacketConvIdCollisionException(
                sharedPacketConvId = sharedPacketConvId,
                message = "Unique sharedPacketConvId collision ($sharedPacketConvId): ${e.message}",
                cause = e
            )
        }
        throw e
    } catch (e: net.sqlcipher.database.SQLiteConstraintException) {
        val isSharedCollision = e.message?.contains("sharedPacketConvId", ignoreCase = true) == true ||
            conversationDao.countOtherConversationsWithSharedPacketConvId(
                excludeConversationId,
                sharedPacketConvId
            ) > 0
        if (isSharedCollision) {
            throw SharedPacketConvIdCollisionException(
                sharedPacketConvId = sharedPacketConvId,
                message = "SQLCipher unique sharedPacketConvId collision ($sharedPacketConvId): ${e.message}",
                cause = e
            )
        }
        throw e
    }
}

data class OutboundSessionSlot(
    val sessionKeyBase64: String,
    val sharedPacketConvId: String,
    val currentRequestId: String,
    val counter: Long
)

data class WinningInitAdoptionData(
    val requestId: String,
    val phoneNumber: String,
    val peerIdentityKeyBase64: String,
    val peerEphemeralPublicKeyBase64: String,
    val peerInitTimestamp: Long,
    val peerInitSignatureBase64: String,
    val expiredAt: Long
)

/**
 * Checks both Android framework SQLite and SQLCipher 4.5.4 constraint exception hierarchies,
 * since net.sqlcipher.database.SQLiteConstraintException does not inherit from android.database.SQLException.
 */
fun Throwable.isSqliteConstraintException(): Boolean {
    var current: Throwable? = this
    while (current != null) {
        if (current is android.database.sqlite.SQLiteConstraintException ||
            current is net.sqlcipher.database.SQLiteConstraintException
        ) {
            return true
        }
        current = current.cause
    }
    return false
}

private suspend fun insertNewStrictOrAbort(
    handshakeDao: HandshakeDao,
    request: HandshakeEntity
) {
    try {
        handshakeDao.insertNewStrict(request)
    } catch (e: android.database.sqlite.SQLiteConstraintException) {
        throw AtomicTransactionAbortedException(
            "Constraint failure inserting request ${request.requestId}: ${e.message}"
        ).apply { initCause(e) }
    } catch (e: net.sqlcipher.database.SQLiteConstraintException) {
        throw AtomicTransactionAbortedException(
            "SQLCipher constraint failure inserting request ${request.requestId}: ${e.message}"
        ).apply { initCause(e) }
    }
}

private fun validateExistingOpenIncomingInit(
    conversationId: String,
    existingWinReq: HandshakeEntity,
    winningInit: WinningInitAdoptionData
) {
    if (existingWinReq.conversationId != conversationId ||
        !existingWinReq.isIncoming ||
        existingWinReq.status != "WAITING" ||
        existingWinReq.peerEphemeralPublicKeyBase64 != winningInit.peerEphemeralPublicKeyBase64 ||
        (existingWinReq.peerIdentityKeyBase64 != null &&
            existingWinReq.peerIdentityKeyBase64 != winningInit.peerIdentityKeyBase64)
    ) {
        throw AtomicTransactionAbortedException(
            "Existing winning request state/key mismatch for ${winningInit.requestId}"
        )
    }
    val hasTs = existingWinReq.peerInitTimestamp != null
    val hasSig = existingWinReq.peerInitSignatureBase64 != null
    if (hasTs != hasSig ||
        (hasTs && (existingWinReq.peerInitTimestamp != winningInit.peerInitTimestamp ||
            existingWinReq.peerInitSignatureBase64 != winningInit.peerInitSignatureBase64))
    ) {
        throw AtomicTransactionAbortedException(
            "Existing winning request INIT proof mismatch for ${winningInit.requestId}"
        )
    }
}

private suspend fun persistOrBackfillWinningInit(
    handshakeDao: HandshakeDao,
    conversationId: String,
    existingWinReq: HandshakeEntity?,
    winningInit: WinningInitAdoptionData,
    localReceiptTimeMs: Long
) {
    if (existingWinReq == null) {
        insertNewStrictOrAbort(
            handshakeDao = handshakeDao,
            request = HandshakeEntity(
                requestId = winningInit.requestId,
                conversationId = conversationId,
                phoneNumber = winningInit.phoneNumber,
                isIncoming = true,
                status = "WAITING",
                createdAt = localReceiptTimeMs,
                expiredAt = winningInit.expiredAt,
                rejectedAt = null,
                ephemeralPrivateKeyBase64 = null,
                peerEphemeralPublicKeyBase64 = winningInit.peerEphemeralPublicKeyBase64,
                peerIdentityKeyBase64 = winningInit.peerIdentityKeyBase64,
                peerInitTimestamp = winningInit.peerInitTimestamp,
                peerInitSignatureBase64 = winningInit.peerInitSignatureBase64
            )
        )
    } else if (existingWinReq.peerInitTimestamp == null) {
        val backfilled = handshakeDao.backfillLegacyInitProofOnce(
            requestId = winningInit.requestId,
            conversationId = conversationId,
            peerIdentityKeyBase64 = winningInit.peerIdentityKeyBase64,
            peerEphemeralPublicKeyBase64 = winningInit.peerEphemeralPublicKeyBase64,
            peerInitTimestamp = winningInit.peerInitTimestamp,
            peerInitSignatureBase64 = winningInit.peerInitSignatureBase64
        )
        if (backfilled != 1) {
            throw AtomicTransactionAbortedException(
                "Failed one-time backfill for ${winningInit.requestId}"
            )
        }
    }
}

private suspend fun persistOrValidateWinningRekeyInit(
    handshakeDao: HandshakeDao,
    conversationId: String,
    existingWinReq: HandshakeEntity?,
    winningInit: WinningInitAdoptionData,
    localReceiptTimeMs: Long
) {
    if (existingWinReq == null) {
        insertNewStrictOrAbort(
            handshakeDao = handshakeDao,
            request = HandshakeEntity(
                requestId = winningInit.requestId,
                conversationId = conversationId,
                phoneNumber = winningInit.phoneNumber,
                isIncoming = true,
                status = "PENDING_REKEY",
                createdAt = localReceiptTimeMs,
                expiredAt = winningInit.expiredAt,
                rejectedAt = null,
                ephemeralPrivateKeyBase64 = null,
                peerEphemeralPublicKeyBase64 = winningInit.peerEphemeralPublicKeyBase64,
                peerIdentityKeyBase64 = winningInit.peerIdentityKeyBase64,
                peerInitTimestamp = winningInit.peerInitTimestamp,
                peerInitSignatureBase64 = winningInit.peerInitSignatureBase64,
                isRekey = true
            )
        )
    } else {
        if (existingWinReq.conversationId != conversationId ||
            !existingWinReq.isIncoming ||
            existingWinReq.status != "PENDING_REKEY" ||
            existingWinReq.peerEphemeralPublicKeyBase64 != winningInit.peerEphemeralPublicKeyBase64 ||
            existingWinReq.peerIdentityKeyBase64 != winningInit.peerIdentityKeyBase64 ||
            existingWinReq.peerInitTimestamp != winningInit.peerInitTimestamp ||
            existingWinReq.peerInitSignatureBase64 != winningInit.peerInitSignatureBase64
        ) {
            throw AtomicTransactionAbortedException(
                "Existing winning rekey request proof/state mismatch for ${winningInit.requestId}"
            )
        }
    }
}

@Dao
interface ConversationDao {

    @Query("SELECT * FROM conversations ORDER BY lastMessageTimestamp DESC")
    fun getAllConversations(): Flow<List<ConversationEntity>>

    @Query("SELECT * FROM conversations WHERE id = :id LIMIT 1")
    suspend fun getConversationById(id: String): ConversationEntity?

    @Query("SELECT * FROM conversations WHERE phoneNumber = :phoneNumber LIMIT 1")
    suspend fun getConversationByPhone(phoneNumber: String): ConversationEntity?

    @Query("SELECT * FROM conversations WHERE phoneNumber LIKE '%' || :comparableDigits LIMIT 1")
    suspend fun getConversationByComparableDigits(comparableDigits: String): ConversationEntity?

    @Query("SELECT * FROM conversations WHERE id = :convId OR id LIKE :convId || '%' OR replace(id, '-', '') LIKE :convId || '%' LIMIT 1")
    suspend fun getConversationByPacketConvId(convId: String): ConversationEntity?

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertOrUpdate(conversation: ConversationEntity)

    @Update
    suspend fun update(conversation: ConversationEntity)

    @Query("UPDATE conversations SET nextOutboundCounter = nextOutboundCounter + 1 WHERE id = :id")
    suspend fun incrementOutboundCounter(id: String)

    @Query("SELECT nextOutboundCounter FROM conversations WHERE id = :id")
    suspend fun getNextOutboundCounter(id: String): Long?

    /**
     * Atomically reserves the next unique monotonic counter value within a database transaction.
     * Prevents race conditions and nonce reuse across concurrent message transmissions.
     */
    @Transaction
    suspend fun reserveNextOutboundCounter(id: String): Long {
        val current = getNextOutboundCounter(id)
            ?: throw IllegalStateException("المحادثة غير موجودة لحجز العداد")
        if (current >= Long.MAX_VALUE) {
            throw IllegalStateException("تم بلوغ السقف الأقصى لعداد الرسائل (Long.MAX_VALUE). يلزم إعادة تأسيس مفاتيح التشفير.")
        }
        incrementOutboundCounter(id)
        return current
    }

    @Query(
        """
        UPDATE conversations
        SET nextOutboundCounter = nextOutboundCounter + 1
        WHERE id = :id
          AND handshakeStatus = 'READY'
          AND identityState != 'KEY_CHANGED_ALERT'
          AND currentRequestId = :expectedRequestId
          AND sharedPacketConvId = :expectedSharedPacketConvId
          AND nextOutboundCounter = :expectedCounter
        """
    )
    suspend fun incrementOutboundCounterIfSessionMatches(
        id: String,
        expectedRequestId: String,
        expectedSharedPacketConvId: String,
        expectedCounter: Long
    ): Int

    /**
     * Atomically captures the active READY session keys, sharedPacketConvId, currentRequestId,
     * and reserves the next monotonic counter within a single SQLite write transaction.
     * Guarantees an in-flight message cannot mix keys from S1 with a counter from S2.
     */
    @Transaction
    suspend fun reserveOutboundSessionSlotAtomic(id: String): OutboundSessionSlot {
        val conv = getConversationById(id)
            ?: throw AtomicTransactionAbortedException("المحادثة غير موجودة لحجز جلسة الإرسال")
        if (conv.identityState == "KEY_CHANGED_ALERT" || conv.handshakeStatus == "KEY_CHANGED_ALERT") {
            throw AtomicTransactionAbortedException("تم حظر الإرسال: تم رصد تغيير غير موثوق في هوية الطرف الآخر!")
        }
        if (conv.handshakeStatus != "READY") {
            throw AtomicTransactionAbortedException("لا يمكن إرسال الرسائل: المصافحة غير مكتملة بعد (${conv.handshakeStatus})")
        }
        val sessionKey = conv.sessionKeyBase64?.takeIf { it.isNotBlank() }
            ?: throw AtomicTransactionAbortedException("لم يتم تأسيس مفاتيح المحادثة بعد")
        val sharedConvId = conv.sharedPacketConvId?.takeIf { it.isNotBlank() }
            ?: throw AtomicTransactionAbortedException("معرف الحزم المشترك للجلسة غير متوفر")
        val requestId = conv.currentRequestId?.takeIf { it.isNotBlank() }
            ?: throw AtomicTransactionAbortedException("معرف طلب المصافحة للجلسة غير متوفر")
        val currentCounter = conv.nextOutboundCounter
        if (currentCounter >= Long.MAX_VALUE) {
            throw AtomicTransactionAbortedException("تم بلوغ السقف الأقصى لعداد الرسائل (Long.MAX_VALUE). يلزم إعادة تأسيس مفاتيح التشفير.")
        }

        val updated = incrementOutboundCounterIfSessionMatches(
            id = id,
            expectedRequestId = requestId,
            expectedSharedPacketConvId = sharedConvId,
            expectedCounter = currentCounter
        )
        if (updated != 1) {
            throw AtomicTransactionAbortedException("تعارض متزامن أثناء حجز عداد الإرسال للجلسة $requestId")
        }
        return OutboundSessionSlot(
            sessionKeyBase64 = sessionKey,
            sharedPacketConvId = sharedConvId,
            currentRequestId = requestId,
            counter = currentCounter
        )
    }

    @Query("UPDATE conversations SET defaultSubscriptionId = :subId WHERE id = :id")
    suspend fun updateDefaultSim(id: String, subId: Int)

    @Query("UPDATE conversations SET unreadCount = 0 WHERE id = :id")
    suspend fun markConversationAsRead(id: String)

    @Query("UPDATE conversations SET lastMessage = :lastMsg, lastMessageTimestamp = :timestamp WHERE id = :id")
    suspend fun updateLastMessage(id: String, lastMsg: String?, timestamp: Long)

    @Query("""
        UPDATE conversations
        SET pendingConfirmMessageId = :confirmMessageId,
            pendingConfirmTotalParts = :totalParts,
            pendingConfirmSentIndices = ''
        WHERE id = :id
          AND handshakeStatus = 'PENDING_CONFIRM_SEND'
          AND identityState != 'KEY_CHANGED_ALERT'
    """)
    suspend fun initPendingConfirmAttempt(id: String, confirmMessageId: String, totalParts: Int): Int

    @Query("""
        UPDATE conversations
        SET pendingConfirmSentIndices = :sentIndices
        WHERE id = :id
          AND pendingConfirmMessageId = :confirmMessageId
          AND handshakeStatus = 'PENDING_CONFIRM_SEND'
          AND identityState != 'KEY_CHANGED_ALERT'
    """)
    suspend fun updatePendingConfirmProgress(id: String, confirmMessageId: String, sentIndices: String): Int

    @Query("""
        UPDATE conversations
        SET pendingConfirmMessageId = NULL,
            pendingConfirmTotalParts = 0,
            pendingConfirmSentIndices = ''
        WHERE id = :id
    """)
    suspend fun clearPendingConfirmTracking(id: String)

    /**
     * Conditionally updates handshake status to READY on Initiator only if the current state in DB
     * is PENDING_CONFIRM_SEND and NOT KEY_CHANGED_ALERT. Prevents overwriting identity tamper warnings.
     */
    @Query("""
        UPDATE conversations
        SET handshakeStatus = 'READY',
            pendingConfirmMessageId = NULL,
            pendingConfirmTotalParts = 0,
            pendingConfirmSentIndices = '',
            lastMessage = :lastMsg,
            lastMessageTimestamp = :timestamp
        WHERE id = :id
          AND handshakeStatus = 'PENDING_CONFIRM_SEND'
          AND identityState != 'KEY_CHANGED_ALERT'
    """)
    suspend fun markReadyIfPendingConfirm(id: String, lastMsg: String, timestamp: Long): Int

    /**
     * Persists CONFIRM part sent progress in DB across app restarts and atomically transitions
     * the initiator conversation to READY once all parts succeed (unless KEY_CHANGED_ALERT).
     */
    @Transaction
    suspend fun recordConfirmSentPartAtomic(
        conversationId: String,
        confirmMessageId: String,
        partIndex: Int,
        totalParts: Int,
        isSuccess: Boolean,
        timestamp: Long
    ): String? {
        val conv = getConversationById(conversationId) ?: return null

        // CRITICAL SECURITY: Strictly prohibit transition to READY if identity key changed
        if (conv.identityState == "KEY_CHANGED_ALERT" || conv.handshakeStatus == "KEY_CHANGED_ALERT") {
            clearPendingConfirmTracking(conversationId)
            return null
        }

        if (conv.handshakeStatus != "PENDING_CONFIRM_SEND") {
            return null
        }

        // Ignore stale reports from earlier CONFIRM attempts
        if (conv.pendingConfirmMessageId == null || conv.pendingConfirmMessageId != confirmMessageId) {
            return null
        }

        val expectedTotalParts = if (conv.pendingConfirmTotalParts > 0) conv.pendingConfirmTotalParts else totalParts

        if (!isSuccess) {
            update(
                conv.copy(
                    handshakeStatus = "PENDING_CONFIRM_SEND",
                    pendingConfirmMessageId = null,
                    pendingConfirmTotalParts = 0,
                    pendingConfirmSentIndices = "",
                    lastMessage = "⚠️ فشل إرسال تأكيد المصافحة (انقر لإعادة الإرسال)",
                    lastMessageTimestamp = timestamp
                )
            )
            return null
        }

        if (expectedTotalParts <= 0 || partIndex !in 1..expectedTotalParts) {
            return null
        }

        val sentIndices = if (conv.pendingConfirmSentIndices.isBlank()) {
            mutableSetOf()
        } else {
            conv.pendingConfirmSentIndices.split(",").mapNotNull { it.toIntOrNull() }.toMutableSet()
        }

        val isNewPart = sentIndices.add(partIndex)

        if (sentIndices.size >= expectedTotalParts) {
            val updatedRows = markReadyIfPendingConfirm(
                id = conversationId,
                lastMsg = "✅ تم تأسيس التشفير بنجاح",
                timestamp = timestamp
            )
            return if (updatedRows > 0) conv.currentRequestId else null
        } else if (isNewPart) {
            updatePendingConfirmProgress(
                id = conversationId,
                confirmMessageId = confirmMessageId,
                sentIndices = sentIndices.sorted().joinToString(",")
            )
        }
        return null
    }

    /**
     * Conditionally updates handshake status to READY on Responder only if neither handshakeStatus
     * nor identityState is KEY_CHANGED_ALERT. Prevents overwriting identity tamper warnings.
     */
    @Query("""
        UPDATE conversations
        SET handshakeStatus = 'READY',
            pendingConfirmationKeyBase64 = NULL,
            pendingConfirmMessageId = NULL,
            pendingConfirmTotalParts = 0,
            pendingConfirmSentIndices = '',
            identityState = 'PINNED_TOFU',
            lastMessage = :lastMsg,
            lastMessageTimestamp = :timestamp
        WHERE id = :id
          AND handshakeStatus != 'KEY_CHANGED_ALERT'
          AND identityState != 'KEY_CHANGED_ALERT'
    """)
    suspend fun markResponderReady(id: String, lastMsg: String, timestamp: Long): Int

    @Query("DELETE FROM conversations WHERE id = :id")
    suspend fun deleteById(id: String)

    @Query("DELETE FROM conversations WHERE id IN (:ids)")
    suspend fun deleteByIds(ids: List<String>)

    // =========================================================================
    // Phase 2 (v4) Multi-Session, Shared Conv ID, Mode, ACK & Atomic Guards
    // =========================================================================

    @Query(
        """
        SELECT * FROM conversations
        WHERE sharedPacketConvId = :packetConvId
           OR pendingRekeySharedPacketConvId = :packetConvId
           OR previousSharedPacketConvId = :packetConvId
           OR id = :packetConvId
           OR (length(:packetConvId) > 0 AND length(id) >= length(:packetConvId) AND substr(id, 1, length(:packetConvId)) = :packetConvId)
           OR (length(:packetConvId) > 0 AND length(replace(id, '-', '')) >= length(:packetConvId) AND substr(replace(id, '-', ''), 1, length(:packetConvId)) = :packetConvId)
        """
    )
    suspend fun findConversationsByPacketConvId(packetConvId: String): List<ConversationEntity>

    @Query(
        """
        SELECT COUNT(*) FROM conversations
        WHERE id != :excludeConvId
          AND (
              sharedPacketConvId = :sharedPacketConvId
              OR previousSharedPacketConvId = :sharedPacketConvId
              OR pendingRekeySharedPacketConvId = :sharedPacketConvId
          )
        """
    )
    suspend fun countOtherConversationsWithSharedPacketConvId(
        excludeConvId: String,
        sharedPacketConvId: String
    ): Int

    @Query(
        """
        UPDATE conversations
        SET handshakeMode = :mode
        WHERE id = :id
          AND handshakeStatus NOT IN ('WAITING', 'PENDING_CONFIRM_SEND', 'AWAITING_ACK')
          AND pendingIncomingRekeyRequestId IS NULL
          AND activeRekeyRequestId IS NULL
          AND identityState != 'KEY_CHANGED_ALERT'
          AND handshakeStatus != 'KEY_CHANGED_ALERT'
        """
    )
    suspend fun updateHandshakeMode(id: String, mode: String): Int

    @Query(
        """
        UPDATE conversations
        SET pendingHandshakeType = :type,
            pendingHandshakeSendAttemptId = :sendAttemptId,
            pendingHandshakeTotalParts = :totalParts,
            pendingHandshakeSentIndices = '',
            pendingHandshakeSendStatus = :sendStatus,
            pendingHandshakePayload = COALESCE(:payload, pendingHandshakePayload),
            lastMessage = :lastMsg,
            lastMessageTimestamp = :timestamp
        WHERE id = :id
          AND identityState != 'KEY_CHANGED_ALERT'
          AND handshakeStatus != 'KEY_CHANGED_ALERT'
        """
    )
    suspend fun initPendingHandshakeSend(
        id: String,
        type: String,
        sendAttemptId: String?,
        totalParts: Int,
        sendStatus: String,
        payload: String?,
        lastMsg: String,
        timestamp: Long
    ): Int

    @Query(
        """
        UPDATE conversations
        SET pendingHandshakeSendAttemptId = :newAttemptId,
            pendingHandshakeTotalParts = :totalParts,
            pendingHandshakeSentIndices = '',
            pendingHandshakeSendStatus = 'SENDING'
        WHERE id = :id
          AND currentRequestId = :expectedRequestId
          AND pendingHandshakeType = :expectedType
          AND pendingHandshakePayload IS NOT NULL
          AND length(trim(pendingHandshakePayload)) > 0
          AND (pendingHandshakeSendStatus IS NULL OR pendingHandshakeSendStatus != 'SENDING')
          AND identityState != 'KEY_CHANGED_ALERT'
          AND handshakeStatus != 'KEY_CHANGED_ALERT'
          AND (
              (:expectedType IN ('INIT', 'RESP') AND handshakeStatus = 'WAITING')
              OR (:expectedType = 'CONF' AND handshakeStatus IN ('PENDING_CONFIRM_SEND', 'AWAITING_ACK'))
          )
        """
    )
    suspend fun prepareHandshakeRetryAttempt(
        id: String,
        expectedRequestId: String,
        expectedType: String,
        newAttemptId: String,
        totalParts: Int
    ): Int

    @Query(
        """
        UPDATE conversations
        SET pendingRekeySendAttemptId = :newAttemptId,
            pendingRekeyTotalParts = :totalParts,
            pendingRekeySentIndices = '',
            pendingRekeySendStatus = 'SENDING'
        WHERE id = :id
          AND handshakeStatus = 'READY'
          AND identityState = 'PINNED_TOFU'
          AND activeRekeyRequestId = :expectedRekeyRequestId
          AND pendingRekeySendType = :expectedType
          AND pendingRekeyPayload IS NOT NULL
          AND length(trim(pendingRekeyPayload)) > 0
          AND (pendingRekeySendStatus IS NULL OR pendingRekeySendStatus != 'SENDING')
          AND (
              (:expectedType IN ('INIT', 'RESP') AND activeRekeyStatus = 'WAITING')
              OR (:expectedType = 'CONF' AND activeRekeyStatus IN ('PENDING_CONFIRM_SEND', 'AWAITING_ACK'))
          )
        """
    )
    suspend fun prepareRekeyRetryAttempt(
        id: String,
        expectedRekeyRequestId: String,
        expectedType: String,
        newAttemptId: String,
        totalParts: Int
    ): Int

    @Query(
        """
        UPDATE conversations
        SET pendingHandshakeSentIndices = :sentIndices,
            pendingHandshakeSendStatus = :sendStatus
        WHERE id = :id
          AND pendingHandshakeType = :type
          AND pendingHandshakeSendAttemptId = :sendAttemptId
          AND identityState != 'KEY_CHANGED_ALERT'
          AND handshakeStatus != 'KEY_CHANGED_ALERT'
        """
    )
    suspend fun updatePendingHandshakeProgress(
        id: String,
        type: String,
        sendAttemptId: String,
        sentIndices: String,
        sendStatus: String
    ): Int

    @Query(
        """
        UPDATE conversations
        SET pendingHandshakeSendStatus = 'FAILED',
            lastMessage = :lastMsg,
            lastMessageTimestamp = :timestamp
        WHERE id = :id
          AND pendingHandshakeType = :type
          AND pendingHandshakeSendAttemptId = :sendAttemptId
          AND identityState != 'KEY_CHANGED_ALERT'
          AND handshakeStatus != 'KEY_CHANGED_ALERT'
        """
    )
    suspend fun markPendingHandshakeFailed(
        id: String,
        type: String,
        sendAttemptId: String,
        lastMsg: String,
        timestamp: Long
    ): Int

    @Query(
        """
        UPDATE conversations
        SET handshakeStatus = 'AWAITING_ACK',
            pendingHandshakeSentIndices = :sentIndices,
            pendingHandshakeSendStatus = 'SENT',
            pendingConfirmMessageId = NULL,
            pendingConfirmTotalParts = 0,
            pendingConfirmSentIndices = '',
            lastMessage = :lastMsg,
            lastMessageTimestamp = :timestamp
        WHERE id = :id
          AND currentRequestId = :requestId
          AND pendingHandshakeType = 'CONF'
          AND pendingHandshakeSendAttemptId = :sendAttemptId
          AND handshakeStatus IN ('PENDING_CONFIRM_SEND', 'AWAITING_ACK')
          AND identityState != 'KEY_CHANGED_ALERT'
        """
    )
    suspend fun transitionConfirmSentToAwaitingAck(
        id: String,
        requestId: String,
        sendAttemptId: String,
        sentIndices: String,
        lastMsg: String,
        timestamp: Long
    ): Int

    @Transaction
    suspend fun recordHandshakeSentPartAtomic(
        handshakeDao: HandshakeDao,
        conversationId: String,
        expectedType: String,
        sendAttemptId: String,
        partIndex: Int,
        totalParts: Int,
        isSuccess: Boolean,
        timestamp: Long
    ): String? {
        val conv = getConversationById(conversationId) ?: return null
        if (conv.identityState == "KEY_CHANGED_ALERT" || conv.handshakeStatus == "KEY_CHANGED_ALERT") {
            return null
        }
        val isExpectedStage = when (expectedType) {
            "CONF" -> conv.handshakeStatus in listOf("PENDING_CONFIRM_SEND", "AWAITING_ACK")
            "ACK" -> conv.handshakeStatus == "READY"
            "INIT", "RESP" -> conv.handshakeStatus == "WAITING"
            else -> false
        }
        if (!isExpectedStage ||
            conv.pendingHandshakeType != expectedType ||
            conv.pendingHandshakeSendAttemptId == null ||
            conv.pendingHandshakeSendAttemptId != sendAttemptId
        ) {
            return null
        }

        if (!isSuccess) {
            val failMsg = when (expectedType) {
                "CONF" -> "⚠️ فشل إرسال تأكيد المصافحة (انقر لإعادة الإرسال)"
                "ACK" -> "⚠️ فشل إرسال إقرار الجاهزية (انقر لإعادة المحاولة)"
                "RESP" -> "⚠️ فشل إرسال رد المصافحة"
                else -> "⚠️ فشل إرسال طلب المصافحة"
            }
            markPendingHandshakeFailed(
                id = conversationId,
                type = expectedType,
                sendAttemptId = sendAttemptId,
                lastMsg = failMsg,
                timestamp = timestamp
            )
            return "FAILED"
        }

        val expectedTotalParts = if (conv.pendingHandshakeTotalParts > 0) conv.pendingHandshakeTotalParts else totalParts
        if (expectedTotalParts <= 0 || partIndex !in 1..expectedTotalParts) {
            return null
        }

        val sentIndices = if (conv.pendingHandshakeSentIndices.isBlank()) {
            mutableSetOf()
        } else {
            conv.pendingHandshakeSentIndices.split(",").mapNotNull { it.toIntOrNull() }.toMutableSet()
        }

        val isNewPart = sentIndices.add(partIndex)
        val sortedIndices = sentIndices.sorted().joinToString(",")

        if (sentIndices.size >= expectedTotalParts) {
            if (expectedType == "CONF") {
                val reqId = conv.currentRequestId
                    ?: throw AtomicTransactionAbortedException("Missing currentRequestId for CONF AWAITING_ACK on $conversationId")
                val req = handshakeDao.getByRequestId(reqId)
                    ?: throw AtomicTransactionAbortedException("Handshake request not found for CONF AWAITING_ACK: $reqId")
                if (req.conversationId != conversationId ||
                    req.isIncoming ||
                    req.status !in listOf("PENDING_CONFIRM_SEND", "AWAITING_ACK")
                ) {
                    throw AtomicTransactionAbortedException("Preconditions failed syncing AWAITING_ACK on request $reqId")
                }

                val updatedConv = transitionConfirmSentToAwaitingAck(
                    id = conversationId,
                    requestId = reqId,
                    sendAttemptId = sendAttemptId,
                    sentIndices = sortedIndices,
                    lastMsg = "⏳ تم إرسال التأكيد، بانتظار إقرار الطرف الآخر (ACK)",
                    timestamp = timestamp
                )
                if (updatedConv != 1) {
                    throw AtomicTransactionAbortedException("Failed to transition conversation $conversationId to AWAITING_ACK")
                }

                val updatedReq = handshakeDao.markOutgoingConfirmSentToAwaitingAckIfPending(
                    requestId = reqId,
                    conversationId = conversationId
                )
                if (updatedReq != 1) {
                    throw AtomicTransactionAbortedException("Failed to sync handshake_requests $reqId to AWAITING_ACK")
                }
                return "AWAITING_ACK"
            } else {
                updatePendingHandshakeProgress(
                    id = conversationId,
                    type = expectedType,
                    sendAttemptId = sendAttemptId,
                    sentIndices = sortedIndices,
                    sendStatus = "SENT"
                )
                return "SENT"
            }
        } else if (isNewPart) {
            updatePendingHandshakeProgress(
                id = conversationId,
                type = expectedType,
                sendAttemptId = sendAttemptId,
                sentIndices = sortedIndices,
                sendStatus = "SENDING"
            )
            return "SENDING"
        }
        return null
    }

    @Query(
        """
        UPDATE conversations
        SET pendingHandshakeSendStatus = 'MANUAL_PENDING'
        WHERE id = :id
          AND pendingHandshakeType = 'ACK'
          AND handshakeStatus = 'READY'
          AND identityState != 'KEY_CHANGED_ALERT'
        """
    )
    suspend fun markManualAckPresented(id: String): Int

    @Query(
        """
        UPDATE conversations
        SET pendingHandshakeType = NULL,
            pendingHandshakeSendAttemptId = NULL,
            pendingHandshakeTotalParts = 0,
            pendingHandshakeSentIndices = '',
            pendingHandshakeSendStatus = NULL,
            pendingHandshakePayload = NULL
        WHERE id = :id
          AND handshakeStatus = 'READY'
          AND sharedPacketConvId = :expectedSharedPacketConvId
          AND pendingHandshakeType = 'ACK'
        """
    )
    suspend fun clearResponderAckRecoveryState(
        id: String,
        expectedSharedPacketConvId: String
    ): Int

    @Query(
        """
        UPDATE conversations
        SET previousRequestId = NULL,
            previousSharedPacketConvId = NULL,
            previousInboundSessionKeyBase64 = NULL,
            previousSessionRetiredAt = NULL
        WHERE id = :conversationId
          AND handshakeStatus = 'READY'
          AND identityState != 'KEY_CHANGED_ALERT'
          AND previousSharedPacketConvId = :expectedPreviousPacketConvId
          AND previousSessionRetiredAt IS NOT NULL
          AND previousSessionRetiredAt <= :cutoffTimestampMs
          AND NOT EXISTS (
              SELECT 1
              FROM pending_message_chunks AS pmc
              WHERE pmc.localConversationId = conversations.id
                AND pmc.conversationId = :expectedPreviousPacketConvId
          )
        """
    )
    suspend fun clearPreviousSessionIfEligible(
        conversationId: String,
        expectedPreviousPacketConvId: String,
        cutoffTimestampMs: Long
    ): Int

    @Transaction
    suspend fun clearPreviousSessionIfEligibleAtomic(
        handshakeDao: HandshakeDao,
        conversationId: String,
        expectedPreviousPacketConvId: String,
        cutoffTimestampMs: Long
    ): Boolean {
        val conv = getConversationById(conversationId) ?: return false
        val previousReqId = conv.previousRequestId
        val cleared = clearPreviousSessionIfEligible(
            conversationId = conversationId,
            expectedPreviousPacketConvId = expectedPreviousPacketConvId,
            cutoffTimestampMs = cutoffTimestampMs
        )
        if (cleared == 1 && !previousReqId.isNullOrBlank()) {
            handshakeDao.clearAckRecoveryForRequest(conversationId, previousReqId)
        }
        return cleared == 1
    }

    @Query(
        """
        UPDATE conversations
        SET handshakeStatus = 'REJECTED',
            rejectedAt = NULL,
            pendingHandshakeType = NULL,
            pendingHandshakeSendAttemptId = NULL,
            pendingHandshakeTotalParts = 0,
            pendingHandshakeSentIndices = '',
            pendingHandshakeSendStatus = NULL,
            pendingHandshakePayload = NULL,
            lastMessage = :lastMsg,
            lastMessageTimestamp = :timestamp
        WHERE id = :id
          AND currentRequestId = :requestId
          AND handshakeStatus = 'WAITING'
          AND identityState != 'KEY_CHANGED_ALERT'
          AND pendingIncomingRekeyRequestId IS NULL
        """
    )
    suspend fun markConversationWaitingRejectedIfMatches(
        id: String,
        requestId: String,
        lastMsg: String,
        timestamp: Long
    ): Int

    @Query(
        """
        UPDATE conversations
        SET handshakeStatus = 'REJECTED',
            rejectedAt = :timestamp,
            pendingHandshakeType = NULL,
            pendingHandshakeSendAttemptId = NULL,
            pendingHandshakeTotalParts = 0,
            pendingHandshakeSentIndices = '',
            pendingHandshakeSendStatus = NULL,
            pendingHandshakePayload = NULL,
            lastMessage = :lastMsg,
            lastMessageTimestamp = :timestamp
        WHERE id = :id
          AND currentRequestId = :requestId
          AND handshakeStatus = 'WAITING'
          AND identityState = 'PINNED_TOFU'
          AND pendingIncomingRekeyRequestId IS NULL
        """
    )
    suspend fun markConversationOutgoingNormalRejected(
        id: String,
        requestId: String,
        lastMsg: String,
        timestamp: Long
    ): Int

    @Query(
        """
        UPDATE conversations
        SET currentRequestId = :winningRequestId,
            handshakeStatus = 'WAITING',
            rejectedAt = NULL,
            pendingHandshakeType = NULL,
            pendingHandshakeSendAttemptId = NULL,
            pendingHandshakeTotalParts = 0,
            pendingHandshakeSentIndices = '',
            pendingHandshakeSendStatus = NULL,
            pendingHandshakePayload = NULL,
            lastMessage = :lastMsg,
            lastMessageTimestamp = :timestamp
        WHERE id = :id
          AND currentRequestId = :expectedLosingRequestId
          AND handshakeStatus = 'WAITING'
          AND identityState != 'KEY_CHANGED_ALERT'
          AND pendingIncomingRekeyRequestId IS NULL
        """
    )
    suspend fun adoptWinningRequestOnConversation(
        id: String,
        expectedLosingRequestId: String,
        winningRequestId: String,
        lastMsg: String,
        timestamp: Long
    ): Int

    @Query(
        """
        UPDATE conversations
        SET pendingIncomingRekeyRequestId = NULL
        WHERE id = :id
          AND handshakeStatus = 'READY'
          AND identityState != 'KEY_CHANGED_ALERT'
          AND pendingIncomingRekeyRequestId = :rekeyRequestId
        """
    )
    suspend fun clearPendingIncomingRekeyQuery(
        id: String,
        rekeyRequestId: String
    ): Int

    @Query(
        """
        UPDATE conversations
        SET currentRequestId = :requestId,
            handshakeStatus = 'WAITING',
            rejectedAt = NULL,
            pendingHandshakeType = 'INIT',
            pendingHandshakeSendAttemptId = :sendAttemptId,
            pendingHandshakeTotalParts = :totalParts,
            pendingHandshakeSentIndices = '',
            pendingHandshakeSendStatus = :sendStatus,
            pendingHandshakePayload = :payload,
            lastMessage = :lastMsg,
            lastMessageTimestamp = :timestamp
        WHERE id = :id
          AND handshakeStatus IN ('NEW', 'REJECTED', 'EXPIRED', 'FAILED')
          AND identityState != 'KEY_CHANGED_ALERT'
          AND pendingIncomingRekeyRequestId IS NULL
        """
    )
    suspend fun markConversationOutgoingInitCreated(
        id: String,
        requestId: String,
        sendAttemptId: String?,
        totalParts: Int,
        sendStatus: String,
        payload: String,
        lastMsg: String,
        timestamp: Long
    ): Int

    @Query(
        """
        UPDATE conversations
        SET activeRekeyRequestId = :newRequestId,
            activeRekeyStatus = 'WAITING',
            pendingRekeySendType = 'INIT',
            pendingRekeySendAttemptId = :sendAttemptId,
            pendingRekeyTotalParts = :totalParts,
            pendingRekeySentIndices = '',
            pendingRekeySendStatus = :sendStatus,
            pendingRekeyPayload = :payload
        WHERE id = :id
          AND handshakeStatus = 'READY'
          AND identityState = 'PINNED_TOFU'
          AND pendingIncomingRekeyRequestId IS NULL
          AND activeRekeyRequestId IS NULL
          AND previousRequestId IS NULL
          AND previousSharedPacketConvId IS NULL
          AND previousInboundSessionKeyBase64 IS NULL
          AND previousSessionRetiredAt IS NULL
        """
    )
    suspend fun markConversationExplicitRekeyStarted(
        id: String,
        newRequestId: String,
        sendAttemptId: String?,
        totalParts: Int,
        sendStatus: String,
        payload: String
    ): Int

    @Query(
        """
        UPDATE conversations
        SET currentRequestId = :requestId,
            handshakeStatus = 'WAITING',
            rejectedAt = NULL,
            lastMessage = :lastMsg,
            lastMessageTimestamp = :timestamp
        WHERE id = :id
          AND handshakeStatus IN ('NEW', 'REJECTED', 'EXPIRED', 'FAILED')
          AND identityState != 'KEY_CHANGED_ALERT'
          AND pendingIncomingRekeyRequestId IS NULL
        """
    )
    suspend fun markConversationIncomingInitReceived(
        id: String,
        requestId: String,
        lastMsg: String,
        timestamp: Long
    ): Int

    @Query(
        """
        UPDATE conversations
        SET pendingIncomingRekeyRequestId = :rekeyRequestId
        WHERE id = :id
          AND handshakeStatus = 'READY'
          AND identityState = 'PINNED_TOFU'
          AND pendingIncomingRekeyRequestId IS NULL
          AND activeRekeyRequestId IS NULL
          AND previousRequestId IS NULL
          AND previousSharedPacketConvId IS NULL
          AND previousInboundSessionKeyBase64 IS NULL
          AND previousSessionRetiredAt IS NULL
        """
    )
    suspend fun setPendingIncomingRekeyQuery(
        id: String,
        rekeyRequestId: String
    ): Int

    @Query(
        """
        UPDATE conversations
        SET handshakeStatus = 'WAITING',
            rejectedAt = NULL,
            identityState = 'PINNED_TOFU',
            peerIdentityKeyBase64 = CASE
                WHEN identityState = 'PINNED_TOFU' THEN peerIdentityKeyBase64
                ELSE :peerIdentityKeyBase64
            END,
            sharedPacketConvId = :sharedPacketConvId,
            sessionKeyBase64 = :sessionKeyBase64,
            inboundSessionKeyBase64 = :inboundSessionKeyBase64,
            pendingConfirmationKeyBase64 = :pendingConfirmationKeyBase64,
            nextOutboundCounter = 1,
            pendingHandshakeType = 'RESP',
            pendingHandshakeSendAttemptId = :sendAttemptId,
            pendingHandshakeTotalParts = :totalParts,
            pendingHandshakeSentIndices = '',
            pendingHandshakeSendStatus = :sendStatus,
            pendingHandshakePayload = :payload,
            lastMessage = :lastMsg,
            lastMessageTimestamp = :timestamp
        WHERE id = :id
          AND currentRequestId = :requestId
          AND handshakeStatus = 'WAITING'
          AND identityState != 'KEY_CHANGED_ALERT'
          AND pendingIncomingRekeyRequestId IS NULL
          AND (identityState != 'PINNED_TOFU' OR peerIdentityKeyBase64 = :peerIdentityKeyBase64)
        """
    )
    suspend fun installResponderSessionQuery(
        id: String,
        requestId: String,
        peerIdentityKeyBase64: String,
        sharedPacketConvId: String,
        sessionKeyBase64: String,
        inboundSessionKeyBase64: String,
        pendingConfirmationKeyBase64: String,
        sendAttemptId: String?,
        totalParts: Int,
        sendStatus: String,
        payload: String,
        lastMsg: String,
        timestamp: Long
    ): Int

    @Query(
        """
        UPDATE conversations
        SET pendingIncomingRekeyRequestId = NULL,
            activeRekeyRequestId = :rekeyRequestId,
            activeRekeyStatus = 'WAITING',
            pendingRekeySharedPacketConvId = :sharedPacketConvId,
            pendingRekeySessionKeyBase64 = :sessionKeyBase64,
            pendingRekeyInboundSessionKeyBase64 = :inboundSessionKeyBase64,
            pendingRekeyConfirmationKeyBase64 = :pendingConfirmationKeyBase64,
            pendingRekeySendType = 'RESP',
            pendingRekeySendAttemptId = :sendAttemptId,
            pendingRekeyTotalParts = :totalParts,
            pendingRekeySentIndices = '',
            pendingRekeySendStatus = :sendStatus,
            pendingRekeyPayload = :payload
        WHERE id = :id
          AND handshakeStatus = 'READY'
          AND identityState = 'PINNED_TOFU'
          AND pendingIncomingRekeyRequestId = :rekeyRequestId
          AND activeRekeyRequestId IS NULL
          AND previousRequestId IS NULL
          AND previousSharedPacketConvId IS NULL
          AND previousInboundSessionKeyBase64 IS NULL
          AND previousSessionRetiredAt IS NULL
          AND (sharedPacketConvId IS NULL OR sharedPacketConvId != :sharedPacketConvId)
        """
    )
    suspend fun installPendingRekeySessionQuery(
        id: String,
        rekeyRequestId: String,
        sharedPacketConvId: String,
        sessionKeyBase64: String,
        inboundSessionKeyBase64: String,
        pendingConfirmationKeyBase64: String,
        sendAttemptId: String?,
        totalParts: Int,
        sendStatus: String,
        payload: String
    ): Int

    @Query(
        """
        UPDATE conversations
        SET handshakeStatus = :newStatus,
            rejectedAt = NULL,
            identityState = 'PINNED_TOFU',
            peerIdentityKeyBase64 = CASE
                WHEN identityState = 'PINNED_TOFU' THEN peerIdentityKeyBase64
                ELSE :peerIdentityKeyBase64
            END,
            sharedPacketConvId = :sharedPacketConvId,
            sessionKeyBase64 = :sessionKeyBase64,
            inboundSessionKeyBase64 = :inboundSessionKeyBase64,
            pendingConfirmationKeyBase64 = :pendingConfirmationKeyBase64,
            nextOutboundCounter = 1,
            pendingConfirmMessageId = NULL,
            pendingConfirmTotalParts = 0,
            pendingConfirmSentIndices = '',
            pendingHandshakeType = 'CONF',
            pendingHandshakeSendAttemptId = :sendAttemptId,
            pendingHandshakeTotalParts = :totalParts,
            pendingHandshakeSentIndices = '',
            pendingHandshakeSendStatus = :sendStatus,
            pendingHandshakePayload = :payload,
            lastMessage = :lastMsg,
            lastMessageTimestamp = :timestamp
        WHERE id = :id
          AND currentRequestId = :requestId
          AND handshakeStatus = 'WAITING'
          AND identityState != 'KEY_CHANGED_ALERT'
          AND (identityState != 'PINNED_TOFU' OR peerIdentityKeyBase64 = :peerIdentityKeyBase64)
        """
    )
    suspend fun installInitiatorResponseSessionQuery(
        id: String,
        requestId: String,
        newStatus: String,
        peerIdentityKeyBase64: String,
        sharedPacketConvId: String,
        sessionKeyBase64: String,
        inboundSessionKeyBase64: String,
        pendingConfirmationKeyBase64: String,
        sendAttemptId: String?,
        totalParts: Int,
        sendStatus: String,
        payload: String,
        lastMsg: String,
        timestamp: Long
    ): Int

    @Query(
        """
        UPDATE conversations
        SET handshakeStatus = 'READY',
            rejectedAt = NULL,
            identityState = 'PINNED_TOFU',
            peerIdentityKeyBase64 = CASE
                WHEN identityState = 'PINNED_TOFU' THEN peerIdentityKeyBase64
                ELSE :peerIdentityKeyBase64
            END,
            pendingConfirmationKeyBase64 = NULL,
            pendingConfirmMessageId = NULL,
            pendingConfirmTotalParts = 0,
            pendingConfirmSentIndices = '',
            pendingHandshakeType = 'ACK',
            pendingHandshakeSendAttemptId = :ackSendAttemptId,
            pendingHandshakeTotalParts = :ackTotalParts,
            pendingHandshakeSentIndices = '',
            pendingHandshakeSendStatus = :ackSendStatus,
            pendingHandshakePayload = :ackPayload,
            previousSessionRetiredAt = CASE
                WHEN previousRequestId IS NOT NULL AND previousSessionRetiredAt IS NULL THEN :timestamp
                ELSE previousSessionRetiredAt
            END,
            lastMessage = :lastMsg,
            lastMessageTimestamp = :timestamp
        WHERE id = :id
          AND currentRequestId = :requestId
          AND handshakeStatus = 'WAITING'
          AND identityState != 'KEY_CHANGED_ALERT'
          AND (identityState != 'PINNED_TOFU' OR peerIdentityKeyBase64 = :peerIdentityKeyBase64)
        """
    )
    suspend fun markConversationResponderReadyWithAckQuery(
        id: String,
        requestId: String,
        peerIdentityKeyBase64: String,
        ackSendAttemptId: String?,
        ackTotalParts: Int,
        ackSendStatus: String,
        ackPayload: String,
        lastMsg: String,
        timestamp: Long
    ): Int

    @Query(
        """
        UPDATE conversations
        SET handshakeStatus = 'READY',
            rejectedAt = NULL,
            pendingConfirmationKeyBase64 = NULL,
            pendingConfirmMessageId = NULL,
            pendingConfirmTotalParts = 0,
            pendingConfirmSentIndices = '',
            pendingHandshakeType = NULL,
            pendingHandshakeSendAttemptId = NULL,
            pendingHandshakeTotalParts = 0,
            pendingHandshakeSentIndices = '',
            pendingHandshakeSendStatus = NULL,
            pendingHandshakePayload = NULL,
            previousSessionRetiredAt = CASE
                WHEN previousRequestId IS NOT NULL AND previousSessionRetiredAt IS NULL THEN :timestamp
                ELSE previousSessionRetiredAt
            END,
            lastMessage = :lastMsg,
            lastMessageTimestamp = :timestamp
        WHERE id = :id
          AND currentRequestId = :requestId
          AND handshakeStatus IN ('PENDING_CONFIRM_SEND', 'AWAITING_ACK')
          AND identityState = 'PINNED_TOFU'
        """
    )
    suspend fun markConversationInitiatorReadyFromAckQuery(
        id: String,
        requestId: String,
        lastMsg: String,
        timestamp: Long
    ): Int

    @Query(
        """
        UPDATE conversations
        SET handshakeStatus = 'EXPIRED',
            rejectedAt = NULL,
            lastMessage = :lastMsg,
            lastMessageTimestamp = :timestamp
        WHERE id = :id
          AND currentRequestId = :requestId
          AND handshakeStatus = 'WAITING'
          AND identityState = 'UNPINNED'
          AND (peerIdentityKeyBase64 IS NULL OR length(trim(peerIdentityKeyBase64)) = 0)
        """
    )
    suspend fun expireLegacyConversationIfNoIdentityQuery(
        id: String,
        requestId: String,
        lastMsg: String,
        timestamp: Long
    ): Int

    @Query(
        """
        UPDATE conversations
        SET identityState = 'KEY_CHANGED_ALERT',
            handshakeStatus = 'KEY_CHANGED_ALERT',
            sessionKeyBase64 = NULL,
            inboundSessionKeyBase64 = NULL,
            pendingConfirmationKeyBase64 = NULL,
            sharedPacketConvId = NULL,
            pendingIncomingRekeyRequestId = NULL,
            activeRekeyRequestId = NULL,
            activeRekeyStatus = NULL,
            pendingRekeySharedPacketConvId = NULL,
            pendingRekeySessionKeyBase64 = NULL,
            pendingRekeyInboundSessionKeyBase64 = NULL,
            pendingRekeyConfirmationKeyBase64 = NULL,
            pendingRekeySendType = NULL,
            pendingRekeySendAttemptId = NULL,
            pendingRekeyTotalParts = 0,
            pendingRekeySentIndices = '',
            pendingRekeySendStatus = NULL,
            pendingRekeyPayload = NULL,
            previousRequestId = NULL,
            previousSharedPacketConvId = NULL,
            previousInboundSessionKeyBase64 = NULL,
            previousSessionRetiredAt = NULL,
            pendingConfirmMessageId = NULL,
            pendingConfirmTotalParts = 0,
            pendingConfirmSentIndices = '',
            pendingHandshakeType = NULL,
            pendingHandshakeSendAttemptId = NULL,
            pendingHandshakeTotalParts = 0,
            pendingHandshakeSentIndices = '',
            pendingHandshakeSendStatus = NULL,
            pendingHandshakePayload = NULL,
            lastMessage = :lastMsg,
            lastMessageTimestamp = :timestamp
        WHERE id = :id
        """
    )
    suspend fun flagConversationKeyChangedAlertQuery(
        id: String,
        lastMsg: String,
        timestamp: Long
    ): Int

    /**
     * Atomically marks a WAITING incoming handshake request as REJECTED with persisted rejectPayload
     * and sets conversations.handshakeStatus = 'REJECTED' (no 3-minute cooldown).
     * Throws [AtomicTransactionAbortedException] uncaught on any guard mismatch so Room issues SQLite ROLLBACK.
     */
    @Transaction
    suspend fun rejectIncomingInitAtomic(
        handshakeDao: HandshakeDao,
        conversationId: String,
        requestId: String,
        rejectPacketTimestamp: Long,
        rejectPayload: String,
        rejectSendAttemptId: String?,
        rejectTotalParts: Int,
        rejectSendStatus: String,
        localTimestampMs: Long
    ) {
        val conv = getConversationById(conversationId)
            ?: throw AtomicTransactionAbortedException("Conversation not found: $conversationId")
        val req = handshakeDao.getByRequestId(requestId)
            ?: throw AtomicTransactionAbortedException("Handshake request not found: $requestId")

        if (req.conversationId != conv.id ||
            conv.currentRequestId != requestId ||
            !req.isIncoming ||
            req.status != "WAITING" ||
            conv.handshakeStatus != "WAITING" ||
            conv.identityState == "KEY_CHANGED_ALERT" ||
            conv.pendingIncomingRekeyRequestId != null
        ) {
            throw AtomicTransactionAbortedException("Preconditions failed for rejectIncomingInitAtomic($requestId)")
        }

        val reqUpdated = handshakeDao.markIncomingInitRejectedWithPayloadIfWaiting(
            requestId = requestId,
            conversationId = conversationId,
            rejectPacketTimestamp = rejectPacketTimestamp,
            rejectPayload = rejectPayload,
            rejectSendAttemptId = rejectSendAttemptId,
            rejectTotalParts = rejectTotalParts,
            rejectSendStatus = rejectSendStatus
        )
        if (reqUpdated != 1) {
            throw AtomicTransactionAbortedException("handshake_requests update affected $reqUpdated rows for $requestId")
        }

        val convUpdated = markConversationWaitingRejectedIfMatches(
            id = conversationId,
            requestId = requestId,
            lastMsg = "🚫 تم رفض طلب المصافحة",
            timestamp = localTimestampMs
        )
        if (convUpdated != 1) {
            throw AtomicTransactionAbortedException("conversations update affected $convUpdated rows for $conversationId")
        }
    }

    /**
     * Dedicated path for NORMAL_REJECT (:NORM). Never takes a winningRequestId and never modifies
     * currentRequestId. Records rejectedAt = localReceiptTimeMs for the 3-minute PINNED_TOFU cooldown.
     */
    @Transaction
    suspend fun applyIncomingNormalRejectAtomic(
        handshakeDao: HandshakeDao,
        conversationId: String,
        requestId: String,
        localReceiptTimeMs: Long
    ) {
        val conv = getConversationById(conversationId)
            ?: throw AtomicTransactionAbortedException("Conversation not found: $conversationId")
        val req = handshakeDao.getByRequestId(requestId)
            ?: throw AtomicTransactionAbortedException("Handshake request not found: $requestId")

        if (req.conversationId != conv.id ||
            conv.currentRequestId != requestId ||
            req.isIncoming ||
            req.status != "WAITING" ||
            conv.handshakeStatus != "WAITING" ||
            conv.identityState != "PINNED_TOFU" ||
            conv.pendingIncomingRekeyRequestId != null
        ) {
            throw AtomicTransactionAbortedException("Preconditions failed for applyIncomingNormalRejectAtomic($requestId)")
        }

        val reqUpdated = handshakeDao.markOutgoingRejectedIfWaiting(
            requestId = requestId,
            conversationId = conversationId,
            rejectedAt = localReceiptTimeMs
        )
        if (reqUpdated != 1) {
            throw AtomicTransactionAbortedException("handshake_requests normal reject affected $reqUpdated rows for $requestId")
        }

        val convUpdated = markConversationOutgoingNormalRejected(
            id = conversationId,
            requestId = requestId,
            lastMsg = "❌ تم رفض طلب المصافحة من الطرف الآخر",
            timestamp = localReceiptTimeMs
        )
        if (convUpdated != 1) {
            throw AtomicTransactionAbortedException("conversations normal reject affected $convUpdated rows for $conversationId")
        }
    }

    /**
     * Dedicated path for TIEBREAK_LOSS (:TIE:<embedded INIT proof>). Closes outgoing reqB with
     * rejectedAt = NULL (no cooldown), inserts or backfills winning incoming reqA using local createdAt,
     * and adopts reqA on conversations without changing identityState.
     */
    @Transaction
    suspend fun applyIncomingTieBreakRejectAtomic(
        handshakeDao: HandshakeDao,
        conversationId: String,
        losingRequestId: String,
        winningInit: WinningInitAdoptionData,
        localReceiptTimeMs: Long
    ) {
        val conv = getConversationById(conversationId)
            ?: throw AtomicTransactionAbortedException("Conversation not found: $conversationId")
        val losingReq = handshakeDao.getByRequestId(losingRequestId)
            ?: throw AtomicTransactionAbortedException("Losing request not found: $losingRequestId")

        if (conv.identityState == "KEY_CHANGED_ALERT" ||
            conv.handshakeStatus == "KEY_CHANGED_ALERT" ||
            conv.handshakeStatus != "WAITING" ||
            conv.currentRequestId != losingRequestId ||
            conv.pendingIncomingRekeyRequestId != null ||
            winningInit.requestId == losingRequestId ||
            losingReq.conversationId != conversationId ||
            losingReq.isIncoming ||
            losingReq.status != "WAITING" ||
            winningInit.peerIdentityKeyBase64.isBlank() ||
            winningInit.peerEphemeralPublicKeyBase64.isBlank() ||
            winningInit.peerInitSignatureBase64.isBlank()
        ) {
            throw AtomicTransactionAbortedException("Preconditions failed for applyIncomingTieBreakRejectAtomic($losingRequestId)")
        }

        if (conv.identityState == "PINNED_TOFU" &&
            (conv.peerIdentityKeyBase64 == null || conv.peerIdentityKeyBase64 != winningInit.peerIdentityKeyBase64)
        ) {
            throw AtomicTransactionAbortedException("Pinned peer identity mismatch in applyIncomingTieBreakRejectAtomic")
        }

        val existingWinReq = handshakeDao.getByRequestId(winningInit.requestId)
        if (conv.identityState != "PINNED_TOFU" && existingWinReq == null) {
            throw AtomicTransactionAbortedException("UNPINNED requires pre-recorded winning INIT before TIEBREAK_LOSS")
        }

        if (existingWinReq != null) {
            validateExistingOpenIncomingInit(conversationId, existingWinReq, winningInit)
        }

        val closedLosing = handshakeDao.markOutgoingRejectedIfWaiting(
            requestId = losingRequestId,
            conversationId = conversationId,
            rejectedAt = null
        )
        if (closedLosing != 1) {
            throw AtomicTransactionAbortedException("Failed to close losing request $losingRequestId")
        }

        persistOrBackfillWinningInit(
            handshakeDao = handshakeDao,
            conversationId = conversationId,
            existingWinReq = existingWinReq,
            winningInit = winningInit,
            localReceiptTimeMs = localReceiptTimeMs
        )

        val convUpdated = adoptWinningRequestOnConversation(
            id = conversationId,
            expectedLosingRequestId = losingRequestId,
            winningRequestId = winningInit.requestId,
            lastMsg = "🤝 تم اعتماد طلب المصافحة الوارد (تحكيم تلقائي)",
            timestamp = localReceiptTimeMs
        )
        if (convUpdated != 1) {
            throw AtomicTransactionAbortedException("Failed to adopt winning request ${winningInit.requestId} on conversation $conversationId")
        }
    }

    /**
     * Handles incoming winning INIT arriving directly while we have an active outgoing WAITING reqB.
     * Closes reqB with rejectedAt = NULL, inserts/backfills reqA with local createdAt, and adopts reqA
     * without changing identityState.
     */
    @Transaction
    suspend fun handleIncomingInitWithTieBreakAtomic(
        handshakeDao: HandshakeDao,
        conversationId: String,
        losingRequestId: String,
        winningInit: WinningInitAdoptionData,
        localReceiptTimeMs: Long
    ) {
        val conv = getConversationById(conversationId)
            ?: throw AtomicTransactionAbortedException("Conversation not found: $conversationId")
        val losingReq = handshakeDao.getByRequestId(losingRequestId)
            ?: throw AtomicTransactionAbortedException("Losing request not found: $losingRequestId")

        if (conv.identityState == "KEY_CHANGED_ALERT" ||
            conv.handshakeStatus == "KEY_CHANGED_ALERT" ||
            conv.handshakeStatus != "WAITING" ||
            conv.currentRequestId != losingRequestId ||
            conv.pendingIncomingRekeyRequestId != null ||
            winningInit.requestId == losingRequestId ||
            losingReq.conversationId != conversationId ||
            losingReq.isIncoming ||
            losingReq.status != "WAITING"
        ) {
            throw AtomicTransactionAbortedException("Preconditions failed for handleIncomingInitWithTieBreakAtomic($losingRequestId)")
        }

        if (conv.identityState == "PINNED_TOFU" &&
            (conv.peerIdentityKeyBase64 == null || conv.peerIdentityKeyBase64 != winningInit.peerIdentityKeyBase64)
        ) {
            throw AtomicTransactionAbortedException("Pinned peer identity mismatch in handleIncomingInitWithTieBreakAtomic")
        }

        val existingWinReq = handshakeDao.getByRequestId(winningInit.requestId)
        if (existingWinReq != null) {
            validateExistingOpenIncomingInit(conversationId, existingWinReq, winningInit)
        }

        val closedLosing = handshakeDao.markOutgoingRejectedIfWaiting(
            requestId = losingRequestId,
            conversationId = conversationId,
            rejectedAt = null
        )
        if (closedLosing != 1) {
            throw AtomicTransactionAbortedException("Failed to close losing request $losingRequestId")
        }

        persistOrBackfillWinningInit(
            handshakeDao = handshakeDao,
            conversationId = conversationId,
            existingWinReq = existingWinReq,
            winningInit = winningInit,
            localReceiptTimeMs = localReceiptTimeMs
        )

        val convUpdated = adoptWinningRequestOnConversation(
            id = conversationId,
            expectedLosingRequestId = losingRequestId,
            winningRequestId = winningInit.requestId,
            lastMsg = "🤝 تم اعتماد طلب المصافحة الوارد (تحكيم تلقائي)",
            timestamp = localReceiptTimeMs
        )
        if (convUpdated != 1) {
            throw AtomicTransactionAbortedException("Failed to adopt winning request ${winningInit.requestId}")
        }
    }

    /**
     * Records a peer's losing incoming INIT on the tiebreak WINNER's DB as REJECTED with persisted
     * TIEBREAK_REJ payload and isolated rejectSendStatus, leaving our winning outgoing INIT untouched.
     */
    @Transaction
    suspend fun recordTiebreakLossRejectAtomic(
        handshakeDao: HandshakeDao,
        conversationId: String,
        expectedWinningRequestId: String,
        losingIncomingInit: WinningInitAdoptionData,
        rejectPacketTimestamp: Long,
        rejectPayload: String,
        rejectSendAttemptId: String?,
        rejectTotalParts: Int,
        rejectSendStatus: String,
        localReceiptTimeMs: Long
    ) {
        val conv = getConversationById(conversationId)
            ?: throw AtomicTransactionAbortedException("Conversation not found: $conversationId")
        val winningReq = handshakeDao.getByRequestId(expectedWinningRequestId)
            ?: throw AtomicTransactionAbortedException("Winning request not found: $expectedWinningRequestId")

        if (conv.identityState == "KEY_CHANGED_ALERT" ||
            conv.handshakeStatus == "KEY_CHANGED_ALERT" ||
            conv.handshakeStatus != "WAITING" ||
            conv.currentRequestId != expectedWinningRequestId ||
            winningReq.conversationId != conversationId ||
            winningReq.isIncoming ||
            winningReq.status != "WAITING" ||
            losingIncomingInit.requestId == expectedWinningRequestId
        ) {
            throw AtomicTransactionAbortedException("Preconditions failed for recordTiebreakLossRejectAtomic")
        }

        val existingLosing = handshakeDao.getByRequestId(losingIncomingInit.requestId)
        if (existingLosing == null) {
            insertNewStrictOrAbort(
                handshakeDao = handshakeDao,
                request = HandshakeEntity(
                    requestId = losingIncomingInit.requestId,
                    conversationId = conversationId,
                    phoneNumber = losingIncomingInit.phoneNumber,
                    isIncoming = true,
                    status = "REJECTED",
                    createdAt = localReceiptTimeMs,
                    expiredAt = losingIncomingInit.expiredAt,
                    rejectedAt = null,
                    ephemeralPrivateKeyBase64 = null,
                    peerEphemeralPublicKeyBase64 = losingIncomingInit.peerEphemeralPublicKeyBase64,
                    peerIdentityKeyBase64 = losingIncomingInit.peerIdentityKeyBase64,
                    peerInitTimestamp = losingIncomingInit.peerInitTimestamp,
                    peerInitSignatureBase64 = losingIncomingInit.peerInitSignatureBase64,
                    rejectPacketTimestamp = rejectPacketTimestamp,
                    rejectPayload = rejectPayload,
                    rejectSendAttemptId = rejectSendAttemptId,
                    rejectTotalParts = rejectTotalParts,
                    rejectSentIndices = "",
                    rejectSendStatus = rejectSendStatus
                )
            )
        } else {
            if (existingLosing.conversationId != conversationId ||
                !existingLosing.isIncoming ||
                existingLosing.peerEphemeralPublicKeyBase64 != losingIncomingInit.peerEphemeralPublicKeyBase64 ||
                (existingLosing.peerIdentityKeyBase64 != null &&
                    existingLosing.peerIdentityKeyBase64 != losingIncomingInit.peerIdentityKeyBase64)
            ) {
                throw AtomicTransactionAbortedException("Existing losing request mismatch in recordTiebreakLossRejectAtomic")
            }
            when (existingLosing.status) {
                "WAITING" -> {
                    val updated = handshakeDao.markIncomingInitRejectedWithPayloadIfWaiting(
                        requestId = losingIncomingInit.requestId,
                        conversationId = conversationId,
                        rejectPacketTimestamp = rejectPacketTimestamp,
                        rejectPayload = rejectPayload,
                        rejectSendAttemptId = rejectSendAttemptId,
                        rejectTotalParts = rejectTotalParts,
                        rejectSendStatus = rejectSendStatus
                    )
                    if (updated != 1) {
                        throw AtomicTransactionAbortedException("Failed to reject existing WAITING losing request")
                    }
                }
                "REJECTED" -> Unit
                else -> throw AtomicTransactionAbortedException("Cannot mark non-open losing request ${existingLosing.status}")
            }
        }
    }

    /**
     * Dismisses a PENDING_REKEY request atomically while leaving READY session state, keys,
     * sharedPacketConvId, nextOutboundCounter, and previous* completely intact.
     */
    @Transaction
    suspend fun dismissPendingRekeyAtomic(
        handshakeDao: HandshakeDao,
        conversationId: String,
        rekeyRequestId: String,
        rejectPacketTimestamp: Long,
        rejectPayload: String,
        rejectSendAttemptId: String?,
        rejectTotalParts: Int,
        rejectSendStatus: String
    ) {
        val conv = getConversationById(conversationId)
            ?: throw AtomicTransactionAbortedException("Conversation not found: $conversationId")
        val req = handshakeDao.getByRequestId(rekeyRequestId)
            ?: throw AtomicTransactionAbortedException("Rekey request not found: $rekeyRequestId")

        if (conv.handshakeStatus != "READY" ||
            conv.identityState == "KEY_CHANGED_ALERT" ||
            conv.pendingIncomingRekeyRequestId != rekeyRequestId ||
            req.conversationId != conversationId ||
            !req.isIncoming ||
            req.status != "PENDING_REKEY"
        ) {
            throw AtomicTransactionAbortedException("Preconditions failed for dismissPendingRekeyAtomic($rekeyRequestId)")
        }

        val reqUpdated = handshakeDao.markPendingRekeyDismissedIfPending(
            requestId = rekeyRequestId,
            conversationId = conversationId,
            rejectPacketTimestamp = rejectPacketTimestamp,
            rejectPayload = rejectPayload,
            rejectSendAttemptId = rejectSendAttemptId,
            rejectTotalParts = rejectTotalParts,
            rejectSendStatus = rejectSendStatus
        )
        if (reqUpdated != 1) {
            throw AtomicTransactionAbortedException("Failed to dismiss PENDING_REKEY request $rekeyRequestId")
        }

        val convUpdated = clearPendingIncomingRekeyQuery(
            id = conversationId,
            rekeyRequestId = rekeyRequestId
        )
        if (convUpdated != 1) {
            throw AtomicTransactionAbortedException("Failed to clear pendingIncomingRekeyRequestId on $conversationId")
        }
    }

    /**
     * Creates a new outgoing INIT atomically on a non-READY conversation.
     * Allows SQLiteConstraintException on primary-key collision to propagate for bounded caller retry.
     */
    @Transaction
    suspend fun createOutgoingInitAtomic(
        handshakeDao: HandshakeDao,
        conversationId: String,
        requestEntity: HandshakeEntity,
        pendingPayload: String,
        sendAttemptId: String?,
        totalParts: Int,
        sendStatus: String,
        lastMsg: String,
        timestamp: Long
    ) {
        val conv = getConversationById(conversationId)
            ?: throw AtomicTransactionAbortedException("Conversation not found: $conversationId")
        if (conv.identityState == "KEY_CHANGED_ALERT" ||
            conv.handshakeStatus == "KEY_CHANGED_ALERT" ||
            conv.handshakeStatus !in listOf("NEW", "REJECTED", "EXPIRED", "FAILED") ||
            conv.pendingIncomingRekeyRequestId != null ||
            requestEntity.isIncoming ||
            requestEntity.conversationId != conversationId ||
            requestEntity.status != "WAITING"
        ) {
            throw AtomicTransactionAbortedException("Preconditions failed for createOutgoingInitAtomic($conversationId)")
        }

        handshakeDao.insertNewStrict(requestEntity)

        val convUpdated = markConversationOutgoingInitCreated(
            id = conversationId,
            requestId = requestEntity.requestId,
            sendAttemptId = sendAttemptId,
            totalParts = totalParts,
            sendStatus = sendStatus,
            payload = pendingPayload,
            lastMsg = lastMsg,
            timestamp = timestamp
        )
        if (convUpdated != 1) {
            throw AtomicTransactionAbortedException("Failed to set WAITING for new outgoing INIT on $conversationId")
        }
    }

    /**
     * Starts an explicit key re-establishment (S2) from READY (S1) while keeping S1 fully active.
     * Stores S2 state in activeRekey* / pendingRekeySend* without touching S1 keys, counter, or ACK1.
     */
    @Transaction
    suspend fun promoteExplicitReestablishment(
        handshakeDao: HandshakeDao,
        conversationId: String,
        requestEntity: HandshakeEntity,
        pendingPayload: String,
        sendAttemptId: String?,
        totalParts: Int,
        sendStatus: String
    ) {
        val conv = getConversationById(conversationId)
            ?: throw AtomicTransactionAbortedException("Conversation not found: $conversationId")
        if (conv.handshakeStatus != "READY" ||
            conv.identityState != "PINNED_TOFU" ||
            conv.pendingIncomingRekeyRequestId != null ||
            conv.activeRekeyRequestId != null ||
            conv.previousRequestId != null ||
            conv.previousSharedPacketConvId != null ||
            conv.previousInboundSessionKeyBase64 != null ||
            conv.previousSessionRetiredAt != null ||
            requestEntity.isIncoming ||
            !requestEntity.isRekey ||
            requestEntity.conversationId != conversationId ||
            requestEntity.status != "WAITING"
        ) {
            throw AtomicTransactionAbortedException("Preconditions failed for promoteExplicitReestablishment($conversationId)")
        }

        handshakeDao.insertNewStrict(requestEntity)

        val convUpdated = markConversationExplicitRekeyStarted(
            id = conversationId,
            newRequestId = requestEntity.requestId,
            sendAttemptId = sendAttemptId,
            totalParts = totalParts,
            sendStatus = sendStatus,
            payload = pendingPayload
        )
        if (convUpdated != 1) {
            throw AtomicTransactionAbortedException("Failed to start explicit re-establishment on $conversationId")
        }
    }

    @Transaction
    suspend fun recordIncomingInitAtomic(
        handshakeDao: HandshakeDao,
        conversationId: String,
        requestEntity: HandshakeEntity,
        lastMsg: String,
        timestamp: Long
    ) {
        val conv = getConversationById(conversationId)
            ?: throw AtomicTransactionAbortedException("Conversation not found: $conversationId")
        if (conv.identityState == "KEY_CHANGED_ALERT" ||
            conv.handshakeStatus == "KEY_CHANGED_ALERT" ||
            conv.handshakeStatus !in listOf("NEW", "REJECTED", "EXPIRED", "FAILED") ||
            conv.pendingIncomingRekeyRequestId != null ||
            !requestEntity.isIncoming ||
            requestEntity.conversationId != conversationId ||
            requestEntity.status != "WAITING"
        ) {
            throw AtomicTransactionAbortedException("Preconditions failed for recordIncomingInitAtomic($conversationId)")
        }
        if (conv.identityState == "PINNED_TOFU" &&
            (conv.peerIdentityKeyBase64 == null || conv.peerIdentityKeyBase64 != requestEntity.peerIdentityKeyBase64)
        ) {
            throw AtomicTransactionAbortedException("Pinned peer identity mismatch in recordIncomingInitAtomic")
        }

        insertNewStrictOrAbort(handshakeDao = handshakeDao, request = requestEntity)

        val convUpdated = markConversationIncomingInitReceived(
            id = conversationId,
            requestId = requestEntity.requestId,
            lastMsg = lastMsg,
            timestamp = timestamp
        )
        if (convUpdated != 1) {
            throw AtomicTransactionAbortedException("Failed to update conversation for incoming INIT ${requestEntity.requestId}")
        }
    }

    @Transaction
    suspend fun setPendingIncomingRekeyAtomic(
        handshakeDao: HandshakeDao,
        conversationId: String,
        rekeyRequest: HandshakeEntity
    ) {
        val conv = getConversationById(conversationId)
            ?: throw AtomicTransactionAbortedException("Conversation not found: $conversationId")
        if (conv.handshakeStatus != "READY" ||
            conv.identityState != "PINNED_TOFU" ||
            conv.peerIdentityKeyBase64 == null ||
            conv.peerIdentityKeyBase64 != rekeyRequest.peerIdentityKeyBase64 ||
            conv.pendingIncomingRekeyRequestId != null ||
            conv.activeRekeyRequestId != null ||
            conv.previousRequestId != null ||
            conv.previousSharedPacketConvId != null ||
            conv.previousInboundSessionKeyBase64 != null ||
            conv.previousSessionRetiredAt != null ||
            !rekeyRequest.isIncoming ||
            !rekeyRequest.isRekey ||
            rekeyRequest.conversationId != conversationId
        ) {
            throw AtomicTransactionAbortedException("Preconditions failed for setPendingIncomingRekeyAtomic($conversationId)")
        }

        insertNewStrictOrAbort(
            handshakeDao = handshakeDao,
            request = rekeyRequest.copy(status = "PENDING_REKEY")
        )

        val convUpdated = setPendingIncomingRekeyQuery(
            id = conversationId,
            rekeyRequestId = rekeyRequest.requestId
        )
        if (convUpdated != 1) {
            throw AtomicTransactionAbortedException("Failed to occupy single PENDING_REKEY slot on $conversationId")
        }
    }

    @Transaction
    suspend fun acceptNormalIncomingInitAtomic(
        handshakeDao: HandshakeDao,
        conversationId: String,
        requestId: String,
        ourEphemeralPublicKeyBase64: String,
        peerIdentityKeyBase64: String,
        sharedPacketConvId: String,
        sessionKeyBase64: String,
        inboundSessionKeyBase64: String,
        pendingConfirmationKeyBase64: String,
        sendAttemptId: String?,
        totalParts: Int,
        sendStatus: String,
        payload: String,
        lastMsg: String,
        timestamp: Long
    ) {
        val conv = getConversationById(conversationId)
            ?: throw AtomicTransactionAbortedException("Conversation not found: $conversationId")
        val req = handshakeDao.getByRequestId(requestId)
            ?: throw AtomicTransactionAbortedException("Request not found: $requestId")

        if (conv.identityState == "KEY_CHANGED_ALERT" ||
            conv.handshakeStatus == "KEY_CHANGED_ALERT" ||
            conv.handshakeStatus != "WAITING" ||
            conv.currentRequestId != requestId ||
            conv.pendingIncomingRekeyRequestId != null ||
            req.conversationId != conversationId ||
            !req.isIncoming ||
            req.status != "WAITING"
        ) {
            throw AtomicTransactionAbortedException("Preconditions failed for acceptNormalIncomingInitAtomic($requestId)")
        }
        if (conv.identityState == "PINNED_TOFU" &&
            (conv.peerIdentityKeyBase64.isNullOrBlank() || conv.peerIdentityKeyBase64 != peerIdentityKeyBase64)
        ) {
            throw AtomicTransactionAbortedException("Pinned peer identity mismatch in acceptNormalIncomingInitAtomic($requestId)")
        }
        if (req.peerIdentityKeyBase64 != null && req.peerIdentityKeyBase64 != peerIdentityKeyBase64) {
            throw AtomicTransactionAbortedException("Request peer identity mismatch in acceptNormalIncomingInitAtomic($requestId)")
        }
        if (countOtherConversationsWithSharedPacketConvId(conversationId, sharedPacketConvId) > 0) {
            throw SharedPacketConvIdCollisionException(
                sharedPacketConvId = sharedPacketConvId,
                message = "Duplicate sharedPacketConvId detected before acceptNormalIncomingInitAtomic($requestId)"
            )
        }

        val reqUpdated = handshakeDao.markIncomingAcceptedIfWaiting(
            requestId = requestId,
            conversationId = conversationId,
            ourEphemeralPublicKeyBase64 = ourEphemeralPublicKeyBase64
        )
        if (reqUpdated != 1) {
            throw AtomicTransactionAbortedException("Failed to accept handshake request $requestId")
        }

        val convUpdated = runCheckingSharedPacketConvIdCollision(
            conversationDao = this,
            excludeConversationId = conversationId,
            sharedPacketConvId = sharedPacketConvId
        ) {
            installResponderSessionQuery(
                id = conversationId,
                requestId = requestId,
                peerIdentityKeyBase64 = peerIdentityKeyBase64,
                sharedPacketConvId = sharedPacketConvId,
                sessionKeyBase64 = sessionKeyBase64,
                inboundSessionKeyBase64 = inboundSessionKeyBase64,
                pendingConfirmationKeyBase64 = pendingConfirmationKeyBase64,
                sendAttemptId = sendAttemptId,
                totalParts = totalParts,
                sendStatus = sendStatus,
                payload = payload,
                lastMsg = lastMsg,
                timestamp = timestamp
            )
        }
        if (convUpdated != 1) {
            throw AtomicTransactionAbortedException("Failed to install responder session for $requestId")
        }
    }

    @Transaction
    suspend fun promotePendingRekeyToAccepted(
        handshakeDao: HandshakeDao,
        conversationId: String,
        rekeyRequestId: String,
        ourEphemeralPublicKeyBase64: String,
        sharedPacketConvId: String,
        sessionKeyBase64: String,
        inboundSessionKeyBase64: String,
        pendingConfirmationKeyBase64: String,
        sendAttemptId: String?,
        totalParts: Int,
        sendStatus: String,
        payload: String
    ) {
        val conv = getConversationById(conversationId)
            ?: throw AtomicTransactionAbortedException("Conversation not found: $conversationId")
        val req = handshakeDao.getByRequestId(rekeyRequestId)
            ?: throw AtomicTransactionAbortedException("Rekey request not found: $rekeyRequestId")

        if (conv.handshakeStatus != "READY" ||
            conv.identityState != "PINNED_TOFU" ||
            conv.peerIdentityKeyBase64.isNullOrBlank() ||
            conv.pendingIncomingRekeyRequestId != rekeyRequestId ||
            conv.activeRekeyRequestId != null ||
            conv.previousRequestId != null ||
            conv.previousSharedPacketConvId != null ||
            conv.previousInboundSessionKeyBase64 != null ||
            conv.previousSessionRetiredAt != null ||
            sharedPacketConvId == conv.sharedPacketConvId ||
            req.conversationId != conversationId ||
            !req.isIncoming ||
            req.status != "PENDING_REKEY" ||
            (req.peerIdentityKeyBase64 != null && req.peerIdentityKeyBase64 != conv.peerIdentityKeyBase64)
        ) {
            throw AtomicTransactionAbortedException("Preconditions failed for promotePendingRekeyToAccepted($rekeyRequestId)")
        }
        if (countOtherConversationsWithSharedPacketConvId(conversationId, sharedPacketConvId) > 0) {
            throw SharedPacketConvIdCollisionException(
                sharedPacketConvId = sharedPacketConvId,
                message = "Duplicate sharedPacketConvId detected before promotePendingRekeyToAccepted($rekeyRequestId)"
            )
        }

        val reqUpdated = handshakeDao.markPendingRekeyAcceptedIfPending(
            requestId = rekeyRequestId,
            conversationId = conversationId,
            ourEphemeralPublicKeyBase64 = ourEphemeralPublicKeyBase64
        )
        if (reqUpdated != 1) {
            throw AtomicTransactionAbortedException("Failed to accept PENDING_REKEY $rekeyRequestId")
        }

        val convUpdated = runCheckingSharedPacketConvIdCollision(
            conversationDao = this,
            excludeConversationId = conversationId,
            sharedPacketConvId = sharedPacketConvId
        ) {
            installPendingRekeySessionQuery(
                id = conversationId,
                rekeyRequestId = rekeyRequestId,
                sharedPacketConvId = sharedPacketConvId,
                sessionKeyBase64 = sessionKeyBase64,
                inboundSessionKeyBase64 = inboundSessionKeyBase64,
                pendingConfirmationKeyBase64 = pendingConfirmationKeyBase64,
                sendAttemptId = sendAttemptId,
                totalParts = totalParts,
                sendStatus = sendStatus,
                payload = payload
            )
        }
        if (convUpdated != 1) {
            throw AtomicTransactionAbortedException("Failed to install isolated S2 pending session for $rekeyRequestId")
        }
    }

    @Transaction
    suspend fun installInitiatorResponseSessionAtomic(
        handshakeDao: HandshakeDao,
        conversationId: String,
        requestId: String,
        nextHandshakeStatus: String,
        peerIdentityKeyBase64: String,
        sharedPacketConvId: String,
        sessionKeyBase64: String,
        inboundSessionKeyBase64: String,
        pendingConfirmationKeyBase64: String,
        sendAttemptId: String?,
        totalParts: Int,
        sendStatus: String,
        payload: String,
        lastMsg: String,
        timestamp: Long
    ) {
        val conv = getConversationById(conversationId)
            ?: throw AtomicTransactionAbortedException("Conversation not found: $conversationId")
        val req = handshakeDao.getByRequestId(requestId)
            ?: throw AtomicTransactionAbortedException("Request not found: $requestId")

        if (nextHandshakeStatus !in listOf("PENDING_CONFIRM_SEND", "AWAITING_ACK") ||
            conv.identityState == "KEY_CHANGED_ALERT" ||
            conv.handshakeStatus != "WAITING" ||
            conv.currentRequestId != requestId ||
            req.conversationId != conversationId ||
            req.isIncoming ||
            req.status != "WAITING"
        ) {
            throw AtomicTransactionAbortedException("Preconditions failed for installInitiatorResponseSessionAtomic($requestId)")
        }
        if (conv.identityState == "PINNED_TOFU" &&
            (conv.peerIdentityKeyBase64.isNullOrBlank() || conv.peerIdentityKeyBase64 != peerIdentityKeyBase64)
        ) {
            throw AtomicTransactionAbortedException("Pinned peer identity mismatch in installInitiatorResponseSessionAtomic($requestId)")
        }
        if (countOtherConversationsWithSharedPacketConvId(conversationId, sharedPacketConvId) > 0) {
            throw SharedPacketConvIdCollisionException(
                sharedPacketConvId = sharedPacketConvId,
                message = "Duplicate sharedPacketConvId detected before installInitiatorResponseSessionAtomic($requestId)"
            )
        }

        val reqUpdated = handshakeDao.markOutgoingResponseProcessedIfWaiting(
            requestId = requestId,
            conversationId = conversationId,
            newStatus = nextHandshakeStatus
        )
        if (reqUpdated != 1) {
            throw AtomicTransactionAbortedException("Failed to update outgoing request $requestId to $nextHandshakeStatus")
        }

        val convUpdated = runCheckingSharedPacketConvIdCollision(
            conversationDao = this,
            excludeConversationId = conversationId,
            sharedPacketConvId = sharedPacketConvId
        ) {
            installInitiatorResponseSessionQuery(
                id = conversationId,
                requestId = requestId,
                newStatus = nextHandshakeStatus,
                peerIdentityKeyBase64 = peerIdentityKeyBase64,
                sharedPacketConvId = sharedPacketConvId,
                sessionKeyBase64 = sessionKeyBase64,
                inboundSessionKeyBase64 = inboundSessionKeyBase64,
                pendingConfirmationKeyBase64 = pendingConfirmationKeyBase64,
                sendAttemptId = sendAttemptId,
                totalParts = totalParts,
                sendStatus = sendStatus,
                payload = payload,
                lastMsg = lastMsg,
                timestamp = timestamp
            )
        }
        if (convUpdated != 1) {
            throw AtomicTransactionAbortedException("Failed to install initiator session for $requestId")
        }
    }

    @Transaction
    suspend fun markResponderReadyWithAck(
        handshakeDao: HandshakeDao,
        conversationId: String,
        requestId: String,
        peerIdentityKeyBase64: String,
        ackSendAttemptId: String?,
        ackTotalParts: Int,
        ackSendStatus: String,
        ackPayload: String,
        lastMsg: String,
        timestamp: Long
    ) {
        val conv = getConversationById(conversationId)
            ?: throw AtomicTransactionAbortedException("Conversation not found: $conversationId")
        val req = handshakeDao.getByRequestId(requestId)
            ?: throw AtomicTransactionAbortedException("Request not found: $requestId")

        if (conv.identityState == "KEY_CHANGED_ALERT" ||
            conv.handshakeStatus == "KEY_CHANGED_ALERT" ||
            conv.handshakeStatus != "WAITING" ||
            conv.currentRequestId != requestId ||
            req.conversationId != conversationId ||
            !req.isIncoming ||
            req.status != "ACCEPTED"
        ) {
            throw AtomicTransactionAbortedException("Preconditions failed for markResponderReadyWithAck($requestId)")
        }
        if (conv.identityState == "PINNED_TOFU" &&
            (conv.peerIdentityKeyBase64.isNullOrBlank() || conv.peerIdentityKeyBase64 != peerIdentityKeyBase64)
        ) {
            throw AtomicTransactionAbortedException("Pinned peer identity mismatch in markResponderReadyWithAck($requestId)")
        }
        if (req.peerIdentityKeyBase64 != null && req.peerIdentityKeyBase64 != peerIdentityKeyBase64) {
            throw AtomicTransactionAbortedException("Request peer identity mismatch in markResponderReadyWithAck($requestId)")
        }

        val reqUpdated = handshakeDao.markAcceptedToReadyIfMatches(
            requestId = requestId,
            conversationId = conversationId
        )
        if (reqUpdated != 1) {
            throw AtomicTransactionAbortedException("Failed to finalize responder request $requestId to READY")
        }

        val convUpdated = markConversationResponderReadyWithAckQuery(
            id = conversationId,
            requestId = requestId,
            peerIdentityKeyBase64 = peerIdentityKeyBase64,
            ackSendAttemptId = ackSendAttemptId,
            ackTotalParts = ackTotalParts,
            ackSendStatus = ackSendStatus,
            ackPayload = ackPayload,
            lastMsg = lastMsg,
            timestamp = timestamp
        )
        if (convUpdated != 1) {
            throw AtomicTransactionAbortedException("Failed to transition responder conversation $conversationId to READY")
        }
    }

    @Transaction
    suspend fun markInitiatorReadyFromAck(
        handshakeDao: HandshakeDao,
        conversationId: String,
        requestId: String,
        lastMsg: String,
        timestamp: Long
    ) {
        val conv = getConversationById(conversationId)
            ?: throw AtomicTransactionAbortedException("Conversation not found: $conversationId")
        val req = handshakeDao.getByRequestId(requestId)
            ?: throw AtomicTransactionAbortedException("Request not found: $requestId")

        if (conv.identityState != "PINNED_TOFU" ||
            conv.handshakeStatus !in listOf("PENDING_CONFIRM_SEND", "AWAITING_ACK") ||
            conv.currentRequestId != requestId ||
            req.conversationId != conversationId ||
            req.isIncoming ||
            req.status !in listOf("PENDING_CONFIRM_SEND", "AWAITING_ACK")
        ) {
            throw AtomicTransactionAbortedException("Preconditions failed for markInitiatorReadyFromAck($requestId)")
        }

        val reqUpdated = handshakeDao.markInitiatorConfirmedToReadyIfMatches(
            requestId = requestId,
            conversationId = conversationId
        )
        if (reqUpdated != 1) {
            throw AtomicTransactionAbortedException("Failed to finalize initiator request $requestId to READY")
        }

        val convUpdated = markConversationInitiatorReadyFromAckQuery(
            id = conversationId,
            requestId = requestId,
            lastMsg = lastMsg,
            timestamp = timestamp
        )
        if (convUpdated != 1) {
            throw AtomicTransactionAbortedException("Failed to transition initiator conversation $conversationId to READY")
        }
    }

    @Transaction
    suspend fun expireLegacyIncomingWaitingConversationAtomic(
        handshakeDao: HandshakeDao,
        conversationId: String,
        requestId: String,
        timestamp: Long
    ) {
        val conv = getConversationById(conversationId)
            ?: throw AtomicTransactionAbortedException("Conversation not found: $conversationId")
        val req = handshakeDao.getByRequestId(requestId)
            ?: throw AtomicTransactionAbortedException("Request not found: $requestId")

        if (conv.identityState != "UNPINNED" ||
            conv.handshakeStatus != "WAITING" ||
            conv.currentRequestId != requestId ||
            !conv.peerIdentityKeyBase64.isNullOrBlank() ||
            req.conversationId != conversationId ||
            !req.isIncoming ||
            req.status != "WAITING" ||
            !req.peerIdentityKeyBase64.isNullOrBlank() ||
            req.peerInitTimestamp != null
        ) {
            throw AtomicTransactionAbortedException("Preconditions failed for expireLegacyIncomingWaitingConversationAtomic($requestId)")
        }

        val reqUpdated = handshakeDao.expireLegacyIncomingWaitingIfNoIdentity(
            requestId = requestId,
            conversationId = conversationId
        )
        if (reqUpdated != 1) {
            throw AtomicTransactionAbortedException("Failed to expire legacy request $requestId")
        }

        val convUpdated = expireLegacyConversationIfNoIdentityQuery(
            id = conversationId,
            requestId = requestId,
            lastMsg = "انتهت صلاحية طلب المصافحة القديم — ابدأ مصافحة جديدة",
            timestamp = timestamp
        )
        if (convUpdated != 1) {
            throw AtomicTransactionAbortedException("Failed to expire legacy conversation $conversationId")
        }
    }

    @Transaction
    suspend fun flagKeyChangedAlertAtomic(
        handshakeDao: HandshakeDao,
        conversationId: String,
        lastMsg: String,
        timestamp: Long
    ) {
        getConversationById(conversationId)
            ?: throw AtomicTransactionAbortedException("Conversation not found: $conversationId")

        handshakeDao.expireOpenRequestsForConversation(conversationId)
        handshakeDao.clearAllAckRecoveryForConversation(conversationId)

        val updated = flagConversationKeyChangedAlertQuery(
            id = conversationId,
            lastMsg = lastMsg,
            timestamp = timestamp
        )
        if (updated != 1) {
            throw AtomicTransactionAbortedException("Failed to flag KEY_CHANGED_ALERT on $conversationId")
        }
    }

    // =========================================================================
    // Isolated S1/S2 Rekey Transactions (S1 stays READY until S2 promotion)
    // =========================================================================

    @Query(
        """
        UPDATE conversations
        SET pendingRekeySentIndices = :sentIndices,
            pendingRekeySendStatus = :sendStatus
        WHERE id = :id
          AND handshakeStatus = 'READY'
          AND identityState = 'PINNED_TOFU'
          AND pendingRekeySendType = :type
          AND pendingRekeySendAttemptId = :sendAttemptId
        """
    )
    suspend fun updatePendingRekeyProgressQuery(
        id: String,
        type: String,
        sendAttemptId: String,
        sentIndices: String,
        sendStatus: String
    ): Int

    @Query(
        """
        UPDATE conversations
        SET pendingRekeySendStatus = 'FAILED'
        WHERE id = :id
          AND handshakeStatus = 'READY'
          AND identityState = 'PINNED_TOFU'
          AND pendingRekeySendType = :type
          AND pendingRekeySendAttemptId = :sendAttemptId
        """
    )
    suspend fun markPendingRekeyFailedQuery(
        id: String,
        type: String,
        sendAttemptId: String
    ): Int

    @Query(
        """
        UPDATE conversations
        SET activeRekeyStatus = 'AWAITING_ACK',
            pendingRekeySentIndices = :sentIndices,
            pendingRekeySendStatus = 'SENT'
        WHERE id = :id
          AND handshakeStatus = 'READY'
          AND identityState = 'PINNED_TOFU'
          AND activeRekeyRequestId = :requestId
          AND activeRekeyStatus IN ('PENDING_CONFIRM_SEND', 'AWAITING_ACK')
          AND pendingRekeySendType = 'CONF'
          AND pendingRekeySendAttemptId = :sendAttemptId
        """
    )
    suspend fun transitionRekeyConfirmSentToAwaitingAckQuery(
        id: String,
        requestId: String,
        sendAttemptId: String,
        sentIndices: String
    ): Int

    @Query(
        """
        UPDATE conversations
        SET activeRekeyStatus = :newStatus,
            pendingRekeySharedPacketConvId = :sharedPacketConvId,
            pendingRekeySessionKeyBase64 = :sessionKeyBase64,
            pendingRekeyInboundSessionKeyBase64 = :inboundSessionKeyBase64,
            pendingRekeyConfirmationKeyBase64 = :pendingConfirmationKeyBase64,
            pendingRekeySendType = 'CONF',
            pendingRekeySendAttemptId = :sendAttemptId,
            pendingRekeyTotalParts = :totalParts,
            pendingRekeySentIndices = '',
            pendingRekeySendStatus = :sendStatus,
            pendingRekeyPayload = :payload
        WHERE id = :id
          AND handshakeStatus = 'READY'
          AND identityState = 'PINNED_TOFU'
          AND activeRekeyRequestId = :requestId
          AND activeRekeyStatus = 'WAITING'
          AND (sharedPacketConvId IS NULL OR sharedPacketConvId != :sharedPacketConvId)
          AND (previousSharedPacketConvId IS NULL OR previousSharedPacketConvId != :sharedPacketConvId)
        """
    )
    suspend fun installInitiatorRekeyResponseSessionQuery(
        id: String,
        requestId: String,
        newStatus: String,
        sharedPacketConvId: String,
        sessionKeyBase64: String,
        inboundSessionKeyBase64: String,
        pendingConfirmationKeyBase64: String,
        sendAttemptId: String?,
        totalParts: Int,
        sendStatus: String,
        payload: String
    ): Int

    @Query(
        """
        UPDATE conversations
        SET previousRequestId = currentRequestId,
            previousSharedPacketConvId = sharedPacketConvId,
            previousInboundSessionKeyBase64 = inboundSessionKeyBase64,
            previousSessionRetiredAt = :timestamp,
            currentRequestId = :rekeyRequestId,
            sharedPacketConvId = :newSharedPacketConvId,
            sessionKeyBase64 = :newSessionKeyBase64,
            inboundSessionKeyBase64 = :newInboundSessionKeyBase64,
            nextOutboundCounter = 1,
            activeRekeyRequestId = NULL,
            activeRekeyStatus = NULL,
            pendingRekeySharedPacketConvId = NULL,
            pendingRekeySessionKeyBase64 = NULL,
            pendingRekeyInboundSessionKeyBase64 = NULL,
            pendingRekeyConfirmationKeyBase64 = NULL,
            pendingRekeySendType = NULL,
            pendingRekeySendAttemptId = NULL,
            pendingRekeyTotalParts = 0,
            pendingRekeySentIndices = '',
            pendingRekeySendStatus = NULL,
            pendingRekeyPayload = NULL,
            lastMessage = :lastMsg,
            lastMessageTimestamp = :timestamp
        WHERE id = :id
          AND handshakeStatus = 'READY'
          AND identityState = 'PINNED_TOFU'
          AND activeRekeyRequestId = :rekeyRequestId
          AND activeRekeyStatus = 'WAITING'
          AND previousRequestId IS NULL
          AND previousSharedPacketConvId IS NULL
          AND previousInboundSessionKeyBase64 IS NULL
          AND previousSessionRetiredAt IS NULL
          AND sharedPacketConvId IS NOT NULL
          AND pendingRekeySharedPacketConvId = :newSharedPacketConvId
          AND sharedPacketConvId != :newSharedPacketConvId
        """
    )
    suspend fun promoteResponderRekeyToReadyQuery(
        id: String,
        rekeyRequestId: String,
        newSharedPacketConvId: String,
        newSessionKeyBase64: String,
        newInboundSessionKeyBase64: String,
        lastMsg: String,
        timestamp: Long
    ): Int

    @Query(
        """
        UPDATE conversations
        SET previousRequestId = currentRequestId,
            previousSharedPacketConvId = sharedPacketConvId,
            previousInboundSessionKeyBase64 = inboundSessionKeyBase64,
            previousSessionRetiredAt = :timestamp,
            currentRequestId = :rekeyRequestId,
            sharedPacketConvId = :newSharedPacketConvId,
            sessionKeyBase64 = :newSessionKeyBase64,
            inboundSessionKeyBase64 = :newInboundSessionKeyBase64,
            nextOutboundCounter = 1,
            pendingConfirmationKeyBase64 = NULL,
            pendingConfirmMessageId = NULL,
            pendingConfirmTotalParts = 0,
            pendingConfirmSentIndices = '',
            pendingHandshakeType = NULL,
            pendingHandshakeSendAttemptId = NULL,
            pendingHandshakeTotalParts = 0,
            pendingHandshakeSentIndices = '',
            pendingHandshakeSendStatus = NULL,
            pendingHandshakePayload = NULL,
            activeRekeyRequestId = NULL,
            activeRekeyStatus = NULL,
            pendingRekeySharedPacketConvId = NULL,
            pendingRekeySessionKeyBase64 = NULL,
            pendingRekeyInboundSessionKeyBase64 = NULL,
            pendingRekeyConfirmationKeyBase64 = NULL,
            pendingRekeySendType = NULL,
            pendingRekeySendAttemptId = NULL,
            pendingRekeyTotalParts = 0,
            pendingRekeySentIndices = '',
            pendingRekeySendStatus = NULL,
            pendingRekeyPayload = NULL,
            lastMessage = :lastMsg,
            lastMessageTimestamp = :timestamp
        WHERE id = :id
          AND handshakeStatus = 'READY'
          AND identityState = 'PINNED_TOFU'
          AND activeRekeyRequestId = :rekeyRequestId
          AND activeRekeyStatus IN ('PENDING_CONFIRM_SEND', 'AWAITING_ACK')
          AND previousRequestId IS NULL
          AND previousSharedPacketConvId IS NULL
          AND previousInboundSessionKeyBase64 IS NULL
          AND previousSessionRetiredAt IS NULL
          AND sharedPacketConvId IS NOT NULL
          AND pendingRekeySharedPacketConvId = :newSharedPacketConvId
          AND sharedPacketConvId != :newSharedPacketConvId
        """
    )
    suspend fun promoteInitiatorRekeyToReadyFromAckQuery(
        id: String,
        rekeyRequestId: String,
        newSharedPacketConvId: String,
        newSessionKeyBase64: String,
        newInboundSessionKeyBase64: String,
        lastMsg: String,
        timestamp: Long
    ): Int

    @Query(
        """
        UPDATE conversations
        SET activeRekeyRequestId = NULL,
            activeRekeyStatus = NULL,
            pendingRekeySharedPacketConvId = NULL,
            pendingRekeySessionKeyBase64 = NULL,
            pendingRekeyInboundSessionKeyBase64 = NULL,
            pendingRekeyConfirmationKeyBase64 = NULL,
            pendingRekeySendType = NULL,
            pendingRekeySendAttemptId = NULL,
            pendingRekeyTotalParts = 0,
            pendingRekeySentIndices = '',
            pendingRekeySendStatus = NULL,
            pendingRekeyPayload = NULL
        WHERE id = :id
          AND handshakeStatus = 'READY'
          AND identityState = 'PINNED_TOFU'
          AND activeRekeyRequestId = :expectedRekeyRequestId
        """
    )
    suspend fun clearActiveRekeyStateQuery(
        id: String,
        expectedRekeyRequestId: String
    ): Int

    @Query(
        """
        UPDATE conversations
        SET pendingIncomingRekeyRequestId = :winningRekeyRequestId,
            activeRekeyRequestId = NULL,
            activeRekeyStatus = NULL,
            pendingRekeySharedPacketConvId = NULL,
            pendingRekeySessionKeyBase64 = NULL,
            pendingRekeyInboundSessionKeyBase64 = NULL,
            pendingRekeyConfirmationKeyBase64 = NULL,
            pendingRekeySendType = NULL,
            pendingRekeySendAttemptId = NULL,
            pendingRekeyTotalParts = 0,
            pendingRekeySentIndices = '',
            pendingRekeySendStatus = NULL,
            pendingRekeyPayload = NULL
        WHERE id = :id
          AND handshakeStatus = 'READY'
          AND identityState = 'PINNED_TOFU'
          AND activeRekeyRequestId = :expectedLosingRequestId
          AND activeRekeyStatus = 'WAITING'
          AND pendingIncomingRekeyRequestId IS NULL
        """
    )
    suspend fun clearActiveRekeyAndSetPendingIncomingQuery(
        id: String,
        expectedLosingRequestId: String,
        winningRekeyRequestId: String
    ): Int

    @Transaction
    suspend fun recordRekeyHandshakeSentPartAtomic(
        handshakeDao: HandshakeDao,
        conversationId: String,
        expectedType: String,
        sendAttemptId: String,
        partIndex: Int,
        totalParts: Int,
        isSuccess: Boolean
    ): String? {
        val conv = getConversationById(conversationId) ?: return null
        if (conv.identityState == "KEY_CHANGED_ALERT" || conv.handshakeStatus != "READY") {
            return null
        }
        val reqId = conv.activeRekeyRequestId ?: return null
        val isExpectedStage = when (expectedType) {
            "CONF" -> conv.activeRekeyStatus in listOf("PENDING_CONFIRM_SEND", "AWAITING_ACK")
            "INIT", "RESP" -> conv.activeRekeyStatus == "WAITING"
            else -> false
        }
        if (!isExpectedStage ||
            conv.pendingRekeySendType != expectedType ||
            conv.pendingRekeySendAttemptId == null ||
            conv.pendingRekeySendAttemptId != sendAttemptId
        ) {
            return null
        }

        if (!isSuccess) {
            markPendingRekeyFailedQuery(
                id = conversationId,
                type = expectedType,
                sendAttemptId = sendAttemptId
            )
            return "FAILED"
        }

        val expectedTotalParts = if (conv.pendingRekeyTotalParts > 0) conv.pendingRekeyTotalParts else totalParts
        if (expectedTotalParts <= 0 || partIndex !in 1..expectedTotalParts) {
            return null
        }

        val sentIndices = if (conv.pendingRekeySentIndices.isBlank()) {
            mutableSetOf()
        } else {
            conv.pendingRekeySentIndices.split(",").mapNotNull { it.toIntOrNull() }.toMutableSet()
        }

        val isNewPart = sentIndices.add(partIndex)
        val sortedIndices = sentIndices.sorted().joinToString(",")

        if (sentIndices.size >= expectedTotalParts) {
            if (expectedType == "CONF") {
                val req = handshakeDao.getByRequestId(reqId)
                    ?: throw AtomicTransactionAbortedException("Rekey request not found for CONF AWAITING_ACK: $reqId")
                if (req.conversationId != conversationId ||
                    req.isIncoming ||
                    req.status !in listOf("PENDING_CONFIRM_SEND", "AWAITING_ACK")
                ) {
                    throw AtomicTransactionAbortedException("Preconditions failed syncing rekey AWAITING_ACK on $reqId")
                }

                val updatedConv = transitionRekeyConfirmSentToAwaitingAckQuery(
                    id = conversationId,
                    requestId = reqId,
                    sendAttemptId = sendAttemptId,
                    sentIndices = sortedIndices
                )
                if (updatedConv != 1) {
                    throw AtomicTransactionAbortedException("Failed to transition rekey on $conversationId to AWAITING_ACK")
                }

                val updatedReq = handshakeDao.markOutgoingConfirmSentToAwaitingAckIfPending(
                    requestId = reqId,
                    conversationId = conversationId
                )
                if (updatedReq != 1) {
                    throw AtomicTransactionAbortedException("Failed to sync rekey handshake_requests $reqId to AWAITING_ACK")
                }
                return "AWAITING_ACK"
            } else {
                updatePendingRekeyProgressQuery(
                    id = conversationId,
                    type = expectedType,
                    sendAttemptId = sendAttemptId,
                    sentIndices = sortedIndices,
                    sendStatus = "SENT"
                )
                return "SENT"
            }
        } else if (isNewPart) {
            updatePendingRekeyProgressQuery(
                id = conversationId,
                type = expectedType,
                sendAttemptId = sendAttemptId,
                sentIndices = sortedIndices,
                sendStatus = "SENDING"
            )
            return "SENDING"
        }
        return null
    }

    @Transaction
    suspend fun installInitiatorRekeyResponseAtomic(
        handshakeDao: HandshakeDao,
        conversationId: String,
        requestId: String,
        nextRekeyStatus: String,
        peerIdentityKeyBase64: String,
        sharedPacketConvId: String,
        sessionKeyBase64: String,
        inboundSessionKeyBase64: String,
        pendingConfirmationKeyBase64: String,
        sendAttemptId: String?,
        totalParts: Int,
        sendStatus: String,
        payload: String
    ) {
        val conv = getConversationById(conversationId)
            ?: throw AtomicTransactionAbortedException("Conversation not found: $conversationId")
        val req = handshakeDao.getByRequestId(requestId)
            ?: throw AtomicTransactionAbortedException("Rekey request not found: $requestId")

        if (nextRekeyStatus !in listOf("PENDING_CONFIRM_SEND", "AWAITING_ACK") ||
            conv.handshakeStatus != "READY" ||
            conv.identityState != "PINNED_TOFU" ||
            conv.peerIdentityKeyBase64.isNullOrBlank() ||
            conv.peerIdentityKeyBase64 != peerIdentityKeyBase64 ||
            conv.activeRekeyRequestId != requestId ||
            conv.activeRekeyStatus != "WAITING" ||
            sharedPacketConvId == conv.sharedPacketConvId ||
            sharedPacketConvId == conv.previousSharedPacketConvId ||
            req.conversationId != conversationId ||
            req.isIncoming ||
            req.status != "WAITING"
        ) {
            throw AtomicTransactionAbortedException("Preconditions failed for installInitiatorRekeyResponseAtomic($requestId)")
        }
        if (countOtherConversationsWithSharedPacketConvId(conversationId, sharedPacketConvId) > 0) {
            throw SharedPacketConvIdCollisionException(
                sharedPacketConvId = sharedPacketConvId,
                message = "Duplicate sharedPacketConvId detected before installInitiatorRekeyResponseAtomic($requestId)"
            )
        }

        val reqUpdated = handshakeDao.markOutgoingResponseProcessedIfWaiting(
            requestId = requestId,
            conversationId = conversationId,
            newStatus = nextRekeyStatus
        )
        if (reqUpdated != 1) {
            throw AtomicTransactionAbortedException("Failed to update outgoing rekey request $requestId to $nextRekeyStatus")
        }

        val convUpdated = runCheckingSharedPacketConvIdCollision(
            conversationDao = this,
            excludeConversationId = conversationId,
            sharedPacketConvId = sharedPacketConvId
        ) {
            installInitiatorRekeyResponseSessionQuery(
                id = conversationId,
                requestId = requestId,
                newStatus = nextRekeyStatus,
                sharedPacketConvId = sharedPacketConvId,
                sessionKeyBase64 = sessionKeyBase64,
                inboundSessionKeyBase64 = inboundSessionKeyBase64,
                pendingConfirmationKeyBase64 = pendingConfirmationKeyBase64,
                sendAttemptId = sendAttemptId,
                totalParts = totalParts,
                sendStatus = sendStatus,
                payload = payload
            )
        }
        if (convUpdated != 1) {
            throw AtomicTransactionAbortedException("Failed to install isolated initiator rekey session for $requestId")
        }
    }

    @Transaction
    suspend fun promoteResponderRekeyToReadyWithAckAtomic(
        handshakeDao: HandshakeDao,
        conversationId: String,
        rekeyRequestId: String,
        peerIdentityKeyBase64: String,
        ackConfirmationKeyBase64: String,
        ackSendAttemptId: String?,
        ackTotalParts: Int,
        ackSendStatus: String,
        ackPayload: String,
        lastMsg: String,
        timestamp: Long
    ) {
        val conv = getConversationById(conversationId)
            ?: throw AtomicTransactionAbortedException("Conversation not found: $conversationId")
        val req = handshakeDao.getByRequestId(rekeyRequestId)
            ?: throw AtomicTransactionAbortedException("Rekey request not found: $rekeyRequestId")

        val newSharedConvId = conv.pendingRekeySharedPacketConvId
            ?: throw AtomicTransactionAbortedException("Missing pendingRekeySharedPacketConvId for $rekeyRequestId")
        val newSessionKey = conv.pendingRekeySessionKeyBase64
            ?: throw AtomicTransactionAbortedException("Missing pendingRekeySessionKeyBase64 for $rekeyRequestId")
        val newInboundKey = conv.pendingRekeyInboundSessionKeyBase64
            ?: throw AtomicTransactionAbortedException("Missing pendingRekeyInboundSessionKeyBase64 for $rekeyRequestId")

        if (conv.handshakeStatus != "READY" ||
            conv.identityState != "PINNED_TOFU" ||
            conv.peerIdentityKeyBase64.isNullOrBlank() ||
            conv.peerIdentityKeyBase64 != peerIdentityKeyBase64 ||
            conv.activeRekeyRequestId != rekeyRequestId ||
            conv.activeRekeyStatus != "WAITING" ||
            conv.previousRequestId != null ||
            conv.previousSharedPacketConvId != null ||
            conv.previousInboundSessionKeyBase64 != null ||
            conv.previousSessionRetiredAt != null ||
            conv.sharedPacketConvId == null ||
            conv.sharedPacketConvId == newSharedConvId ||
            req.conversationId != conversationId ||
            !req.isIncoming ||
            req.status != "ACCEPTED"
        ) {
            throw AtomicTransactionAbortedException("Preconditions failed for promoteResponderRekeyToReadyWithAckAtomic($rekeyRequestId)")
        }
        if (countOtherConversationsWithSharedPacketConvId(conversationId, newSharedConvId) > 0) {
            throw SharedPacketConvIdCollisionException(
                sharedPacketConvId = newSharedConvId,
                message = "Duplicate sharedPacketConvId detected before promoteResponderRekeyToReadyWithAckAtomic($rekeyRequestId)"
            )
        }

        val reqUpdated = handshakeDao.markAcceptedToReadyWithAckIfMatches(
            requestId = rekeyRequestId,
            conversationId = conversationId,
            ackConfirmationKeyBase64 = ackConfirmationKeyBase64,
            ackPayload = ackPayload,
            ackSendAttemptId = ackSendAttemptId,
            ackTotalParts = ackTotalParts,
            ackSendStatus = ackSendStatus
        )
        if (reqUpdated != 1) {
            throw AtomicTransactionAbortedException("Failed to finalize responder rekey request $rekeyRequestId to READY")
        }

        val convUpdated = runCheckingSharedPacketConvIdCollision(
            conversationDao = this,
            excludeConversationId = conversationId,
            sharedPacketConvId = newSharedConvId
        ) {
            promoteResponderRekeyToReadyQuery(
                id = conversationId,
                rekeyRequestId = rekeyRequestId,
                newSharedPacketConvId = newSharedConvId,
                newSessionKeyBase64 = newSessionKey,
                newInboundSessionKeyBase64 = newInboundKey,
                lastMsg = lastMsg,
                timestamp = timestamp
            )
        }
        if (convUpdated != 1) {
            throw AtomicTransactionAbortedException("Failed to promote responder S2 session on $conversationId")
        }
    }

    @Transaction
    suspend fun promoteInitiatorRekeyToReadyFromAckAtomic(
        handshakeDao: HandshakeDao,
        conversationId: String,
        rekeyRequestId: String,
        lastMsg: String,
        timestamp: Long
    ) {
        val conv = getConversationById(conversationId)
            ?: throw AtomicTransactionAbortedException("Conversation not found: $conversationId")
        val req = handshakeDao.getByRequestId(rekeyRequestId)
            ?: throw AtomicTransactionAbortedException("Rekey request not found: $rekeyRequestId")

        val newSharedConvId = conv.pendingRekeySharedPacketConvId
            ?: throw AtomicTransactionAbortedException("Missing pendingRekeySharedPacketConvId for $rekeyRequestId")
        val newSessionKey = conv.pendingRekeySessionKeyBase64
            ?: throw AtomicTransactionAbortedException("Missing pendingRekeySessionKeyBase64 for $rekeyRequestId")
        val newInboundKey = conv.pendingRekeyInboundSessionKeyBase64
            ?: throw AtomicTransactionAbortedException("Missing pendingRekeyInboundSessionKeyBase64 for $rekeyRequestId")

        if (conv.handshakeStatus != "READY" ||
            conv.identityState != "PINNED_TOFU" ||
            conv.activeRekeyRequestId != rekeyRequestId ||
            conv.activeRekeyStatus !in listOf("PENDING_CONFIRM_SEND", "AWAITING_ACK") ||
            conv.previousRequestId != null ||
            conv.previousSharedPacketConvId != null ||
            conv.previousInboundSessionKeyBase64 != null ||
            conv.previousSessionRetiredAt != null ||
            conv.sharedPacketConvId == null ||
            conv.sharedPacketConvId == newSharedConvId ||
            req.conversationId != conversationId ||
            req.isIncoming ||
            req.status !in listOf("PENDING_CONFIRM_SEND", "AWAITING_ACK")
        ) {
            throw AtomicTransactionAbortedException("Preconditions failed for promoteInitiatorRekeyToReadyFromAckAtomic($rekeyRequestId)")
        }
        if (countOtherConversationsWithSharedPacketConvId(conversationId, newSharedConvId) > 0) {
            throw SharedPacketConvIdCollisionException(
                sharedPacketConvId = newSharedConvId,
                message = "Duplicate sharedPacketConvId detected before promoteInitiatorRekeyToReadyFromAckAtomic($rekeyRequestId)"
            )
        }

        val reqUpdated = handshakeDao.markInitiatorConfirmedToReadyIfMatches(
            requestId = rekeyRequestId,
            conversationId = conversationId
        )
        if (reqUpdated != 1) {
            throw AtomicTransactionAbortedException("Failed to finalize initiator rekey request $rekeyRequestId to READY")
        }

        val convUpdated = runCheckingSharedPacketConvIdCollision(
            conversationDao = this,
            excludeConversationId = conversationId,
            sharedPacketConvId = newSharedConvId
        ) {
            promoteInitiatorRekeyToReadyFromAckQuery(
                id = conversationId,
                rekeyRequestId = rekeyRequestId,
                newSharedPacketConvId = newSharedConvId,
                newSessionKeyBase64 = newSessionKey,
                newInboundSessionKeyBase64 = newInboundKey,
                lastMsg = lastMsg,
                timestamp = timestamp
            )
        }
        if (convUpdated != 1) {
            throw AtomicTransactionAbortedException("Failed to promote initiator S2 session on $conversationId")
        }
    }

    @Transaction
    suspend fun applyIncomingNormalRejectRekeyAtomic(
        handshakeDao: HandshakeDao,
        conversationId: String,
        rekeyRequestId: String,
        localReceiptTimeMs: Long
    ) {
        val conv = getConversationById(conversationId)
            ?: throw AtomicTransactionAbortedException("Conversation not found: $conversationId")
        val req = handshakeDao.getByRequestId(rekeyRequestId)
            ?: throw AtomicTransactionAbortedException("Rekey request not found: $rekeyRequestId")

        if (conv.handshakeStatus != "READY" ||
            conv.identityState != "PINNED_TOFU" ||
            conv.activeRekeyRequestId != rekeyRequestId ||
            conv.activeRekeyStatus != "WAITING" ||
            req.conversationId != conversationId ||
            req.isIncoming ||
            req.status != "WAITING"
        ) {
            throw AtomicTransactionAbortedException("Preconditions failed for applyIncomingNormalRejectRekeyAtomic($rekeyRequestId)")
        }

        val reqUpdated = handshakeDao.markOutgoingRejectedIfWaiting(
            requestId = rekeyRequestId,
            conversationId = conversationId,
            rejectedAt = localReceiptTimeMs
        )
        if (reqUpdated != 1) {
            throw AtomicTransactionAbortedException("Failed to mark rekey request $rekeyRequestId REJECTED")
        }

        val convUpdated = clearActiveRekeyStateQuery(
            id = conversationId,
            expectedRekeyRequestId = rekeyRequestId
        )
        if (convUpdated != 1) {
            throw AtomicTransactionAbortedException("Failed to clear activeRekey state for $rekeyRequestId")
        }
    }

    @Transaction
    suspend fun applyIncomingTieBreakRejectRekeyAtomic(
        handshakeDao: HandshakeDao,
        conversationId: String,
        losingRequestId: String,
        winningInit: WinningInitAdoptionData,
        localReceiptTimeMs: Long
    ) {
        val conv = getConversationById(conversationId)
            ?: throw AtomicTransactionAbortedException("Conversation not found: $conversationId")
        val losingReq = handshakeDao.getByRequestId(losingRequestId)
            ?: throw AtomicTransactionAbortedException("Losing rekey request not found: $losingRequestId")

        if (conv.handshakeStatus != "READY" ||
            conv.identityState != "PINNED_TOFU" ||
            conv.peerIdentityKeyBase64.isNullOrBlank() ||
            conv.peerIdentityKeyBase64 != winningInit.peerIdentityKeyBase64 ||
            conv.activeRekeyRequestId != losingRequestId ||
            conv.activeRekeyStatus != "WAITING" ||
            conv.pendingIncomingRekeyRequestId != null ||
            winningInit.requestId == losingRequestId ||
            losingReq.conversationId != conversationId ||
            losingReq.isIncoming ||
            losingReq.status != "WAITING"
        ) {
            throw AtomicTransactionAbortedException("Preconditions failed for applyIncomingTieBreakRejectRekeyAtomic($losingRequestId)")
        }

        val existingWinReq = handshakeDao.getByRequestId(winningInit.requestId)
        val closedLosing = handshakeDao.markOutgoingRejectedIfWaiting(
            requestId = losingRequestId,
            conversationId = conversationId,
            rejectedAt = null
        )
        if (closedLosing != 1) {
            throw AtomicTransactionAbortedException("Failed to close losing rekey request $losingRequestId")
        }

        persistOrValidateWinningRekeyInit(
            handshakeDao = handshakeDao,
            conversationId = conversationId,
            existingWinReq = existingWinReq,
            winningInit = winningInit,
            localReceiptTimeMs = localReceiptTimeMs
        )

        val convUpdated = clearActiveRekeyAndSetPendingIncomingQuery(
            id = conversationId,
            expectedLosingRequestId = losingRequestId,
            winningRekeyRequestId = winningInit.requestId
        )
        if (convUpdated != 1) {
            throw AtomicTransactionAbortedException("Failed to adopt winning rekey request ${winningInit.requestId}")
        }
    }

    @Transaction
    suspend fun handleIncomingRekeyInitWithTieBreakAtomic(
        handshakeDao: HandshakeDao,
        conversationId: String,
        losingRequestId: String,
        winningInit: WinningInitAdoptionData,
        localReceiptTimeMs: Long
    ) {
        applyIncomingTieBreakRejectRekeyAtomic(
            handshakeDao = handshakeDao,
            conversationId = conversationId,
            losingRequestId = losingRequestId,
            winningInit = winningInit,
            localReceiptTimeMs = localReceiptTimeMs
        )
    }

    @Transaction
    suspend fun recordRekeyTiebreakLossRejectAtomic(
        handshakeDao: HandshakeDao,
        conversationId: String,
        expectedWinningRequestId: String,
        losingIncomingInit: WinningInitAdoptionData,
        rejectPacketTimestamp: Long,
        rejectPayload: String,
        rejectSendAttemptId: String?,
        rejectTotalParts: Int,
        rejectSendStatus: String,
        localReceiptTimeMs: Long
    ) {
        val conv = getConversationById(conversationId)
            ?: throw AtomicTransactionAbortedException("Conversation not found: $conversationId")
        val winningReq = handshakeDao.getByRequestId(expectedWinningRequestId)
            ?: throw AtomicTransactionAbortedException("Winning rekey request not found: $expectedWinningRequestId")

        if (conv.handshakeStatus != "READY" ||
            conv.identityState != "PINNED_TOFU" ||
            conv.activeRekeyRequestId != expectedWinningRequestId ||
            conv.activeRekeyStatus != "WAITING" ||
            winningReq.conversationId != conversationId ||
            winningReq.isIncoming ||
            winningReq.status != "WAITING" ||
            losingIncomingInit.requestId == expectedWinningRequestId
        ) {
            throw AtomicTransactionAbortedException("Preconditions failed for recordRekeyTiebreakLossRejectAtomic")
        }

        val existingLosing = handshakeDao.getByRequestId(losingIncomingInit.requestId)
        if (existingLosing == null) {
            insertNewStrictOrAbort(
                handshakeDao = handshakeDao,
                request = HandshakeEntity(
                    requestId = losingIncomingInit.requestId,
                    conversationId = conversationId,
                    phoneNumber = losingIncomingInit.phoneNumber,
                    isIncoming = true,
                    status = "REJECTED",
                    createdAt = localReceiptTimeMs,
                    expiredAt = losingIncomingInit.expiredAt,
                    rejectedAt = null,
                    ephemeralPrivateKeyBase64 = null,
                    peerEphemeralPublicKeyBase64 = losingIncomingInit.peerEphemeralPublicKeyBase64,
                    peerIdentityKeyBase64 = losingIncomingInit.peerIdentityKeyBase64,
                    peerInitTimestamp = losingIncomingInit.peerInitTimestamp,
                    peerInitSignatureBase64 = losingIncomingInit.peerInitSignatureBase64,
                    rejectPacketTimestamp = rejectPacketTimestamp,
                    rejectPayload = rejectPayload,
                    rejectSendAttemptId = rejectSendAttemptId,
                    rejectTotalParts = rejectTotalParts,
                    rejectSentIndices = "",
                    rejectSendStatus = rejectSendStatus,
                    isRekey = true
                )
            )
        } else {
            if (existingLosing.conversationId != conversationId ||
                !existingLosing.isIncoming ||
                existingLosing.peerEphemeralPublicKeyBase64 != losingIncomingInit.peerEphemeralPublicKeyBase64 ||
                existingLosing.peerIdentityKeyBase64 != losingIncomingInit.peerIdentityKeyBase64 ||
                existingLosing.status !in listOf("PENDING_REKEY", "REJECTED")
            ) {
                throw AtomicTransactionAbortedException("Existing losing rekey request mismatch in recordRekeyTiebreakLossRejectAtomic")
            }
            if (existingLosing.status == "PENDING_REKEY") {
                val updated = handshakeDao.markPendingRekeyDismissedIfPending(
                    requestId = losingIncomingInit.requestId,
                    conversationId = conversationId,
                    rejectPacketTimestamp = rejectPacketTimestamp,
                    rejectPayload = rejectPayload,
                    rejectSendAttemptId = rejectSendAttemptId,
                    rejectTotalParts = rejectTotalParts,
                    rejectSendStatus = rejectSendStatus
                )
                if (updated != 1) {
                    throw AtomicTransactionAbortedException("Failed to reject existing PENDING_REKEY losing request")
                }
            }
        }
    }
}
