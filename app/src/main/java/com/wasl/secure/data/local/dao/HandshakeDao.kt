package com.wasl.secure.data.local.dao

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import androidx.room.Transaction
import androidx.room.Update
import com.wasl.secure.data.local.entity.HandshakeEntity
import kotlinx.coroutines.flow.Flow

@Dao
interface HandshakeDao {

    @Query("SELECT * FROM handshake_requests WHERE requestId = :requestId LIMIT 1")
    suspend fun getByRequestId(requestId: String): HandshakeEntity?

    @Query("SELECT * FROM handshake_requests WHERE requestId = :requestId LIMIT 1")
    fun observeByRequestId(requestId: String): Flow<HandshakeEntity?>

    @Query("SELECT * FROM handshake_requests WHERE phoneNumber = :phone AND status = 'WAITING' ORDER BY createdAt DESC LIMIT 1")
    suspend fun getActiveWaitingRequest(phone: String): HandshakeEntity?

    @Query("SELECT * FROM handshake_requests WHERE conversationId = :conversationId AND isIncoming = 0 AND status = 'WAITING' ORDER BY createdAt DESC LIMIT 1")
    suspend fun getActiveOutgoingWaitingRequest(conversationId: String): HandshakeEntity?

    @Query("SELECT * FROM handshake_requests WHERE conversationId = :conversationId AND isIncoming = 1 AND status = 'WAITING' ORDER BY createdAt DESC LIMIT 1")
    suspend fun getActiveIncomingWaitingRequest(conversationId: String): HandshakeEntity?

    @Query("SELECT * FROM handshake_requests WHERE isIncoming = 1 AND status = 'WAITING' ORDER BY createdAt DESC")
    fun getPendingIncomingRequests(): Flow<List<HandshakeEntity>>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertOrUpdate(request: HandshakeEntity)

    @Update
    suspend fun update(request: HandshakeEntity)

    @Query("UPDATE handshake_requests SET status = :status WHERE requestId = :requestId")
    suspend fun updateStatus(requestId: String, status: String)

    @Query("UPDATE handshake_requests SET status = :status, rejectedAt = :rejectedAt WHERE requestId = :requestId")
    suspend fun updateStatusAndRejectedAt(requestId: String, status: String, rejectedAt: Long?)

    @Insert(onConflict = OnConflictStrategy.ABORT)
    suspend fun insertNewStrict(request: HandshakeEntity)

    @Query("SELECT * FROM handshake_requests WHERE requestId = :requestId AND conversationId = :conversationId LIMIT 1")
    suspend fun getByRequestIdAndConversation(requestId: String, conversationId: String): HandshakeEntity?

    @Query("SELECT * FROM handshake_requests WHERE rejectSendAttemptId = :attemptId LIMIT 1")
    suspend fun getByRejectSendAttemptId(attemptId: String): HandshakeEntity?

    @Query("SELECT * FROM handshake_requests WHERE ackSendAttemptId = :attemptId LIMIT 1")
    suspend fun getByAckSendAttemptId(attemptId: String): HandshakeEntity?

    @Query(
        """
        SELECT * FROM handshake_requests
        WHERE conversationId = :conversationId
          AND isIncoming = 0
          AND isRekey = 1
          AND status = 'REJECTED'
          AND rejectedAt IS NOT NULL
        ORDER BY rejectedAt DESC
        LIMIT 1
        """
    )
    suspend fun getLatestOutgoingRekeyNormalRejection(conversationId: String): HandshakeEntity?

    @Query("SELECT * FROM handshake_requests WHERE conversationId = :conversationId ORDER BY createdAt DESC")
    fun observeRequestsForConversation(conversationId: String): Flow<List<HandshakeEntity>>

    @Query("SELECT * FROM handshake_requests WHERE conversationId = :conversationId AND isIncoming = 0 AND status = 'WAITING' ORDER BY createdAt DESC")
    suspend fun getActiveOutgoingWaitingRequests(conversationId: String): List<HandshakeEntity>

    @Query("SELECT * FROM handshake_requests WHERE conversationId = :conversationId AND isIncoming = 1 AND status = 'WAITING' ORDER BY createdAt DESC")
    suspend fun getActiveIncomingWaitingRequestsForConversation(conversationId: String): List<HandshakeEntity>

    @Query("SELECT * FROM handshake_requests WHERE conversationId = :conversationId AND isIncoming = 1 AND status = 'PENDING_REKEY' ORDER BY createdAt DESC LIMIT 1")
    suspend fun getPendingRekeyForConversation(conversationId: String): HandshakeEntity?

    @Query("SELECT * FROM handshake_requests WHERE conversationId = :conversationId AND isIncoming = 1 AND status = 'REJECTED' ORDER BY createdAt DESC LIMIT 1")
    suspend fun getLatestRejectedIncomingRequest(conversationId: String): HandshakeEntity?

    @Query("SELECT * FROM handshake_requests WHERE conversationId = :conversationId AND isIncoming = 1 AND status = 'WAITING' AND peerIdentityKeyBase64 = :peerIdentityKeyBase64 ORDER BY createdAt DESC LIMIT 1")
    suspend fun getIncomingTieBreakRejectCandidate(conversationId: String, peerIdentityKeyBase64: String): HandshakeEntity?

    @Query("SELECT peerIdentityKeyBase64 FROM handshake_requests WHERE conversationId = :conversationId AND peerIdentityKeyBase64 IS NOT NULL AND length(trim(peerIdentityKeyBase64)) > 0 ORDER BY createdAt DESC LIMIT 1")
    suspend fun getRecordedPeerIdentityForConversation(conversationId: String): String?

    @Query(
        """
        UPDATE handshake_requests
        SET status = 'REJECTED',
            rejectedAt = :rejectedAt
        WHERE requestId = :requestId
          AND conversationId = :conversationId
          AND isIncoming = 0
          AND status = 'WAITING'
        """
    )
    suspend fun markOutgoingRejectedIfWaiting(
        requestId: String,
        conversationId: String,
        rejectedAt: Long?
    ): Int

    @Query(
        """
        UPDATE handshake_requests
        SET status = :status,
            rejectedAt = :rejectedAt
        WHERE requestId = :requestId
          AND status = 'WAITING'
        """
    )
    suspend fun updateStatusAndRejectedAtIfWaiting(
        requestId: String,
        status: String,
        rejectedAt: Long?
    ): Int

    @Query(
        """
        UPDATE handshake_requests
        SET status = 'REJECTED',
            rejectedAt = NULL,
            rejectPacketTimestamp = :rejectPacketTimestamp,
            rejectPayload = :rejectPayload,
            rejectSendAttemptId = :rejectSendAttemptId,
            rejectTotalParts = :rejectTotalParts,
            rejectSentIndices = '',
            rejectSendStatus = :rejectSendStatus
        WHERE requestId = :requestId
          AND conversationId = :conversationId
          AND isIncoming = 1
          AND status = 'WAITING'
        """
    )
    suspend fun markIncomingInitRejectedWithPayloadIfWaiting(
        requestId: String,
        conversationId: String,
        rejectPacketTimestamp: Long,
        rejectPayload: String,
        rejectSendAttemptId: String?,
        rejectTotalParts: Int,
        rejectSendStatus: String
    ): Int

    @Query(
        """
        UPDATE handshake_requests
        SET status = 'REJECTED',
            rejectedAt = NULL,
            rejectPacketTimestamp = :rejectPacketTimestamp,
            rejectPayload = :rejectPayload,
            rejectSendAttemptId = :rejectSendAttemptId,
            rejectTotalParts = :rejectTotalParts,
            rejectSentIndices = '',
            rejectSendStatus = :rejectSendStatus
        WHERE requestId = :requestId
          AND conversationId = :conversationId
          AND isIncoming = 1
          AND status = 'PENDING_REKEY'
        """
    )
    suspend fun markPendingRekeyDismissedIfPending(
        requestId: String,
        conversationId: String,
        rejectPacketTimestamp: Long,
        rejectPayload: String,
        rejectSendAttemptId: String?,
        rejectTotalParts: Int,
        rejectSendStatus: String
    ): Int

    @Query(
        """
        UPDATE handshake_requests
        SET status = 'ACCEPTED',
            rejectedAt = NULL,
            ourEphemeralPublicKeyBase64 = COALESCE(:ourEphemeralPublicKeyBase64, ourEphemeralPublicKeyBase64),
            ephemeralPrivateKeyBase64 = NULL
        WHERE requestId = :requestId
          AND conversationId = :conversationId
          AND isIncoming = 1
          AND status = 'WAITING'
        """
    )
    suspend fun markIncomingAcceptedIfWaiting(
        requestId: String,
        conversationId: String,
        ourEphemeralPublicKeyBase64: String?
    ): Int

    @Query(
        """
        UPDATE handshake_requests
        SET status = 'ACCEPTED',
            rejectedAt = NULL,
            ourEphemeralPublicKeyBase64 = COALESCE(:ourEphemeralPublicKeyBase64, ourEphemeralPublicKeyBase64),
            ephemeralPrivateKeyBase64 = NULL
        WHERE requestId = :requestId
          AND conversationId = :conversationId
          AND isIncoming = 1
          AND status = 'PENDING_REKEY'
        """
    )
    suspend fun markPendingRekeyAcceptedIfPending(
        requestId: String,
        conversationId: String,
        ourEphemeralPublicKeyBase64: String?
    ): Int

    @Query(
        """
        UPDATE handshake_requests
        SET status = :newStatus,
            rejectedAt = NULL,
            peerEphemeralPublicKeyBase64 = COALESCE(:peerEphemeralPublicKeyBase64, peerEphemeralPublicKeyBase64),
            ephemeralPrivateKeyBase64 = NULL
        WHERE requestId = :requestId
          AND conversationId = :conversationId
          AND isIncoming = 0
          AND status = 'WAITING'
        """
    )
    suspend fun markOutgoingResponseProcessedIfWaiting(
        requestId: String,
        conversationId: String,
        newStatus: String,
        peerEphemeralPublicKeyBase64: String? = null
    ): Int

    @Query(
        """
        UPDATE handshake_requests
        SET status = 'AWAITING_ACK',
            rejectedAt = NULL
        WHERE requestId = :requestId
          AND conversationId = :conversationId
          AND isIncoming = 0
          AND status IN ('PENDING_CONFIRM_SEND', 'AWAITING_ACK')
        """
    )
    suspend fun markOutgoingConfirmSentToAwaitingAckIfPending(
        requestId: String,
        conversationId: String
    ): Int

    @Query(
        """
        UPDATE handshake_requests
        SET status = 'EXPIRED',
            rejectedAt = NULL,
            ephemeralPrivateKeyBase64 = NULL
        WHERE conversationId = :conversationId
          AND status IN ('WAITING', 'ACCEPTED', 'PENDING_REKEY', 'PENDING_CONFIRM_SEND', 'AWAITING_ACK')
        """
    )
    suspend fun expireOpenRequestsForConversation(conversationId: String): Int

    @Query(
        """
        UPDATE handshake_requests
        SET ackConfirmationKeyBase64 = NULL,
            ackPayload = NULL,
            ackSendAttemptId = NULL,
            ackTotalParts = 0,
            ackSentIndices = '',
            ackSendStatus = NULL
        WHERE conversationId = :conversationId
        """
    )
    suspend fun clearAllAckRecoveryForConversation(conversationId: String): Int

    @Query(
        """
        UPDATE handshake_requests
        SET ackConfirmationKeyBase64 = NULL,
            ackPayload = NULL,
            ackSendAttemptId = NULL,
            ackTotalParts = 0,
            ackSentIndices = '',
            ackSendStatus = NULL
        WHERE requestId = :requestId
          AND conversationId = :conversationId
        """
    )
    suspend fun clearAckRecoveryForRequest(conversationId: String, requestId: String): Int

    @Query(
        """
        UPDATE handshake_requests
        SET status = 'READY',
            rejectedAt = NULL,
            ephemeralPrivateKeyBase64 = NULL,
            ackConfirmationKeyBase64 = :ackConfirmationKeyBase64,
            ackPayload = :ackPayload,
            ackSendAttemptId = :ackSendAttemptId,
            ackTotalParts = :ackTotalParts,
            ackSentIndices = '',
            ackSendStatus = :ackSendStatus
        WHERE requestId = :requestId
          AND conversationId = :conversationId
          AND isIncoming = 1
          AND status = 'ACCEPTED'
        """
    )
    suspend fun markAcceptedToReadyWithAckIfMatches(
        requestId: String,
        conversationId: String,
        ackConfirmationKeyBase64: String,
        ackPayload: String,
        ackSendAttemptId: String?,
        ackTotalParts: Int,
        ackSendStatus: String
    ): Int

    @Query(
        """
        UPDATE handshake_requests
        SET status = 'READY',
            rejectedAt = NULL,
            ephemeralPrivateKeyBase64 = NULL
        WHERE requestId = :requestId
          AND conversationId = :conversationId
          AND isIncoming = 1
          AND status = 'ACCEPTED'
        """
    )
    suspend fun markAcceptedToReadyIfMatches(
        requestId: String,
        conversationId: String
    ): Int

    @Query(
        """
        UPDATE handshake_requests
        SET status = 'READY',
            rejectedAt = NULL,
            ephemeralPrivateKeyBase64 = NULL
        WHERE requestId = :requestId
          AND conversationId = :conversationId
          AND isIncoming = 0
          AND status IN ('PENDING_CONFIRM_SEND', 'AWAITING_ACK')
        """
    )
    suspend fun markInitiatorConfirmedToReadyIfMatches(
        requestId: String,
        conversationId: String
    ): Int

    @Query(
        """
        UPDATE handshake_requests
        SET status = :status,
            peerIdentityKeyBase64 = COALESCE(peerIdentityKeyBase64, :peerIdentityKeyBase64),
            rejectedAt = :rejectedAt
        WHERE requestId = :requestId
        """
    )
    suspend fun updateStatusPeerIdentityAndRejectedAt(
        requestId: String,
        status: String,
        peerIdentityKeyBase64: String?,
        rejectedAt: Long?
    ): Int

    @Query("UPDATE handshake_requests SET ephemeralPrivateKeyBase64 = NULL WHERE requestId = :requestId")
    suspend fun clearEphemeralPrivateKey(requestId: String): Int

    /**
     * Strict One-Time Transitional Reference Lock for v3 WAITING incoming requests that already
     * possess a recorded identity key. Once populated, all 4 fields remain permanently locked.
     */
    @Query(
        """
        UPDATE handshake_requests
        SET peerIdentityKeyBase64 = COALESCE(peerIdentityKeyBase64, :peerIdentityKeyBase64),
            peerInitTimestamp = :peerInitTimestamp,
            peerInitSignatureBase64 = :peerInitSignatureBase64
        WHERE requestId = :requestId
          AND conversationId = :conversationId
          AND isIncoming = 1
          AND status = 'WAITING'
          AND peerEphemeralPublicKeyBase64 = :peerEphemeralPublicKeyBase64
          AND peerInitTimestamp IS NULL
          AND peerInitSignatureBase64 IS NULL
          AND (
              peerIdentityKeyBase64 IS NULL
              OR peerIdentityKeyBase64 = :peerIdentityKeyBase64
          )
        """
    )
    suspend fun backfillLegacyInitProofOnce(
        requestId: String,
        conversationId: String,
        peerIdentityKeyBase64: String,
        peerEphemeralPublicKeyBase64: String,
        peerInitTimestamp: Long,
        peerInitSignatureBase64: String
    ): Int

    @Query(
        """
        UPDATE handshake_requests
        SET status = 'EXPIRED',
            rejectedAt = NULL
        WHERE requestId = :requestId
          AND conversationId = :conversationId
          AND isIncoming = 1
          AND status = 'WAITING'
          AND (peerIdentityKeyBase64 IS NULL OR length(trim(peerIdentityKeyBase64)) = 0)
          AND peerInitTimestamp IS NULL
        """
    )
    suspend fun expireLegacyIncomingWaitingIfNoIdentity(
        requestId: String,
        conversationId: String
    ): Int

    @Query(
        """
        UPDATE handshake_requests
        SET rejectSendAttemptId = :newAttemptId,
            rejectTotalParts = :totalParts,
            rejectSentIndices = '',
            rejectSendStatus = :sendStatus
        WHERE requestId = :requestId
          AND conversationId = :conversationId
          AND isIncoming = 1
          AND status = 'REJECTED'
          AND rejectPayload IS NOT NULL
        """
    )
    suspend fun prepareRejectRetryAttemptQuery(
        requestId: String,
        conversationId: String,
        newAttemptId: String,
        totalParts: Int,
        sendStatus: String
    ): Int

    @Query(
        """
        UPDATE handshake_requests
        SET rejectSentIndices = :sentIndices,
            rejectSendStatus = :sendStatus
        WHERE requestId = :requestId
          AND status = 'REJECTED'
          AND rejectSendAttemptId = :attemptId
        """
    )
    suspend fun updateRejectProgressIfAttemptMatches(
        requestId: String,
        attemptId: String,
        sentIndices: String,
        sendStatus: String
    ): Int

    @Query(
        """
        UPDATE handshake_requests
        SET rejectSendStatus = 'FAILED'
        WHERE requestId = :requestId
          AND status = 'REJECTED'
          AND rejectSendAttemptId = :attemptId
        """
    )
    suspend fun markRejectSendFailedIfAttemptMatches(
        requestId: String,
        attemptId: String
    ): Int

    /**
     * Prepares a new SMS retry attempt for an already REJECTED incoming request using its
     * persisted rejectPayload. Isolated strictly to reject transport columns.
     */
    @Transaction
    suspend fun prepareRejectRetryAttemptAtomic(
        requestId: String,
        conversationId: String,
        newAttemptId: String,
        totalParts: Int,
        sendStatus: String
    ): Boolean {
        val req = getByRequestIdAndConversation(requestId, conversationId) ?: return false
        if (!req.isIncoming || req.status != "REJECTED" || req.rejectPayload.isNullOrBlank()) {
            return false
        }
        return prepareRejectRetryAttemptQuery(
            requestId = requestId,
            conversationId = conversationId,
            newAttemptId = newAttemptId,
            totalParts = totalParts,
            sendStatus = sendStatus
        ) == 1
    }

    /**
     * Records SMS part transmission progress for an active REJECT send attempt only.
     * Ignores stale reports from older attempts, never changes request status or conversations.
     */
    @Transaction
    suspend fun recordRejectSentPartAtomic(
        requestId: String,
        attemptId: String,
        partIndex: Int,
        totalParts: Int,
        isSuccess: Boolean
    ): String? {
        val req = getByRequestId(requestId) ?: return null
        if (req.status != "REJECTED" || req.rejectSendAttemptId == null || req.rejectSendAttemptId != attemptId) {
            return null
        }

        if (!isSuccess) {
            markRejectSendFailedIfAttemptMatches(requestId, attemptId)
            return "FAILED"
        }

        val expectedTotalParts = if (req.rejectTotalParts > 0) req.rejectTotalParts else totalParts
        if (expectedTotalParts <= 0 || partIndex !in 1..expectedTotalParts) {
            return null
        }

        val sentIndices = if (req.rejectSentIndices.isBlank()) {
            mutableSetOf()
        } else {
            req.rejectSentIndices.split(",").mapNotNull { it.toIntOrNull() }.toMutableSet()
        }

        val isNewPart = sentIndices.add(partIndex)
        val nextStatus = if (sentIndices.size >= expectedTotalParts) "SENT" else "SENDING"
        if (isNewPart || nextStatus == "SENT") {
            updateRejectProgressIfAttemptMatches(
                requestId = requestId,
                attemptId = attemptId,
                sentIndices = sentIndices.sorted().joinToString(","),
                sendStatus = nextStatus
            )
        }
        return nextStatus
    }

    @Query(
        """
        UPDATE handshake_requests
        SET ackSendStatus = 'MANUAL_PENDING'
        WHERE requestId = :requestId
          AND conversationId = :conversationId
          AND isIncoming = 1
          AND status = 'READY'
          AND ackPayload IS NOT NULL
        """
    )
    suspend fun markManualAckPresentedForRequest(conversationId: String, requestId: String): Int

    @Query(
        """
        UPDATE handshake_requests
        SET ackSendAttemptId = :newAttemptId,
            ackTotalParts = :totalParts,
            ackSentIndices = '',
            ackSendStatus = :sendStatus
        WHERE requestId = :requestId
          AND conversationId = :conversationId
          AND isIncoming = 1
          AND status = 'READY'
          AND ackPayload IS NOT NULL
        """
    )
    suspend fun prepareAckRetryAttemptQuery(
        requestId: String,
        conversationId: String,
        newAttemptId: String,
        totalParts: Int,
        sendStatus: String
    ): Int

    @Query(
        """
        UPDATE handshake_requests
        SET ackSentIndices = :sentIndices,
            ackSendStatus = :sendStatus
        WHERE requestId = :requestId
          AND status = 'READY'
          AND ackSendAttemptId = :attemptId
        """
    )
    suspend fun updateAckProgressIfAttemptMatches(
        requestId: String,
        attemptId: String,
        sentIndices: String,
        sendStatus: String
    ): Int

    @Query(
        """
        UPDATE handshake_requests
        SET ackSendStatus = 'FAILED'
        WHERE requestId = :requestId
          AND status = 'READY'
          AND ackSendAttemptId = :attemptId
        """
    )
    suspend fun markAckSendFailedIfAttemptMatches(
        requestId: String,
        attemptId: String
    ): Int

    @Transaction
    suspend fun prepareAckRetryAttemptAtomic(
        requestId: String,
        conversationId: String,
        newAttemptId: String,
        totalParts: Int,
        sendStatus: String
    ): Boolean {
        val req = getByRequestIdAndConversation(requestId, conversationId) ?: return false
        if (!req.isIncoming || req.status != "READY" || req.ackPayload.isNullOrBlank()) {
            return false
        }
        return prepareAckRetryAttemptQuery(
            requestId = requestId,
            conversationId = conversationId,
            newAttemptId = newAttemptId,
            totalParts = totalParts,
            sendStatus = sendStatus
        ) == 1
    }

    @Transaction
    suspend fun recordAckSentPartAtomic(
        requestId: String,
        attemptId: String,
        partIndex: Int,
        totalParts: Int,
        isSuccess: Boolean
    ): String? {
        val req = getByRequestId(requestId) ?: return null
        if (req.status != "READY" || req.ackSendAttemptId == null || req.ackSendAttemptId != attemptId) {
            return null
        }
        if (!isSuccess) {
            markAckSendFailedIfAttemptMatches(requestId, attemptId)
            return "FAILED"
        }

        val expectedTotalParts = if (req.ackTotalParts > 0) req.ackTotalParts else totalParts
        if (expectedTotalParts <= 0 || partIndex !in 1..expectedTotalParts) {
            return null
        }

        val sentIndices = if (req.ackSentIndices.isBlank()) {
            mutableSetOf()
        } else {
            req.ackSentIndices.split(",").mapNotNull { it.toIntOrNull() }.toMutableSet()
        }

        val isNewPart = sentIndices.add(partIndex)
        val nextStatus = if (sentIndices.size >= expectedTotalParts) "SENT" else "SENDING"
        if (isNewPart || nextStatus == "SENT") {
            updateAckProgressIfAttemptMatches(
                requestId = requestId,
                attemptId = attemptId,
                sentIndices = sentIndices.sorted().joinToString(","),
                sendStatus = nextStatus
            )
        }
        return nextStatus
    }

    @Query("DELETE FROM handshake_requests WHERE requestId = :requestId")
    suspend fun delete(requestId: String)

    @Query("DELETE FROM handshake_requests WHERE conversationId = :conversationId")
    suspend fun deleteForConversation(conversationId: String)
}
