package com.wasl.secure.domain.model

enum class HandshakeMode {
    AUTO_SMS,
    MANUAL
}

enum class HandshakeStatus {
    NEW,
    WAITING,            // Sent INIT, waiting for recipient's response
    RESPONSE_RECEIVED,  // Recipient approved, processing response
    ESTABLISHING,       // Deriving keys & sending confirmation
    PENDING_CONFIRM_SEND, // Initiator derived keys, waiting for confirmation SMS parts to be sent
    AWAITING_ACK,       // Initiator sent CONFIRM, awaiting responder ACK
    READY,              // Handshake complete, fully encrypted session
    REJECTED,           // Recipient rejected request (3-min cooldown)
    KEY_CHANGED_ALERT,  // Security alert: identity key changed!
    EXPIRED,            // 24-hr timeout elapsed
    FAILED              // Network/telephony failure
}

data class Conversation(
    val id: String,
    val contactName: String,
    val phoneNumber: String,
    val lastMessage: String?,
    val lastMessageTimestamp: Long,
    val unreadCount: Int = 0,
    val handshakeStatus: HandshakeStatus = HandshakeStatus.READY,
    val defaultSubscriptionId: Int? = null,
    val rejectedAt: Long? = null,
    val currentRequestId: String? = null,
    val sharedPacketConvId: String? = null,
    val handshakeMode: HandshakeMode = HandshakeMode.MANUAL,
    val pendingHandshakeType: String? = null,
    val pendingHandshakeSendAttemptId: String? = null,
    val pendingHandshakeTotalParts: Int = 0,
    val pendingHandshakeSentIndices: String = "",
    val pendingHandshakeSendStatus: String? = null,
    val pendingHandshakePayload: String? = null,
    val pendingIncomingRekeyRequestId: String? = null,
    val activeRekeyRequestId: String? = null,
    val activeRekeyStatus: String? = null,
    val pendingRekeySendType: String? = null,
    val pendingRekeySendAttemptId: String? = null,
    val pendingRekeyTotalParts: Int = 0,
    val pendingRekeySentIndices: String = "",
    val pendingRekeySendStatus: String? = null,
    val pendingRekeyPayload: String? = null,
    val previousRequestId: String? = null,
    val previousSharedPacketConvId: String? = null,
    val previousSessionRetiredAt: Long? = null,
    val lastMessageStatus: MessageStatus? = null,
    val lastMessageDirection: MessageDirection? = null
) {
    val hasPreviousSession: Boolean
        get() = previousRequestId != null ||
            previousSharedPacketConvId != null ||
            previousSessionRetiredAt != null

    /**
     * Checks if this conversation is currently in the 3-minute post-rejection cooldown.
     * Returns the remaining seconds, or 0 if cooldown has elapsed.
     */
    fun remainingCooldownSeconds(currentTime: Long = System.currentTimeMillis()): Long {
        if (handshakeStatus != HandshakeStatus.REJECTED || rejectedAt == null) return 0
        val cooldownDurationMs = 3 * 60 * 1000L // 3 minutes
        val elapsed = currentTime - rejectedAt
        val remaining = (cooldownDurationMs - elapsed) / 1000L
        return if (remaining > 0) remaining else 0
    }
}
