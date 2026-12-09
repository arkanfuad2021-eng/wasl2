package com.wasl.secure.data.local.entity

import androidx.room.Entity
import androidx.room.Index
import androidx.room.PrimaryKey

@Entity(
    tableName = "conversations",
    indices = [
        Index(
            value = ["sharedPacketConvId"],
            unique = true,
            name = "index_conversations_sharedPacketConvId"
        ),
        Index(
            value = ["pendingRekeySharedPacketConvId"],
            unique = true,
            name = "index_conversations_pendingRekeySharedPacketConvId"
        )
    ]
)
data class ConversationEntity(
    @PrimaryKey
    val id: String,
    val contactName: String,
    val phoneNumber: String,
    val lastMessage: String?,
    val lastMessageTimestamp: Long,
    val unreadCount: Int = 0,
    val handshakeStatus: String,
    val defaultSubscriptionId: Int?,
    val rejectedAt: Long?,
    val currentRequestId: String?,
    val peerIdentityKeyBase64: String?,   // Ed25519 Public Key
    val sessionKeyBase64: String?,        // Directional Key K_AB (encrypted with Keystore master key)
    val inboundSessionKeyBase64: String?, // Directional Key K_BA (encrypted with Keystore master key)
    val nextOutboundCounter: Long = 1L,   // Monotonic Counter for Nonce generation
    val identityState: String = "UNPINNED", // UNPINNED, PINNED_TOFU, OUT_OF_BAND_VERIFIED, KEY_CHANGED_ALERT
    val pendingConfirmationKeyBase64: String? = null, // Temporary confirmation key for responder awaiting CONFIRM
    val pendingConfirmMessageId: String? = null,
    val pendingConfirmTotalParts: Int = 0,
    val pendingConfirmSentIndices: String = "",
    val sharedPacketConvId: String? = null,
    val handshakeMode: String = "AUTO_SMS",
    val pendingHandshakeType: String? = null,
    val pendingHandshakeSendAttemptId: String? = null,
    val pendingHandshakeTotalParts: Int = 0,
    val pendingHandshakeSentIndices: String = "",
    val pendingHandshakeSendStatus: String? = null,
    val pendingHandshakePayload: String? = null,
    val pendingIncomingRekeyRequestId: String? = null,
    val activeRekeyRequestId: String? = null,
    val activeRekeyStatus: String? = null,
    val pendingRekeySharedPacketConvId: String? = null,
    val pendingRekeySessionKeyBase64: String? = null,
    val pendingRekeyInboundSessionKeyBase64: String? = null,
    val pendingRekeyConfirmationKeyBase64: String? = null,
    val pendingRekeySendType: String? = null,
    val pendingRekeySendAttemptId: String? = null,
    val pendingRekeyTotalParts: Int = 0,
    val pendingRekeySentIndices: String = "",
    val pendingRekeySendStatus: String? = null,
    val pendingRekeyPayload: String? = null,
    val previousRequestId: String? = null,
    val previousSharedPacketConvId: String? = null,
    val previousInboundSessionKeyBase64: String? = null,
    val previousSessionRetiredAt: Long? = null
)
