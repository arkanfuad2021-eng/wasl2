package com.wasl.secure.data.local.entity

import androidx.room.Entity
import androidx.room.PrimaryKey

@Entity(tableName = "handshake_requests")
data class HandshakeEntity(
    @PrimaryKey
    val requestId: String,
    val conversationId: String,
    val phoneNumber: String,
    val isIncoming: Boolean,
    val status: String,
    val createdAt: Long,
    val expiredAt: Long,
    val rejectedAt: Long?,
    val ephemeralPrivateKeyBase64: String?, // Protected locally until handshake completion
    val peerEphemeralPublicKeyBase64: String?,
    val ourEphemeralPublicKeyBase64: String? = null,
    val peerIdentityKeyBase64: String? = null,
    val peerInitTimestamp: Long? = null,
    val peerInitSignatureBase64: String? = null,
    val rejectPacketTimestamp: Long? = null,
    val rejectPayload: String? = null,
    val rejectSendAttemptId: String? = null,
    val rejectTotalParts: Int = 0,
    val rejectSentIndices: String = "",
    val rejectSendStatus: String? = null,
    val isRekey: Boolean = false,
    val ackConfirmationKeyBase64: String? = null,
    val ackPayload: String? = null,
    val ackSendAttemptId: String? = null,
    val ackTotalParts: Int = 0,
    val ackSentIndices: String = "",
    val ackSendStatus: String? = null
)

@Entity(tableName = "sim_preferences")
data class SimPreferenceEntity(
    @PrimaryKey
    val phoneNumber: String,
    val subscriptionId: Int,
    val updatedAt: Long
)
