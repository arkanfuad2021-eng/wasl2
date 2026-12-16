package com.wasl.secure.telephony

import android.app.Activity
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.provider.Telephony
import android.telephony.SmsManager
import android.util.Base64
import com.wasl.secure.WaslApplication
import com.wasl.secure.core.crypto.AesGcmCipher
import com.wasl.secure.core.crypto.Curve25519Engine
import com.wasl.secure.core.preferences.WaslPreferences
import com.wasl.secure.core.protocol.ChatMessageCodec
import com.wasl.secure.core.protocol.HandshakePacket
import androidx.room.withTransaction
import com.wasl.secure.core.protocol.HandshakePacketCodec
import com.wasl.secure.core.util.YemenPhoneUtils
import com.wasl.secure.data.local.entity.ConversationEntity
import com.wasl.secure.data.local.entity.HandshakeEntity
import com.wasl.secure.data.local.entity.MessageEntity
import com.wasl.secure.domain.model.MessageStatus
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import java.util.UUID

class WaslSmsReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent) {
        val action = intent.action ?: return

        when (action) {
            Telephony.Sms.Intents.SMS_RECEIVED_ACTION -> {
                handleIncomingSms(context, intent)
            }
            WaslSmsSender.ACTION_SMS_SENT -> {
                handleSmsSentReport(context, intent)
            }
            WaslSmsSender.ACTION_SMS_DELIVERED -> {
                handleSmsDeliveryReport(context, intent)
            }
        }
    }

    private fun handleIncomingSms(context: Context, intent: Intent) {
        val messages = Telephony.Sms.Intents.getMessagesFromIntent(intent)
        if (messages.isNullOrEmpty()) return

        val fullBodyBuilder = StringBuilder()
        var originatingAddress = ""

        for (sms in messages) {
            fullBodyBuilder.append(sms.displayMessageBody ?: sms.messageBody ?: "")
            if (originatingAddress.isEmpty()) {
                originatingAddress = sms.displayOriginatingAddress ?: sms.originatingAddress ?: ""
            }
        }

        val smsBody = fullBodyBuilder.toString().trim()

        // Fast Filter: If not a WASL protocol message, exit immediately without interfering
        if (!smsBody.startsWith(HandshakePacketCodec.MAGIC_PREFIX)) {
            return
        }

        val pendingResult = goAsync()
        val app = context.applicationContext as WaslApplication

        CoroutineScope(Dispatchers.IO).launch {
            try {
                if (ChatMessageCodec.isEncryptedChatMessage(smsBody)) {
                    processIncomingEncryptedMessage(context, app, smsBody, originatingAddress)
                } else if (HandshakePacketCodec.isWaslHandshakeMessage(smsBody)) {
                    // Handshake is strictly MANUAL (copy/paste); ignore incoming WASL1: SMS packets.
                    return@launch
                }
            } finally {
                pendingResult.finish()
            }
        }
    }

    private suspend fun processIncomingEncryptedMessage(
        context: Context,
        app: WaslApplication,
        smsBody: String,
        fromPhone: String
    ) {
        val packet = ChatMessageCodec.decode(smsBody) ?: return
        val db = app.database

        // 1. Validate non-empty senderKey; never store or reassemble under blank senderKey
        val normalizedFromPhone = YemenPhoneUtils.normalize(fromPhone)
        val senderKey = YemenPhoneUtils.extractComparableKey(normalizedFromPhone)
        if (senderKey.isBlank() || normalizedFromPhone.isBlank()) return

        // 2. Resolve eligible non-KEY_CHANGED_ALERT session candidates by packet.conversationId
        val packetCandidates = db.conversationDao().findConversationsByPacketConvId(packet.conversationId)
        if (packetCandidates.isEmpty()) return

        val eligibleCandidates = packetCandidates.filter { candidate ->
            if (candidate.identityState == "KEY_CHANGED_ALERT" || candidate.handshakeStatus == "KEY_CHANGED_ALERT") {
                false
            } else {
                val isActive = packet.conversationId == candidate.sharedPacketConvId && candidate.handshakeStatus == "READY"
                val isEarlyS1 = packet.conversationId == candidate.sharedPacketConvId &&
                    candidate.handshakeStatus in listOf("PENDING_CONFIRM_SEND", "AWAITING_ACK")
                val isEarlyS2 = !candidate.pendingRekeySharedPacketConvId.isNullOrBlank() &&
                    packet.conversationId == candidate.pendingRekeySharedPacketConvId
                val isPreviousS1 = !candidate.previousSharedPacketConvId.isNullOrBlank() &&
                    packet.conversationId == candidate.previousSharedPacketConvId
                isActive || isEarlyS1 || isEarlyS2 || isPreviousS1
            }
        }
        if (eligibleCandidates.isEmpty()) return

        // 3. Purge expired incomplete/conflicted attempts (>24h), preserving complete undrained attempts
        db.messageChunkDao().purgeExpiredAttemptsAtomic(
            System.currentTimeMillis() - MessageChunkManager.CHUNK_EXPIRY_MS
        )

        if (eligibleCandidates.size == 1) {
            val conv = eligibleCandidates.first()
            val primaryKey = YemenPhoneUtils.extractComparableKey(conv.phoneNumber)
            val altKeys = db.conversationAlternatePhoneDao().getForConversation(conv.id)
                .map { it.comparableDigits }
            val verifiedSenderKeys = (listOf(primaryKey) + altKeys).filter { it.isNotBlank() }.toSet()

            val isPendingEarlyS1 = packet.conversationId == conv.sharedPacketConvId &&
                conv.handshakeStatus in listOf("PENDING_CONFIRM_SEND", "AWAITING_ACK")
            val isPendingEarlyS2 = !conv.pendingRekeySharedPacketConvId.isNullOrBlank() &&
                packet.conversationId == conv.pendingRekeySharedPacketConvId

            if (isPendingEarlyS1 || isPendingEarlyS2) {
                // Buffer encrypted chunks only; never decrypt or bind alternate phone before ACK completes READY
                MessageChunkManager.processIncomingChunk(
                    packet = packet,
                    chunkDao = db.messageChunkDao(),
                    localConversationId = conv.id,
                    senderKey = senderKey,
                    senderPhone = normalizedFromPhone,
                    verifiedSenderKeys = verifiedSenderKeys
                )
                return
            }

            val (inboundKeyB64, matchedRequestId) = when {
                packet.conversationId == conv.sharedPacketConvId && conv.handshakeStatus == "READY" ->
                    Pair(conv.inboundSessionKeyBase64, conv.currentRequestId)
                !conv.previousSharedPacketConvId.isNullOrBlank() &&
                    packet.conversationId == conv.previousSharedPacketConvId ->
                    Pair(conv.previousInboundSessionKeyBase64, conv.previousRequestId)
                else -> return
            }
            if (inboundKeyB64.isNullOrBlank() || matchedRequestId.isNullOrBlank()) return

            val reassembled = MessageChunkManager.processIncomingChunk(
                packet = packet,
                chunkDao = db.messageChunkDao(),
                localConversationId = conv.id,
                senderKey = senderKey,
                senderPhone = normalizedFromPhone,
                verifiedSenderKeys = verifiedSenderKeys
            ) ?: return

            val inboundKey = Base64.decode(inboundKeyB64, Base64.NO_WRAP)
            val aad = reassembled.getParentAad()
            val decryptedBytes = try {
                AesGcmCipher.decrypt(inboundKey, reassembled.nonce, reassembled.fullCiphertextWithTag, aad)
            } catch (_: Exception) {
                // If unverified sender failed authentication, delete its chunks immediately
                if (senderKey !in verifiedSenderKeys) {
                    db.messageChunkDao().deleteChunksForAttemptBySender(
                        reassembled.conversationId,
                        reassembled.messageId,
                        reassembled.attemptId,
                        reassembled.senderKey
                    )
                }
                return
            }

            persistVerifiedDecryptedMessageAtomic(
                context = context,
                db = db,
                conv = conv,
                reassembled = reassembled,
                plainText = String(decryptedBytes, Charsets.UTF_8),
                matchedRequestId = matchedRequestId
            )
            return
        }

        // Multi-candidate resolution (e.g. previousSharedPacketConvId): buffer in isolated ambiguous bucket (localConversationId = "")
        // and require decisive single-candidate AES-GCM verification before persisting or binding senderPhone.
        val reassembled = MessageChunkManager.processIncomingChunk(
            packet = packet,
            chunkDao = db.messageChunkDao(),
            localConversationId = "",
            senderKey = senderKey,
            senderPhone = normalizedFromPhone,
            verifiedSenderKeys = emptySet()
        ) ?: return

        val aad = reassembled.getParentAad()
        data class DecryptedMatch(
            val conv: ConversationEntity,
            val plainText: String,
            val matchedRequestId: String
        )

        val matches = mutableListOf<DecryptedMatch>()
        for (candidate in eligibleCandidates) {
            val (keyB64, reqId) = when {
                packet.conversationId == candidate.sharedPacketConvId && candidate.handshakeStatus == "READY" ->
                    Pair(candidate.inboundSessionKeyBase64, candidate.currentRequestId)
                !candidate.previousSharedPacketConvId.isNullOrBlank() &&
                    packet.conversationId == candidate.previousSharedPacketConvId ->
                    Pair(candidate.previousInboundSessionKeyBase64, candidate.previousRequestId)
                else -> Pair(null, null)
            }
            if (keyB64.isNullOrBlank() || reqId.isNullOrBlank()) continue
            val decrypted = try {
                AesGcmCipher.decrypt(
                    Base64.decode(keyB64, Base64.NO_WRAP),
                    reassembled.nonce,
                    reassembled.fullCiphertextWithTag,
                    aad
                )
            } catch (_: Exception) {
                null
            }
            if (decrypted != null) {
                matches.add(DecryptedMatch(candidate, String(decrypted, Charsets.UTF_8), reqId))
            }
        }

        if (matches.size == 1) {
            val match = matches.first()
            persistVerifiedDecryptedMessageAtomic(
                context = context,
                db = db,
                conv = match.conv,
                reassembled = reassembled,
                plainText = match.plainText,
                matchedRequestId = match.matchedRequestId
            )
        } else {
            // 0 matches (forged) or >1 matches (ambiguous): delete ambiguous attempt completely without mutating any conversation
            db.messageChunkDao().deleteChunksForAttemptBySender(
                reassembled.conversationId,
                reassembled.messageId,
                reassembled.attemptId,
                reassembled.senderKey
            )
        }
    }

    private suspend fun persistVerifiedDecryptedMessageAtomic(
        context: Context,
        db: com.wasl.secure.data.local.WaslDatabase,
        conv: ConversationEntity,
        reassembled: MessageChunkManager.ReassembledMessage,
        plainText: String,
        matchedRequestId: String
    ) {
        val now = System.currentTimeMillis()
        val actualSenderPhone = reassembled.senderPhone?.takeIf { it.isNotBlank() }
        val carrierName = actualSenderPhone?.let { YemenPhoneUtils.classifyYemeniCarrier(it) }
        val messageEntity = MessageEntity(
            conversationId = conv.id,
            id = reassembled.messageId,
            direction = "INCOMING",
            content = plainText,
            timestamp = now,
            status = MessageStatus.DECRYPTED.name,
            simSubscriptionId = null,
            totalParts = reassembled.totalChunks,
            deliveredParts = reassembled.totalChunks,
            nonceBase64 = Base64.encodeToString(reassembled.nonce, Base64.NO_WRAP),
            chunkSequence = 1,
            attemptCount = 1,
            currentAttemptId = reassembled.attemptId,
            ciphertextBase64 = null,
            sessionPacketConvId = reassembled.conversationId,
            handshakeRequestId = matchedRequestId,
            senderPhone = actualSenderPhone,
            peerPhone = null,
            carrierName = carrierName
        )

        val primaryKey = YemenPhoneUtils.extractComparableKey(conv.phoneNumber)
        val senderDigits = actualSenderPhone?.let { YemenPhoneUtils.extractComparableKey(it) }.orEmpty()
        val contactDisplayName = if (actualSenderPhone != null && senderDigits.isNotBlank() && senderDigits != primaryKey) {
            YemenPhoneUtils.lookupContactDisplayName(context, actualSenderPhone)
        } else {
            null
        }

        val isNewlyInserted = db.withTransaction {
            val inserted = db.messageDao().insertReassembledMessageAndClearAckIfNew(
                handshakeDao = db.handshakeDao(),
                conversationId = conv.id,
                message = messageEntity,
                conversationSnippet = plainText,
                timestamp = now,
                sessionRequestId = matchedRequestId
            )
            if (actualSenderPhone != null && senderDigits.isNotBlank() && senderDigits != primaryKey) {
                db.conversationAlternatePhoneDao().upsertVerifiedAlternatePhone(
                    conversationId = conv.id,
                    phoneNumber = actualSenderPhone,
                    comparableDigits = senderDigits,
                    contactDisplayName = contactDisplayName,
                    verifiedAt = now
                )
            }
            // Delete ONLY this consumed attempt by full 4-part key (conversationId, messageId, attemptId, senderKey)
            db.messageChunkDao().deleteChunksForAttemptBySender(
                conversationId = reassembled.conversationId,
                messageId = reassembled.messageId,
                attemptId = reassembled.attemptId,
                senderKey = reassembled.senderKey
            )
            inserted
        }

        if (isNewlyInserted) {
            val notificationHelper = NotificationHelper(context)
            val hideContentPref = WaslPreferences(context).isHideNotificationContentEnabled()
            notificationHelper.showIncomingMessageNotification(
                conversationId = conv.id,
                senderName = conv.contactName,
                decryptedContent = plainText,
                hideContent = hideContentPref
            )
        }
    }

    private suspend fun processIncomingHandshake(
        context: Context,
        app: WaslApplication,
        smsBody: String,
        fromPhone: String
    ) {
        val packet = HandshakePacketCodec.decode(smsBody) ?: return
        app.handshakeSessionCoordinator.handleIncomingHandshakePacket(packet, fromPhone)
    }

    private fun handleSmsSentReport(context: Context, intent: Intent) {
        val messageId = intent.getStringExtra(WaslSmsSender.EXTRA_MESSAGE_ID) ?: return
        val handshakeType = intent.getStringExtra(WaslSmsSender.EXTRA_HANDSHAKE_TYPE)
        val isConfirm = intent.getBooleanExtra(WaslSmsSender.EXTRA_IS_CONFIRM, false)
        val conversationId = intent.getStringExtra(WaslSmsSender.EXTRA_CONVERSATION_ID)
        val isSuccess = resultCode == Activity.RESULT_OK
        val app = context.applicationContext as WaslApplication

        if (handshakeType != null && conversationId != null) {
            val requestId = intent.getStringExtra(WaslSmsSender.EXTRA_HANDSHAKE_REQUEST_ID) ?: return
            val sendAttemptId = intent.getStringExtra(WaslSmsSender.EXTRA_HANDSHAKE_SEND_ATTEMPT_ID) ?: messageId
            val partIndex = intent.getIntExtra(WaslSmsSender.EXTRA_CHUNK_INDEX, 1)
            val totalParts = intent.getIntExtra(WaslSmsSender.EXTRA_TOTAL_PARTS, 1)
            val isRekey = intent.getBooleanExtra(WaslSmsSender.EXTRA_IS_REKEY, false)
            val pendingResult = goAsync()

            CoroutineScope(Dispatchers.IO).launch {
                try {
                    app.handshakeSessionCoordinator.onHandshakeSmsPartSent(
                        conversationId = conversationId,
                        requestId = requestId,
                        packetType = handshakeType,
                        sendAttemptId = sendAttemptId,
                        partIndex = partIndex,
                        totalParts = totalParts,
                        isSuccess = isSuccess,
                        isRekey = isRekey
                    )
                } finally {
                    pendingResult?.finish()
                }
            }
            return
        }

        if (isConfirm && conversationId != null) {
            val partIndex = intent.getIntExtra(WaslSmsSender.EXTRA_CHUNK_INDEX, 1)
            val totalParts = intent.getIntExtra(WaslSmsSender.EXTRA_TOTAL_PARTS, 1)
            val pendingResult = goAsync()

            CoroutineScope(Dispatchers.IO).launch {
                try {
                    handleConfirmSentReport(app, conversationId, messageId, partIndex, totalParts, isSuccess)
                } finally {
                    pendingResult?.finish()
                }
            }
            return
        }

        val attemptId = intent.getStringExtra(WaslSmsSender.EXTRA_ATTEMPT_ID) ?: return
        val chunkIndex = intent.getIntExtra(WaslSmsSender.EXTRA_CHUNK_INDEX, -1)
        if (conversationId == null || chunkIndex < 1) return
        val pendingResult = goAsync()

        CoroutineScope(Dispatchers.IO).launch {
            try {
                app.database.withTransaction {
                    val message = app.database.messageDao().getMessageByConversationAndId(conversationId, messageId)
                        ?: return@withTransaction
                    // Strictly tie sent reports to the ACTIVE attempt only
                    if (message.currentAttemptId != attemptId) {
                        return@withTransaction
                    }

                    if (!isSuccess) {
                        // Any failed chunk immediately fails the attempt and parent message
                        app.database.outboundAttemptDao().updateStatus(conversationId, messageId, attemptId, MessageStatus.FAILED.name)
                        app.database.messageDao().updateStatus(conversationId, messageId, MessageStatus.FAILED.name)
                    } else if (message.status != MessageStatus.FAILED.name) {
                        val (isNewlyRecorded, allSent) = app.database.outboundAttemptDao().recordChunkSentAtomic(
                            conversationId, messageId, attemptId, chunkIndex
                        )
                        // Only update message to SENT when all chunks of active attempt succeed
                        if (isNewlyRecorded && allSent) {
                            app.database.messageDao().updateStatusIfNotFailedOrDelivered(
                                conversationId, messageId, MessageStatus.SENT.name
                            )
                        }
                    }
                }
            } finally {
                pendingResult?.finish()
            }
        }
    }

    private suspend fun handleConfirmSentReport(
        app: WaslApplication,
        conversationId: String,
        confirmMessageId: String,
        partIndex: Int,
        totalParts: Int,
        isSuccess: Boolean
    ) {
        app.database.withTransaction {
            val completedRequestId = app.database.conversationDao().recordConfirmSentPartAtomic(
                conversationId = conversationId,
                confirmMessageId = confirmMessageId,
                partIndex = partIndex,
                totalParts = totalParts,
                isSuccess = isSuccess,
                timestamp = System.currentTimeMillis()
            )
            if (completedRequestId != null) {
                app.database.handshakeDao().updateStatusAndRejectedAt(
                    requestId = completedRequestId,
                    status = "READY",
                    rejectedAt = null
                )
            }
        }
    }

    private fun handleSmsDeliveryReport(context: Context, intent: Intent) {
        val messageId = intent.getStringExtra(WaslSmsSender.EXTRA_MESSAGE_ID) ?: return
        val conversationId = intent.getStringExtra(WaslSmsSender.EXTRA_CONVERSATION_ID) ?: return
        val attemptId = intent.getStringExtra(WaslSmsSender.EXTRA_ATTEMPT_ID) ?: return
        val chunkIndex = intent.getIntExtra(WaslSmsSender.EXTRA_CHUNK_INDEX, -1)
        if (chunkIndex < 1) return

        val app = context.applicationContext as WaslApplication
        val pendingResult = goAsync()

        CoroutineScope(Dispatchers.IO).launch {
            try {
                app.database.withTransaction {
                    val message = app.database.messageDao().getMessageByConversationAndId(conversationId, messageId)
                        ?: return@withTransaction
                    // Strictly tie delivery reports to the ACTIVE attempt only
                    if (message.currentAttemptId != attemptId) {
                        return@withTransaction
                    }
                    if (message.status == MessageStatus.FAILED.name) {
                        return@withTransaction
                    }

                    val (isNewlyRecorded, _) = app.database.outboundAttemptDao().recordChunkDeliveredAtomic(
                        conversationId, messageId, attemptId, chunkIndex
                    )
                    // Only increment message deliveredParts & transition to DELIVERED via attempt-scoped SQL
                    // when recordChunkDeliveredAtomic confirms this chunkIndex is newly recorded for this attempt.
                    if (isNewlyRecorded) {
                        app.database.messageDao().recordDeliveryReportForAttempt(conversationId, messageId, attemptId)
                    }
                }
            } finally {
                pendingResult?.finish()
            }
        }
    }
}
