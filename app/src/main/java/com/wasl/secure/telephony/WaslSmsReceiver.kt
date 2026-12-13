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

        // 1. Validate sender phone and couple strictly to packet conversationId BEFORE persisting any chunk
        val comparableDigits = YemenPhoneUtils.extractComparableKey(fromPhone)
        if (comparableDigits.isBlank()) return

        val convByPhone = db.conversationDao().getConversationByComparableDigits(comparableDigits) ?: return
        val packetCandidates = db.conversationDao().findConversationsByPacketConvId(packet.conversationId)
        val conv = packetCandidates.firstOrNull { it.id == convByPhone.id } ?: return

        // Prohibit processing or buffering if identity has changed
        if (conv.identityState == "KEY_CHANGED_ALERT" || conv.handshakeStatus == "KEY_CHANGED_ALERT") {
            return
        }

        // 2. Purge expired incomplete/conflicted attempts (>24h), preserving complete undrained attempts
        db.messageChunkDao().purgeExpiredAttemptsAtomic(
            System.currentTimeMillis() - MessageChunkManager.CHUNK_EXPIRY_MS
        )

        // 3. Classify session: active (READY or early AWAITING_ACK), pending S2 (early before ACK2), or previous S1
        val isPendingEarlyS1 = packet.conversationId == conv.sharedPacketConvId &&
            conv.handshakeStatus in listOf("PENDING_CONFIRM_SEND", "AWAITING_ACK")
        val isPendingEarlyS2 = !conv.pendingRekeySharedPacketConvId.isNullOrBlank() &&
            packet.conversationId == conv.pendingRekeySharedPacketConvId

        if (isPendingEarlyS1 || isPendingEarlyS2) {
            // Buffer encrypted chunks only; never decrypt or display before ACK completes READY transition
            MessageChunkManager.processIncomingChunk(packet, db.messageChunkDao(), conv.id)
            return
        }

        val (inboundKeyB64, matchedRequestId) = when {
            packet.conversationId == conv.sharedPacketConvId && conv.handshakeStatus == "READY" -> {
                Pair(conv.inboundSessionKeyBase64, conv.currentRequestId)
            }
            !conv.previousSharedPacketConvId.isNullOrBlank() &&
                packet.conversationId == conv.previousSharedPacketConvId -> {
                Pair(conv.previousInboundSessionKeyBase64, conv.previousRequestId)
            }
            else -> return
        }

        if (inboundKeyB64.isNullOrBlank() || matchedRequestId.isNullOrBlank()) return
        val inboundKey = Base64.decode(inboundKeyB64, Base64.NO_WRAP)

        // 4. Buffer chunk and reassemble if complete
        val reassembled = MessageChunkManager.processIncomingChunk(packet, db.messageChunkDao(), conv.id)
            ?: return

        // 5. Decrypt and authenticate reassembled ciphertext using AES-256-GCM
        val aad = reassembled.getParentAad()
        val decryptedBytes = try {
            AesGcmCipher.decrypt(inboundKey, reassembled.nonce, reassembled.fullCiphertextWithTag, aad)
        } catch (e: Exception) {
            // Decryption or authentication failed; retain chunks in DB without clearing ACK
            return
        }

        val plainText = String(decryptedBytes, Charsets.UTF_8)
        val now = System.currentTimeMillis()

        // 6. Construct complete message entity bound to the decrypting session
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
            handshakeRequestId = matchedRequestId
        )

        // 7. Atomically insert message and (only if newly inserted) clear ACK recovery for matchedRequestId
        val isNewlyInserted = db.messageDao().insertReassembledMessageAndClearAckIfNew(
            handshakeDao = db.handshakeDao(),
            conversationId = conv.id,
            message = messageEntity,
            conversationSnippet = plainText,
            timestamp = now,
            sessionRequestId = matchedRequestId
        )

        if (isNewlyInserted) {
            db.messageChunkDao().deleteChunksForMessage(reassembled.conversationId, reassembled.messageId)

            val notificationHelper = NotificationHelper(context)
            val hideContentPref = WaslPreferences(context).isHideNotificationContentEnabled()
            notificationHelper.showIncomingMessageNotification(
                conversationId = conv.id,
                senderName = conv.contactName,
                decryptedContent = plainText,
                hideContent = hideContentPref
            )
        } else {
            db.messageChunkDao().deleteChunksForAttempt(
                conversationId = reassembled.conversationId,
                messageId = reassembled.messageId,
                attemptId = reassembled.attemptId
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
