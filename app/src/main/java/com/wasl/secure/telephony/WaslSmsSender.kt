package com.wasl.secure.telephony

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.telephony.SmsManager
import android.util.Base64
import androidx.room.withTransaction
import com.wasl.secure.WaslApplication
import com.wasl.secure.core.crypto.AesGcmCipher
import com.wasl.secure.core.crypto.MonotonicNonceManager
import com.wasl.secure.core.protocol.ChatMessageCodec
import com.wasl.secure.core.protocol.ChatMessagePacket
import com.wasl.secure.core.util.YemenPhoneUtils
import com.wasl.secure.data.local.WaslDatabase
import com.wasl.secure.data.local.entity.MessageEntity
import com.wasl.secure.data.local.entity.OutboundAttemptEntity
import com.wasl.secure.domain.model.MessageStatus
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.nio.ByteBuffer
import java.security.SecureRandom
import java.util.concurrent.atomic.AtomicInteger

class WaslSmsSender(
    private val context: Context,
    private val database: WaslDatabase,
    private val simCardManager: SimCardManager = SimCardManager(context, database),
    private val sendSmsPart: (SmsManager, String, String, PendingIntent, PendingIntent?) -> Unit =
        { smsManager, destination, body, sentIntent, deliveredIntent ->
            smsManager.sendTextMessage(destination, null, body, sentIntent, deliveredIntent)
        }
) {
    companion object {
        const val ACTION_SMS_SENT = "com.wasl.secure.SMS_SENT_ACTION"
        const val ACTION_SMS_DELIVERED = "com.wasl.secure.SMS_DELIVERED_ACTION"
        const val EXTRA_MESSAGE_ID = "extra_message_id"
        const val EXTRA_CONVERSATION_ID = "extra_conversation_id"
        const val EXTRA_ATTEMPT_ID = "extra_attempt_id"
        const val EXTRA_CHUNK_INDEX = "extra_chunk_index"
        const val EXTRA_IS_CONFIRM = "extra_is_confirm"
        const val EXTRA_TOTAL_PARTS = "extra_total_parts"
        const val EXTRA_HANDSHAKE_TYPE = "extra_handshake_type"
        const val EXTRA_HANDSHAKE_REQUEST_ID = "extra_handshake_request_id"
        const val EXTRA_HANDSHAKE_SEND_ATTEMPT_ID = "extra_handshake_send_attempt_id"
        const val EXTRA_IS_REKEY = "extra_is_rekey"

        private val counterReservationMutex = Mutex()
        private val secureRandom = SecureRandom()
        private val pendingIntentRequestCounter = AtomicInteger(1)

        private fun nextPendingIntentRequestCode(): Int {
            return pendingIntentRequestCounter.getAndUpdate { current ->
                if (current == Int.MAX_VALUE) 1 else current + 1
            }
        }

        fun generate16HexId(): String {
            val bytes = ByteArray(8)
            secureRandom.nextBytes(bytes)
            return bytes.joinToString("") { "%02x".format(it) }
        }
    }

    /**
     * Validates that [subscriptionId] is present, corresponds to a currently active SIM,
     * and can yield a valid [SmsManager] without ever falling back to SmsManager.getDefault().
     */
    private fun resolveValidatedSmsManager(subscriptionId: Int?, isRetry: Boolean = false): SmsManager {
        if (subscriptionId == null || subscriptionId == -1) {
            throw IllegalStateException(
                if (isRetry) "الشريحة الأصلية للرسالة غير صالحة؛ لا يمكن إعادة الإرسال."
                else "لا توجد شريحة اتصال صالحة للإرسال."
            )
        }
        val activeSims = simCardManager.getActiveSimCards()
        if (activeSims.isEmpty()) {
            throw IllegalStateException("لا توجد شريحة اتصال نشطة لإرسال الرسالة.")
        }
        if (activeSims.none { it.subscriptionId == subscriptionId }) {
            throw IllegalStateException(
                if (isRetry) "الشريحة الأصلية للرسالة ($subscriptionId) أُزيلت أو لم تعد نشطة؛ لا يمكن إعادة الإرسال عبر شريحة أخرى."
                else "الشريحة المختارة ($subscriptionId) أُزيلت أو لم تعد نشطة."
            )
        }
        return try {
            SmsManager.getSmsManagerForSubscriptionId(subscriptionId)
        } catch (e: Exception) {
            throw IllegalStateException("تعذر تهيئة مدير الرسائل للشريحة ($subscriptionId): ${e.message}", e)
        }
    }

    /**
     * Returns the reliable carrier name reported by the local SIM stack for [subscriptionId],
     * or null when unavailable or generic (never guesses from display labels like SIM 1).
     */
    private fun resolveReliableSimCarrierName(subscriptionId: Int): String? {
        val activeSim = simCardManager.getActiveSimCards().find { it.subscriptionId == subscriptionId } ?: return null
        val raw = activeSim.carrierName.trim()
        if (raw.isBlank() || raw == "شبكة خلوية") return null
        if (raw.matches(Regex("^SIM\\s*\\d+$", RegexOption.IGNORE_CASE))) return null
        if (raw.equals("No service", ignoreCase = true) || raw.equals("Emergency calls only", ignoreCase = true)) {
            return null
        }
        return raw
    }

    /**
     * Encrypts, fragments (if needed), and transmits an SMS message.
     * Guaranteed rule from Section 7: ALL chunks are sent from the exact same SIM.
     */
    suspend fun sendEncryptedMessage(
        conversationId: String,
        plainText: String,
        targetPhone: String,
        subscriptionId: Int?
    ): Result<String> = withContext(Dispatchers.IO) {
        try {
            (context.applicationContext as? WaslApplication)?.awaitStartupRecovery()

            // Validate active SIM and obtain SmsManager BEFORE reserving any cryptographic counter
            val smsManager = resolveValidatedSmsManager(subscriptionId, isRetry = false)

            // 1. Atomically capture READY session snapshot & reserve unique Monotonic Counter
            // (prevents mixing S1 keys with S2 counter; in-flight S1 send stays on this snapshot)
            val slot = counterReservationMutex.withLock {
                database.conversationDao().reserveOutboundSessionSlotAtomic(conversationId)
            }
            val currentCounter = slot.counter
            val packetConvId = slot.sharedPacketConvId
            val handshakeRequestId = slot.currentRequestId
            val messageId = generate16HexId()

            val outboundKey = Base64.decode(slot.sessionKeyBase64, Base64.NO_WRAP)

            // 2. Generate guaranteed unique Nonce (4-byte prefix + 8-byte counter)
            val nonceManager = MonotonicNonceManager(initialCounter = currentCounter)
            val (nonce, _) = nonceManager.generateNextNonce()

            // 3. Encrypt plaintext via AES-256-GCM
            val plainBytes = plainText.toByteArray(Charsets.UTF_8)

            // Prepare AAD placeholder to determine chunks
            val testPackets = MessageChunkManager.fragmentCiphertext(
                conversationId = packetConvId,
                messageId = messageId,
                attemptId = "0001",
                sequenceNumber = currentCounter,
                nonce = nonce,
                ciphertextWithTag = ByteArray(plainBytes.size + 16)
            )
            val totalExpectedChunks = testPackets.size

            val aad = "$packetConvId:$messageId:$currentCounter:1/$totalExpectedChunks".toByteArray(Charsets.UTF_8)
            val encryptResult = AesGcmCipher.encrypt(outboundKey, nonce, plainBytes, aad)
            val ciphertextWithTag = encryptResult.ciphertextWithTag

            // 4. Fragment ciphertext into SMS packets
            val packets = MessageChunkManager.fragmentCiphertext(
                conversationId = packetConvId,
                messageId = messageId,
                attemptId = "0001",
                sequenceNumber = currentCounter,
                nonce = nonce,
                ciphertextWithTag = ciphertextWithTag
            )

            // 5. Verify that each packet strictly fits within a single SMS segment using the validated SmsManager
            for (packet in packets) {
                val smsBody = ChatMessageCodec.encode(packet)
                val divided = smsManager.divideMessage(smsBody)
                require(divided.size == 1) {
                    "خطأ تشغيلي: الحزمة المشفرة تجاوزت سعة رسالة SMS واحدة (الحجم: ${divided.size})!"
                }
            }

            // 6 & 7. Atomically insert parent message AND initial outbound attempt in a single Room transaction
            val normalizedTargetPhone = YemenPhoneUtils.normalize(targetPhone).ifBlank { targetPhone }
            val resolvedCarrierName = subscriptionId?.let { resolveReliableSimCarrierName(it) }
            val now = System.currentTimeMillis()
            val messageEntity = MessageEntity(
                conversationId = conversationId,
                id = messageId,
                direction = "OUTGOING",
                content = plainText,
                timestamp = now,
                status = MessageStatus.SENDING.name,
                simSubscriptionId = subscriptionId,
                totalParts = packets.size,
                deliveredParts = 0,
                nonceBase64 = Base64.encodeToString(nonce, Base64.NO_WRAP),
                chunkSequence = 1,
                attemptCount = 1,
                currentAttemptId = "0001",
                ciphertextBase64 = Base64.encodeToString(ciphertextWithTag, Base64.NO_WRAP),
                sessionPacketConvId = packetConvId,
                handshakeRequestId = handshakeRequestId,
                senderPhone = null,
                peerPhone = normalizedTargetPhone,
                carrierName = resolvedCarrierName
            )
            val attemptEntity = OutboundAttemptEntity(
                conversationId = conversationId,
                messageId = messageId,
                attemptId = "0001",
                totalChunks = packets.size,
                sentChunks = 0,
                deliveredChunks = 0,
                sentIndices = "",
                deliveredIndices = "",
                status = "SENDING",
                createdAt = now,
                sessionPacketConvId = packetConvId,
                handshakeRequestId = handshakeRequestId
            )

            database.withTransaction {
                database.messageDao().insertStrict(messageEntity)
                database.outboundAttemptDao().insert(attemptEntity)
                database.conversationDao().updateLastMessage(conversationId, plainText, now)
            }

            // 8. Transmit all chunks from the designated SIM; atomically mark FAILED on dispatch error
            transmitPacketsOrFailAtomic(
                smsManager = smsManager,
                targetPhone = targetPhone,
                conversationId = conversationId,
                messageId = messageId,
                attemptId = "0001",
                packets = packets
            )

            Result.success(messageId)
        } catch (e: Exception) {
            Result.failure(e)
        }
    }

    /**
     * Resends an existing message using its persistently stored ciphertext and Nonce.
     * Guaranteed rules from Phase 3:
     * - Strictly requires READY handshake status.
     * - Scoped message lookup strictly by (conversationId, messageId).
     * - Strictly enforces using the original SIM stored in message.simSubscriptionId; rejects SIM changes.
     * - Atomically updates parent message and inserts outbound attempt record in a single Room transaction.
     * - NO re-encryption, NO new counter reservation.
     * - Maximum 65,535 attempts enforced; strictly NO wraparound allowed.
     * - Distinct URI-backed PendingIntents preventing collisions.
     */
    suspend fun resendMessage(
        conversationId: String,
        messageId: String,
        targetPhone: String,
        subscriptionId: Int? = null
    ): Result<String> = withContext(Dispatchers.IO) {
        try {
            (context.applicationContext as? WaslApplication)?.awaitStartupRecovery()

            val initialMessage = database.messageDao().getMessageByConversationAndId(conversationId, messageId)
                ?: return@withContext Result.failure(IllegalStateException("الرسالة غير موجودة في هذه المحادثة"))

            // Strictly prohibit switching SIM card during retry
            if (subscriptionId != null && subscriptionId != initialMessage.simSubscriptionId) {
                return@withContext Result.failure(
                    IllegalStateException("لا يُسمح بتغيير الشريحة عند إعادة إرسال الرسالة؛ يجب استخدام الشريحة الأصلية المحفوظة فقط")
                )
            }

            // Always use original SIM saved on message; fail if removed without switching SIMs
            val originalSubId = initialMessage.simSubscriptionId
            val smsManager = resolveValidatedSmsManager(originalSubId, isRetry = true)

            val ciphertextB64 = initialMessage.ciphertextBase64
                ?: return@withContext Result.failure(IllegalStateException("لا توجد حمولة مشفرة محفوظة لإعادة الإرسال"))
            val nonceB64 = initialMessage.nonceBase64
                ?: return@withContext Result.failure(IllegalStateException("لا يوجد Nonce محفوظ للرسالة"))

            val ciphertextWithTag = Base64.decode(ciphertextB64, Base64.NO_WRAP)
            val nonce = Base64.decode(nonceB64, Base64.NO_WRAP)
            val sequenceNumber = if (nonce.size == 12) ByteBuffer.wrap(nonce).getLong(4) else 0L

            // Atomically verify READY status, reserve next attemptId, validate packets,
            // update message row, and insert new outbound attempt in a single Room transaction
            val (packets, newAttemptId) = database.withTransaction {
                val conv = database.conversationDao().getConversationById(conversationId)
                    ?: throw IllegalStateException("المحادثة غير موجودة")

                if (conv.identityState == "KEY_CHANGED_ALERT" || conv.handshakeStatus == "KEY_CHANGED_ALERT") {
                    throw IllegalStateException("تم حظر الإرسال: تم رصد تغيير غير موثوق في هوية الطرف الآخر!")
                }

                if (conv.handshakeStatus != "READY") {
                    throw IllegalStateException("لا يمكن إعادة إرسال الرسائل: المصافحة غير مكتملة بعد (الحالة الحالية: ${conv.handshakeStatus})")
                }

                val msgSessionConvId = initialMessage.sessionPacketConvId
                val msgHandshakeReqId = initialMessage.handshakeRequestId
                if (msgSessionConvId.isNullOrBlank() || msgHandshakeReqId.isNullOrBlank()) {
                    throw IllegalStateException("لا يمكن إعادة إرسال رسالة قديمة تفتقد معرّفات الجلسة الموثقة")
                }
                if (msgSessionConvId != conv.sharedPacketConvId || msgHandshakeReqId != conv.currentRequestId) {
                    throw IllegalStateException("لا يمكن إعادة إرسال رسالة من جلسة سابقة بعد تغير جلسة المحادثة")
                }

                val packetConvId = msgSessionConvId
                val (_, reservedAttemptId) = database.messageDao().reserveNextAttemptAtomic(conversationId, messageId)

                val generatedPackets = MessageChunkManager.fragmentCiphertext(
                    conversationId = packetConvId,
                    messageId = messageId,
                    attemptId = reservedAttemptId,
                    sequenceNumber = sequenceNumber,
                    nonce = nonce,
                    ciphertextWithTag = ciphertextWithTag
                )

                for (packet in generatedPackets) {
                    val smsBody = ChatMessageCodec.encode(packet)
                    val divided = smsManager.divideMessage(smsBody)
                    require(divided.size == 1) {
                        "خطأ تشغيلي: الحزمة المشفرة تجاوزت سعة رسالة SMS واحدة (الحجم: ${divided.size})!"
                    }
                }

                val attemptEntity = OutboundAttemptEntity(
                    conversationId = conversationId,
                    messageId = messageId,
                    attemptId = reservedAttemptId,
                    totalChunks = generatedPackets.size,
                    sentChunks = 0,
                    deliveredChunks = 0,
                    sentIndices = "",
                    deliveredIndices = "",
                    status = "SENDING",
                    createdAt = System.currentTimeMillis(),
                    sessionPacketConvId = packetConvId,
                    handshakeRequestId = msgHandshakeReqId
                )
                database.outboundAttemptDao().insert(attemptEntity)

                Pair(generatedPackets, reservedAttemptId)
            }

            val actualTargetPhone = initialMessage.peerPhone?.takeIf { it.isNotBlank() } ?: targetPhone
            // Transmit all chunks for new attempt using original SIM & original peerPhone; atomically mark FAILED on dispatch error
            transmitPacketsOrFailAtomic(
                smsManager = smsManager,
                targetPhone = actualTargetPhone,
                conversationId = conversationId,
                messageId = messageId,
                attemptId = newAttemptId,
                packets = packets
            )

            Result.success(messageId)
        } catch (e: Exception) {
            Result.failure(e)
        }
    }

    /**
     * Transmits all packets for an attempt via SmsManager using distinct URI-backed PendingIntents.
     * If any exception occurs during dispatch, atomically marks both the active outbound attempt
     * and parent message as FAILED so late reports cannot revert the status to SENT/DELIVERED.
     */
    private suspend fun transmitPacketsOrFailAtomic(
        smsManager: SmsManager,
        targetPhone: String,
        conversationId: String,
        messageId: String,
        attemptId: String,
        packets: List<ChatMessagePacket>
    ) {
        try {
            for (packet in packets) {
                val smsBody = ChatMessageCodec.encode(packet)

                val sentIntent = PendingIntent.getBroadcast(
                    context,
                    nextPendingIntentRequestCode(),
                    Intent(context, WaslSmsReceiver::class.java).apply {
                        action = ACTION_SMS_SENT
                        data = Uri.parse("wasl://sms/send/$conversationId/$messageId/$attemptId/${packet.chunkIndex}")
                        putExtra(EXTRA_MESSAGE_ID, messageId)
                        putExtra(EXTRA_CONVERSATION_ID, conversationId)
                        putExtra(EXTRA_ATTEMPT_ID, attemptId)
                        putExtra(EXTRA_CHUNK_INDEX, packet.chunkIndex)
                    },
                    PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
                )

                val deliveredIntent = PendingIntent.getBroadcast(
                    context,
                    nextPendingIntentRequestCode(),
                    Intent(context, WaslSmsReceiver::class.java).apply {
                        action = ACTION_SMS_DELIVERED
                        data = Uri.parse("wasl://sms/delivered/$conversationId/$messageId/$attemptId/${packet.chunkIndex}")
                        putExtra(EXTRA_MESSAGE_ID, messageId)
                        putExtra(EXTRA_CONVERSATION_ID, conversationId)
                        putExtra(EXTRA_ATTEMPT_ID, attemptId)
                        putExtra(EXTRA_CHUNK_INDEX, packet.chunkIndex)
                    },
                    PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
                )

                sendSmsPart(
                    smsManager,
                    targetPhone,
                    smsBody,
                    sentIntent,
                    deliveredIntent
                )
            }
        } catch (e: Exception) {
            withContext(NonCancellable) {
                database.withTransaction {
                    database.outboundAttemptDao().updateStatus(
                        conversationId,
                        messageId,
                        attemptId,
                        MessageStatus.FAILED.name
                    )
                    val currentMessage = database.messageDao().getMessageByConversationAndId(
                        conversationId,
                        messageId
                    )
                    if (currentMessage != null && currentMessage.currentAttemptId == attemptId) {
                        database.messageDao().updateStatus(
                            conversationId,
                            messageId,
                            MessageStatus.FAILED.name
                        )
                    }
                }
            }
            throw e
        }
    }

    /**
     * Transmits a Handshake CONFIRM packet via SMS, persisting part count in DB before dispatch
     * and attaching sent intents so progress survives process restarts before transitioning to READY.
     */
    suspend fun sendConfirmPacket(
        conversationId: String,
        targetPhone: String,
        confirmPayload: String,
        confirmMessageId: String,
        subscriptionId: Int?
    ) = withContext(Dispatchers.IO) {
        val smsManager = resolveValidatedSmsManager(subscriptionId, isRetry = false)

        val parts = smsManager.divideMessage(confirmPayload)
        val totalParts = parts.size

        // Persist CONFIRM tracking state in DB BEFORE dispatching SMS parts
        database.conversationDao().initPendingConfirmAttempt(
            id = conversationId,
            confirmMessageId = confirmMessageId,
            totalParts = totalParts
        )

        for (i in parts.indices) {
            val partText = parts[i]
            val sentIntent = PendingIntent.getBroadcast(
                context,
                nextPendingIntentRequestCode(),
                Intent(context, WaslSmsReceiver::class.java).apply {
                    action = ACTION_SMS_SENT
                    data = Uri.parse("wasl://handshake/confirm/$conversationId/$confirmMessageId/${i + 1}")
                    putExtra(EXTRA_MESSAGE_ID, confirmMessageId)
                    putExtra(EXTRA_CONVERSATION_ID, conversationId)
                    putExtra(EXTRA_IS_CONFIRM, true)
                    putExtra(EXTRA_CHUNK_INDEX, i + 1)
                    putExtra(EXTRA_TOTAL_PARTS, totalParts)
                },
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
            )

            smsManager.sendTextMessage(targetPhone, null, partText, sentIntent, null)
        }
    }

    /**
     * Unified SMS transport for all WASL v4 handshake packets (INIT, RESP, CONF, ACK, REJ)
     * across both S1 and S2, attaching distinct 1-based part SentIntents bound to
     * (conversationId, requestId, packetType, sendAttemptId, partIndex).
     */
    suspend fun sendHandshakePacket(
        conversationId: String,
        requestId: String,
        packetType: String,
        sendAttemptId: String,
        payload: String,
        targetPhone: String,
        subscriptionId: Int?,
        isRekey: Boolean
    ) = withContext(Dispatchers.IO) {
        val smsManager = resolveValidatedSmsManager(subscriptionId, isRetry = false)

        val parts = smsManager.divideMessage(payload)
        val totalParts = parts.size

        for (i in parts.indices) {
            val partText = parts[i]
            val partIndex = i + 1
            val sentIntent = PendingIntent.getBroadcast(
                context,
                nextPendingIntentRequestCode(),
                Intent(context, WaslSmsReceiver::class.java).apply {
                    action = ACTION_SMS_SENT
                    data = Uri.parse("wasl://handshake/$packetType/$conversationId/$requestId/$sendAttemptId/$partIndex")
                    putExtra(EXTRA_MESSAGE_ID, sendAttemptId)
                    putExtra(EXTRA_CONVERSATION_ID, conversationId)
                    putExtra(EXTRA_HANDSHAKE_TYPE, packetType)
                    putExtra(EXTRA_HANDSHAKE_REQUEST_ID, requestId)
                    putExtra(EXTRA_HANDSHAKE_SEND_ATTEMPT_ID, sendAttemptId)
                    putExtra(EXTRA_IS_REKEY, isRekey)
                    putExtra(EXTRA_CHUNK_INDEX, partIndex)
                    putExtra(EXTRA_TOTAL_PARTS, totalParts)
                },
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
            )

            smsManager.sendTextMessage(targetPhone, null, partText, sentIntent, null)
        }
    }
}
