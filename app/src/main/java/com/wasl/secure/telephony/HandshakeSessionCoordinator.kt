package com.wasl.secure.telephony

import android.content.Context
import android.telephony.SmsManager
import android.util.Base64
import androidx.room.withTransaction
import com.wasl.secure.WaslApplication
import com.wasl.secure.core.crypto.AesGcmCipher
import com.wasl.secure.core.crypto.Curve25519Engine
import com.wasl.secure.core.preferences.WaslPreferences
import com.wasl.secure.core.protocol.HandshakeManager
import com.wasl.secure.core.protocol.HandshakePacket
import com.wasl.secure.core.protocol.HandshakePacketCodec
import com.wasl.secure.core.protocol.HandshakeStateMachine
import com.wasl.secure.core.util.YemenPhoneUtils
import com.wasl.secure.data.local.WaslDatabase
import com.wasl.secure.data.local.dao.AtomicTransactionAbortedException
import com.wasl.secure.data.local.dao.MessageChunkDao
import com.wasl.secure.data.local.dao.WinningInitAdoptionData
import com.wasl.secure.data.local.dao.isSqliteConstraintException
import com.wasl.secure.data.local.entity.ConversationEntity
import com.wasl.secure.data.local.entity.HandshakeEntity
import com.wasl.secure.data.local.entity.MessageEntity
import com.wasl.secure.domain.model.HandshakeMode
import com.wasl.secure.domain.model.MessageStatus
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.util.UUID

/**
 * Coordinates the complete WASL v4 handshake lifecycle across S1 and isolated S2 rekeying,
 * ACK confirmation/recovery, TIEBREAK resolution, early encrypted message draining,
 * and unified AUTO_SMS / MANUAL transport handling.
 */
class HandshakeSessionCoordinator(
    private val context: Context,
    private val database: WaslDatabase,
    private val handshakeManager: HandshakeManager,
    private val simCardManager: SimCardManager,
    private val smsSender: WaslSmsSender
) {
    companion object {
        private const val REQUEST_EXPIRY_PLACEHOLDER_MS = Long.MAX_VALUE
        private const val SEVEN_DAYS_MS = 7L * 24L * 60L * 60L * 1000L
        private val urlB64Decoder = java.util.Base64.getUrlDecoder()
        private val urlB64Encoder = java.util.Base64.getUrlEncoder().withoutPadding()
    }

    /**
     * Starts an outgoing handshake (S1 from NEW/REJECTED/EXPIRED/FAILED, or S2 rekey from READY).
     * Uses identical crypto & state transitions for AUTO_SMS and MANUAL; only transport differs.
     */
    suspend fun startOutgoingHandshake(
        conversationId: String,
        targetPhone: String,
        subscriptionId: Int? = null
    ): Result<String> = withContext(Dispatchers.IO) {
        try {
            val app = context.applicationContext as? WaslApplication
            if (app?.isSecurityLockdown == true) {
                return@withContext Result.failure(IllegalStateException("تم قفل التطبيق أمنياً لتعذر الوصول لمفاتيح الهوية"))
            }

            val conv = database.conversationDao().getConversationById(conversationId)
                ?: return@withContext Result.failure(IllegalStateException("المحادثة غير موجودة"))
            if (conv.identityState == "KEY_CHANGED_ALERT" || conv.handshakeStatus == "KEY_CHANGED_ALERT") {
                return@withContext Result.failure(IllegalStateException("تم حظر المصافحة: تغيرت الهوية الرقمية للطرف الآخر"))
            }

            val isRekey = conv.handshakeStatus == "READY"
            val now = System.currentTimeMillis()
            if (isRekey) {
                val lastNormalReject = database.handshakeDao().getLatestOutgoingRekeyNormalRejection(conversationId)
                val remaining = HandshakeStateMachine.checkRejectionCooldown(lastNormalReject?.rejectedAt, now)
                if (remaining > 0) {
                    return@withContext Result.failure(
                        IllegalStateException("لا يمكن بدء إعادة التأسيس قبل انقضاء مهلة الرفض ($remaining ثانية)")
                    )
                }
            } else {
                val remaining = HandshakeStateMachine.checkRejectionCooldown(conv.rejectedAt, now)
                if (remaining > 0) {
                    return@withContext Result.failure(
                        IllegalStateException("لا يمكن إرسال طلب جديد قبل انقضاء المهلة ($remaining ثانية)")
                    )
                }
            }

            val isManual = true
            val effectiveSubId = subscriptionId ?: simCardManager.resolveEffectiveSimForConversation(conversationId)

            var lastError: Exception? = null
            for (attempt in 1..HandshakeStateMachine.MAX_REQUEST_ID_GENERATION_ATTEMPTS) {
                val initResult = handshakeManager.createInitRequest(fixedTimestamp = now)
                val reqId = initResult.packet.requestId
                val ourEphKeyPair = handshakeManager.getEphemeralKeyPair(reqId)
                    ?: throw IllegalStateException("Missing ephemeral key pair for $reqId")
                val ourEphPrivB64 = Base64.encodeToString(ourEphKeyPair.privateKey, Base64.NO_WRAP)
                val ourEphPubB64 = Base64.encodeToString(initResult.packet.ephemeralPublicKey, Base64.NO_WRAP)
                val sendAttemptId = if (isManual) null else WaslSmsSender.generate16HexId()
                val sendStatus = if (isManual) "MANUAL_PENDING" else "SENDING"
                val actualParts = if (isManual) 0 else countSmsParts(initResult.smsPayload, effectiveSubId)

                val reqEntity = HandshakeEntity(
                    requestId = reqId,
                    conversationId = conversationId,
                    phoneNumber = YemenPhoneUtils.normalize(targetPhone),
                    isIncoming = false,
                    status = "WAITING",
                    createdAt = now,
                    expiredAt = REQUEST_EXPIRY_PLACEHOLDER_MS,
                    rejectedAt = null,
                    ephemeralPrivateKeyBase64 = ourEphPrivB64,
                    peerEphemeralPublicKeyBase64 = null,
                    ourEphemeralPublicKeyBase64 = ourEphPubB64,
                    isRekey = isRekey
                )

                try {
                    if (isRekey) {
                        database.conversationDao().promoteExplicitReestablishment(
                            handshakeDao = database.handshakeDao(),
                            conversationId = conversationId,
                            requestEntity = reqEntity,
                            pendingPayload = initResult.smsPayload,
                            sendAttemptId = sendAttemptId,
                            totalParts = actualParts,
                            sendStatus = sendStatus
                        )
                    } else {
                        database.conversationDao().createOutgoingInitAtomic(
                            handshakeDao = database.handshakeDao(),
                            conversationId = conversationId,
                            requestEntity = reqEntity,
                            pendingPayload = initResult.smsPayload,
                            sendAttemptId = sendAttemptId,
                            totalParts = actualParts,
                            sendStatus = sendStatus,
                            lastMsg = "🔒 جاري إرسال طلب تأسيس الاتصال...",
                            timestamp = now
                        )
                    }

                    if (!isManual && sendAttemptId != null) {
                        smsSender.sendHandshakePacket(
                            conversationId = conversationId,
                            requestId = reqId,
                            packetType = "INIT",
                            sendAttemptId = sendAttemptId,
                            payload = initResult.smsPayload,
                            targetPhone = targetPhone,
                            subscriptionId = effectiveSubId,
                            isRekey = isRekey
                        )
                    }
                    return@withContext Result.success(initResult.smsPayload)
                } catch (e: Exception) {
                    if (e.isSqliteConstraintException() && attempt < HandshakeStateMachine.MAX_REQUEST_ID_GENERATION_ATTEMPTS) {
                        lastError = e
                        continue
                    }
                    throw e
                }
            }
            Result.failure(lastError ?: IllegalStateException("تعذر توليد معرف طلب مصافحة فريد"))
        } catch (e: Exception) {
            Result.failure(e)
        }
    }

    /**
     * Accepts an incoming INIT request (either initial S1 WAITING or S2 PENDING_REKEY).
     */
    suspend fun acceptIncomingRequest(
        conversationId: String,
        requestId: String,
        subscriptionId: Int? = null
    ): Result<String> = withContext(Dispatchers.IO) {
        try {
            val conv = database.conversationDao().getConversationById(conversationId)
                ?: return@withContext Result.failure(IllegalStateException("المحادثة غير موجودة"))
            val req = database.handshakeDao().getByRequestIdAndConversation(requestId, conversationId)
                ?: return@withContext Result.failure(IllegalStateException("طلب المصافحة غير موجود"))

            val peerIdB64 = req.peerIdentityKeyBase64 ?: conv.peerIdentityKeyBase64
                ?: return@withContext Result.failure(IllegalStateException("مفتاح هوية الطرف الآخر مفقود"))
            val peerEphB64 = req.peerEphemeralPublicKeyBase64
                ?: return@withContext Result.failure(IllegalStateException("المفتاح المؤقت للطرف الآخر مفقود"))

            val peerIdBytes = Base64.decode(peerIdB64, Base64.NO_WRAP)
            val peerEphBytes = Base64.decode(peerEphB64, Base64.NO_WRAP)
            val isRekey = req.isRekey || (conv.handshakeStatus == "READY" && conv.pendingIncomingRekeyRequestId == requestId)
            val isManual = true
            val effectiveSubId = subscriptionId ?: simCardManager.resolveEffectiveSimForConversation(conversationId)

            val respResult = handshakeManager.acceptInitRequest(
                requestId = requestId,
                peerIdentityKey = peerIdBytes,
                persistedPeerEphemeralKey = peerEphBytes,
                persistedOurEphemeralKeyPair = null,
                incomingPeerEphemeralKey = peerEphBytes
            )

            val outKeyB64 = Base64.encodeToString(respResult.sessionKeys.outboundKey, Base64.NO_WRAP)
            val inKeyB64 = Base64.encodeToString(respResult.sessionKeys.inboundKey, Base64.NO_WRAP)
            val confKeyB64 = Base64.encodeToString(respResult.sessionKeys.confirmationKey, Base64.NO_WRAP)
            val ourEphPubB64 = Base64.encodeToString(respResult.packet.ephemeralPublicKey, Base64.NO_WRAP)
            val sendAttemptId = if (isManual) null else WaslSmsSender.generate16HexId()
            val sendStatus = if (isManual) "MANUAL_PENDING" else "SENDING"
            val totalParts = if (isManual) 0 else countSmsParts(respResult.smsPayload, effectiveSubId)
            val now = System.currentTimeMillis()

            if (isRekey) {
                database.conversationDao().promotePendingRekeyToAccepted(
                    handshakeDao = database.handshakeDao(),
                    conversationId = conversationId,
                    rekeyRequestId = requestId,
                    ourEphemeralPublicKeyBase64 = ourEphPubB64,
                    sharedPacketConvId = respResult.sharedPacketConvId,
                    sessionKeyBase64 = outKeyB64,
                    inboundSessionKeyBase64 = inKeyB64,
                    pendingConfirmationKeyBase64 = confKeyB64,
                    sendAttemptId = sendAttemptId,
                    totalParts = totalParts,
                    sendStatus = sendStatus,
                    payload = respResult.smsPayload
                )
            } else {
                database.conversationDao().acceptNormalIncomingInitAtomic(
                    handshakeDao = database.handshakeDao(),
                    conversationId = conversationId,
                    requestId = requestId,
                    ourEphemeralPublicKeyBase64 = ourEphPubB64,
                    peerIdentityKeyBase64 = peerIdB64,
                    sharedPacketConvId = respResult.sharedPacketConvId,
                    sessionKeyBase64 = outKeyB64,
                    inboundSessionKeyBase64 = inKeyB64,
                    pendingConfirmationKeyBase64 = confKeyB64,
                    sendAttemptId = sendAttemptId,
                    totalParts = totalParts,
                    sendStatus = sendStatus,
                    payload = respResult.smsPayload,
                    lastMsg = "🔒 تم قبول المصافحة وإرسال الرد، بانتظار التأكيد...",
                    timestamp = now
                )
            }

            if (!isManual && sendAttemptId != null) {
                smsSender.sendHandshakePacket(
                    conversationId = conversationId,
                    requestId = requestId,
                    packetType = "RESP",
                    sendAttemptId = sendAttemptId,
                    payload = respResult.smsPayload,
                    targetPhone = conv.phoneNumber,
                    subscriptionId = effectiveSubId,
                    isRekey = isRekey
                )
            }
            Result.success(respResult.smsPayload)
        } catch (e: Exception) {
            Result.failure(e)
        }
    }

    /**
     * Dismisses/rejects an incoming INIT request (S1 WAITING or S2 PENDING_REKEY).
     */
    suspend fun dismissIncomingRequest(
        conversationId: String,
        requestId: String,
        subscriptionId: Int? = null
    ): Result<String> = withContext(Dispatchers.IO) {
        try {
            val conv = database.conversationDao().getConversationById(conversationId)
                ?: return@withContext Result.failure(IllegalStateException("المحادثة غير موجودة"))
            val req = database.handshakeDao().getByRequestIdAndConversation(requestId, conversationId)
                ?: return@withContext Result.failure(IllegalStateException("طلب المصافحة غير موجود"))

            val now = System.currentTimeMillis()
            val (rejectPacket, rejectPayload) = handshakeManager.createRejectPacket(requestId, fixedTimestamp = now)
            val isManual = true
            val effectiveSubId = subscriptionId ?: simCardManager.resolveEffectiveSimForConversation(conversationId)
            val sendAttemptId = if (isManual) null else WaslSmsSender.generate16HexId()
            val sendStatus = if (isManual) "MANUAL_PENDING" else "SENDING"
            val totalParts = if (isManual) 0 else countSmsParts(rejectPayload, effectiveSubId)
            val isRekey = req.status == "PENDING_REKEY" || conv.pendingIncomingRekeyRequestId == requestId

            if (isRekey) {
                database.conversationDao().dismissPendingRekeyAtomic(
                    handshakeDao = database.handshakeDao(),
                    conversationId = conversationId,
                    rekeyRequestId = requestId,
                    rejectPacketTimestamp = rejectPacket.timestamp,
                    rejectPayload = rejectPayload,
                    rejectSendAttemptId = sendAttemptId,
                    rejectTotalParts = totalParts,
                    rejectSendStatus = sendStatus
                )
            } else {
                database.conversationDao().rejectIncomingInitAtomic(
                    handshakeDao = database.handshakeDao(),
                    conversationId = conversationId,
                    requestId = requestId,
                    rejectPacketTimestamp = rejectPacket.timestamp,
                    rejectPayload = rejectPayload,
                    rejectSendAttemptId = sendAttemptId,
                    rejectTotalParts = totalParts,
                    rejectSendStatus = sendStatus,
                    localTimestampMs = now
                )
            }

            if (!isManual && sendAttemptId != null) {
                smsSender.sendHandshakePacket(
                    conversationId = conversationId,
                    requestId = requestId,
                    packetType = "REJ",
                    sendAttemptId = sendAttemptId,
                    payload = rejectPayload,
                    targetPhone = conv.phoneNumber,
                    subscriptionId = effectiveSubId,
                    isRekey = isRekey
                )
            }
            Result.success(rejectPayload)
        } catch (e: Exception) {
            Result.failure(e)
        }
    }

    /**
     * Central handler for all incoming HandshakePackets decoded by WaslSmsReceiver or MANUAL paste.
     */
    suspend fun handleIncomingHandshakePacket(
        packet: HandshakePacket,
        fromPhone: String
    ) {
        val normalizedPhone = YemenPhoneUtils.normalize(fromPhone)
        val comparableDigits = YemenPhoneUtils.extractComparableKey(fromPhone)
        if (comparableDigits.isBlank()) return

        when (packet) {
            is HandshakePacket.Init -> handleIncomingInit(packet, normalizedPhone, comparableDigits)
            is HandshakePacket.Response -> handleIncomingResponse(packet, comparableDigits)
            is HandshakePacket.Confirm -> handleIncomingConfirm(packet, comparableDigits)
            is HandshakePacket.Ack -> handleIncomingAck(packet, comparableDigits)
            is HandshakePacket.Reject -> handleIncomingReject(packet, comparableDigits)
        }
    }

    private suspend fun handleIncomingInit(
        packet: HandshakePacket.Init,
        normalizedPhone: String,
        comparableDigits: String
    ) {
        val storedReq = database.handshakeDao().getByRequestId(packet.requestId)
        val persistedPeerEphKey = storedReq?.peerEphemeralPublicKeyBase64?.let {
            runCatching { Base64.decode(it, Base64.NO_WRAP) }.getOrNull()
        }
        if (storedReq?.peerEphemeralPublicKeyBase64 != null && persistedPeerEphKey == null) return

        if (!handshakeManager.verifyIncomingInit(packet, expectedPeerEphemeralKey = persistedPeerEphKey)) {
            return
        }

        val conv = database.conversationDao().getConversationByComparableDigits(comparableDigits)
        if (conv != null && (conv.identityState == "KEY_CHANGED_ALERT" || conv.handshakeStatus == "KEY_CHANGED_ALERT")) {
            return
        }

        val now = System.currentTimeMillis()
        val peerIdB64 = Base64.encodeToString(packet.identityPublicKey, Base64.NO_WRAP)
        val peerEphB64 = Base64.encodeToString(packet.ephemeralPublicKey, Base64.NO_WRAP)
        val peerSigB64 = Base64.encodeToString(packet.signature, Base64.NO_WRAP)

        // 1. PINNED_TOFU identity check
        if (conv != null && conv.identityState == "PINNED_TOFU" && !conv.peerIdentityKeyBase64.isNullOrBlank()) {
            if (conv.peerIdentityKeyBase64 != peerIdB64) {
                triggerKeyChangedAlert(conv.id, conv.contactName, now)
                return
            }
        }

        // 2. Idempotent duplicate INIT handling for already-accepted S1 or S2
        if (conv != null && storedReq != null && storedReq.isIncoming && storedReq.status == "ACCEPTED") {
            if (conv.currentRequestId == packet.requestId && conv.pendingHandshakeType == "RESP" && !conv.pendingHandshakePayload.isNullOrBlank()) {
                resendHandshakePayloadIfAuto(conv, packet.requestId, "RESP", conv.pendingHandshakePayload, isRekey = false)
            } else if (conv.activeRekeyRequestId == packet.requestId && conv.pendingRekeySendType == "RESP" && !conv.pendingRekeyPayload.isNullOrBlank()) {
                resendHandshakePayloadIfAuto(conv, packet.requestId, "RESP", conv.pendingRekeyPayload, isRekey = true)
            }
            return
        }

        // 3. New conversation
        if (conv == null) {
            val newConvId = UUID.randomUUID().toString()
            val newConv = ConversationEntity(
                id = newConvId,
                contactName = normalizedPhone,
                phoneNumber = normalizedPhone,
                lastMessage = "🔒 طلب تأسيس اتصال مشفر",
                lastMessageTimestamp = now,
                unreadCount = 1,
                handshakeStatus = "WAITING",
                defaultSubscriptionId = null,
                rejectedAt = null,
                currentRequestId = packet.requestId,
                peerIdentityKeyBase64 = peerIdB64,
                sessionKeyBase64 = null,
                inboundSessionKeyBase64 = null,
                nextOutboundCounter = 1L,
                identityState = "UNPINNED"
            )
            database.withTransaction {
                if (database.conversationDao().getConversationByComparableDigits(comparableDigits) != null) return@withTransaction
                database.conversationDao().insertOrUpdate(newConv)
                database.handshakeDao().insertNewStrict(
                    HandshakeEntity(
                        requestId = packet.requestId,
                        conversationId = newConvId,
                        phoneNumber = normalizedPhone,
                        isIncoming = true,
                        status = "WAITING",
                        createdAt = now,
                        expiredAt = REQUEST_EXPIRY_PLACEHOLDER_MS,
                        rejectedAt = null,
                        ephemeralPrivateKeyBase64 = null,
                        peerEphemeralPublicKeyBase64 = peerEphB64,
                        peerIdentityKeyBase64 = peerIdB64,
                        peerInitTimestamp = packet.timestamp,
                        peerInitSignatureBase64 = peerSigB64,
                        isRekey = false
                    )
                )
            }
            notifyHandshakeEvent(newConvId, normalizedPhone, "طلب تأسيس اتصال مشفر جديد")
            return
        }

        // 4. READY(S1) conversation -> S2 rekey handling
        if (conv.handshakeStatus == "READY") {
            // Ignore duplicate INIT of current S1 or already pending/active S2
            if (packet.requestId == conv.currentRequestId ||
                packet.requestId == conv.previousRequestId ||
                packet.requestId == conv.pendingIncomingRekeyRequestId ||
                packet.requestId == conv.activeRekeyRequestId
            ) {
                return
            }

            // Simultaneous outgoing S2 WAITING -> TIEBREAK
            if (conv.activeRekeyRequestId != null && conv.activeRekeyStatus == "WAITING") {
                val ourIdKey = handshakeManager.getPublicIdentityKey()
                val cmp = HandshakeManager.compareIdentityKeys(ourIdKey, packet.identityPublicKey)
                val winningData = WinningInitAdoptionData(
                    requestId = packet.requestId,
                    phoneNumber = conv.phoneNumber,
                    peerIdentityKeyBase64 = peerIdB64,
                    peerEphemeralPublicKeyBase64 = peerEphB64,
                    peerInitTimestamp = packet.timestamp,
                    peerInitSignatureBase64 = peerSigB64,
                    expiredAt = REQUEST_EXPIRY_PLACEHOLDER_MS
                )
                if (cmp < 0) {
                    // Peer wins tiebreak
                    database.conversationDao().handleIncomingRekeyInitWithTieBreakAtomic(
                        handshakeDao = database.handshakeDao(),
                        conversationId = conv.id,
                        losingRequestId = conv.activeRekeyRequestId,
                        winningInit = winningData,
                        localReceiptTimeMs = now
                    )
                    notifyHandshakeEvent(conv.id, conv.contactName, "طلب إعادة تأسيس وارد (تحكيم تلقائي)")
                } else if (cmp > 0) {
                    // We win tiebreak -> record peer's losing INIT and send REJ:TIE
                    val winningReq = database.handshakeDao().getByRequestId(conv.activeRekeyRequestId) ?: return
                    val ourWinEphPub = winningReq.ourEphemeralPublicKeyBase64?.let { Base64.decode(it, Base64.NO_WRAP) } ?: return
                    val ourWinInit = handshakeManager.createInitRequest(
                        existingRequestId = winningReq.requestId,
                        persistedEphemeralKeyPair = Curve25519Engine.KeyPairBytes(
                            winningReq.ephemeralPrivateKeyBase64?.let { Base64.decode(it, Base64.NO_WRAP) } ?: return,
                            ourWinEphPub
                        ),
                        fixedTimestamp = winningReq.createdAt
                    ).packet
                    val (rejPkt, rejPayload) = handshakeManager.createTieBreakRejectPacket(
                        losingRequestId = packet.requestId,
                        winningInit = ourWinInit,
                        fixedTimestamp = now
                    )
                    val isManual = true
                    val subId = simCardManager.resolveEffectiveSimForConversation(conv.id)
                    val sendAttemptId = if (isManual) null else WaslSmsSender.generate16HexId()
                    val totalParts = if (isManual) 0 else countSmsParts(rejPayload, subId)
                    database.conversationDao().recordRekeyTiebreakLossRejectAtomic(
                        handshakeDao = database.handshakeDao(),
                        conversationId = conv.id,
                        expectedWinningRequestId = winningReq.requestId,
                        losingIncomingInit = winningData,
                        rejectPacketTimestamp = rejPkt.timestamp,
                        rejectPayload = rejPayload,
                        rejectSendAttemptId = sendAttemptId,
                        rejectTotalParts = totalParts,
                        rejectSendStatus = if (isManual) "MANUAL_PENDING" else "SENDING",
                        localReceiptTimeMs = now
                    )
                    if (!isManual && sendAttemptId != null) {
                        smsSender.sendHandshakePacket(
                            conversationId = conv.id,
                            requestId = packet.requestId,
                            packetType = "REJ",
                            sendAttemptId = sendAttemptId,
                            payload = rejPayload,
                            targetPhone = conv.phoneNumber,
                            subscriptionId = subId,
                            isRekey = true
                        )
                    }
                }
                return
            }

            // Fresh incoming S2 rekey while READY(S1)
            if (conv.pendingIncomingRekeyRequestId != null ||
                conv.activeRekeyRequestId != null ||
                conv.previousRequestId != null
            ) {
                return
            }
            val rekeyEntity = HandshakeEntity(
                requestId = packet.requestId,
                conversationId = conv.id,
                phoneNumber = conv.phoneNumber,
                isIncoming = true,
                status = "PENDING_REKEY",
                createdAt = now,
                expiredAt = REQUEST_EXPIRY_PLACEHOLDER_MS,
                rejectedAt = null,
                ephemeralPrivateKeyBase64 = null,
                peerEphemeralPublicKeyBase64 = peerEphB64,
                peerIdentityKeyBase64 = peerIdB64,
                peerInitTimestamp = packet.timestamp,
                peerInitSignatureBase64 = peerSigB64,
                isRekey = true
            )
            runCatching {
                database.conversationDao().setPendingIncomingRekeyAtomic(
                    handshakeDao = database.handshakeDao(),
                    conversationId = conv.id,
                    rekeyRequest = rekeyEntity
                )
                notifyHandshakeEvent(conv.id, conv.contactName, "طلب إعادة تأسيس مفاتيح وارد")
            }
            return
        }

        // 5. Existing non-READY conversation: simultaneous S1 WAITING tiebreak or fresh S1 INIT
        if (conv.handshakeStatus == "WAITING" && conv.currentRequestId != null && conv.currentRequestId != packet.requestId) {
            val currentReq = database.handshakeDao().getByRequestId(conv.currentRequestId)
            if (currentReq != null && !currentReq.isIncoming && currentReq.status == "WAITING") {
                val ourIdKey = handshakeManager.getPublicIdentityKey()
                val cmp = HandshakeManager.compareIdentityKeys(ourIdKey, packet.identityPublicKey)
                val winningData = WinningInitAdoptionData(
                    requestId = packet.requestId,
                    phoneNumber = conv.phoneNumber,
                    peerIdentityKeyBase64 = peerIdB64,
                    peerEphemeralPublicKeyBase64 = peerEphB64,
                    peerInitTimestamp = packet.timestamp,
                    peerInitSignatureBase64 = peerSigB64,
                    expiredAt = REQUEST_EXPIRY_PLACEHOLDER_MS
                )
                if (cmp < 0) {
                    database.conversationDao().handleIncomingInitWithTieBreakAtomic(
                        handshakeDao = database.handshakeDao(),
                        conversationId = conv.id,
                        losingRequestId = currentReq.requestId,
                        winningInit = winningData,
                        localReceiptTimeMs = now
                    )
                    notifyHandshakeEvent(conv.id, conv.contactName, "طلب مصافحة وارد (تحكيم تلقائي)")
                } else if (cmp > 0) {
                    val ourWinEphPub = currentReq.ourEphemeralPublicKeyBase64?.let { Base64.decode(it, Base64.NO_WRAP) } ?: return
                    val ourWinEphPriv = currentReq.ephemeralPrivateKeyBase64?.let { Base64.decode(it, Base64.NO_WRAP) } ?: return
                    val ourWinInit = handshakeManager.createInitRequest(
                        existingRequestId = currentReq.requestId,
                        persistedEphemeralKeyPair = Curve25519Engine.KeyPairBytes(ourWinEphPriv, ourWinEphPub),
                        fixedTimestamp = currentReq.createdAt
                    ).packet
                    val (rejPkt, rejPayload) = handshakeManager.createTieBreakRejectPacket(
                        losingRequestId = packet.requestId,
                        winningInit = ourWinInit,
                        fixedTimestamp = now
                    )
                    val isManual = true
                    val subId = simCardManager.resolveEffectiveSimForConversation(conv.id)
                    val sendAttemptId = if (isManual) null else WaslSmsSender.generate16HexId()
                    val totalParts = if (isManual) 0 else countSmsParts(rejPayload, subId)
                    database.conversationDao().recordTiebreakLossRejectAtomic(
                        handshakeDao = database.handshakeDao(),
                        conversationId = conv.id,
                        expectedWinningRequestId = currentReq.requestId,
                        losingIncomingInit = winningData,
                        rejectPacketTimestamp = rejPkt.timestamp,
                        rejectPayload = rejPayload,
                        rejectSendAttemptId = sendAttemptId,
                        rejectTotalParts = totalParts,
                        rejectSendStatus = if (isManual) "MANUAL_PENDING" else "SENDING",
                        localReceiptTimeMs = now
                    )
                    if (!isManual && sendAttemptId != null) {
                        smsSender.sendHandshakePacket(
                            conversationId = conv.id,
                            requestId = packet.requestId,
                            packetType = "REJ",
                            sendAttemptId = sendAttemptId,
                            payload = rejPayload,
                            targetPhone = conv.phoneNumber,
                            subscriptionId = subId,
                            isRekey = false
                        )
                    }
                }
                return
            }
        }

        if (conv.handshakeStatus in listOf("NEW", "REJECTED", "EXPIRED", "FAILED")) {
            val reqEntity = HandshakeEntity(
                requestId = packet.requestId,
                conversationId = conv.id,
                phoneNumber = conv.phoneNumber,
                isIncoming = true,
                status = "WAITING",
                createdAt = now,
                expiredAt = REQUEST_EXPIRY_PLACEHOLDER_MS,
                rejectedAt = null,
                ephemeralPrivateKeyBase64 = null,
                peerEphemeralPublicKeyBase64 = peerEphB64,
                peerIdentityKeyBase64 = peerIdB64,
                peerInitTimestamp = packet.timestamp,
                peerInitSignatureBase64 = peerSigB64,
                isRekey = false
            )
            runCatching {
                database.conversationDao().recordIncomingInitAtomic(
                    handshakeDao = database.handshakeDao(),
                    conversationId = conv.id,
                    requestEntity = reqEntity,
                    lastMsg = "🔒 طلب تأسيس اتصال مشفر",
                    timestamp = now
                )
                notifyHandshakeEvent(conv.id, conv.contactName, "طلب تأسيس اتصال مشفر جديد")
            }
        }
    }

    private suspend fun handleIncomingResponse(
        packet: HandshakePacket.Response,
        comparableDigits: String
    ) {
        val conv = database.conversationDao().getConversationByComparableDigits(comparableDigits) ?: return
        if (conv.identityState == "KEY_CHANGED_ALERT" || conv.handshakeStatus == "KEY_CHANGED_ALERT") return

        val isS2 = conv.handshakeStatus == "READY" &&
            conv.activeRekeyRequestId == packet.requestId &&
            conv.activeRekeyStatus == "WAITING"
        val isS1 = conv.handshakeStatus == "WAITING" && conv.currentRequestId == packet.requestId
        if (!isS1 && !isS2) return

        val storedReq = database.handshakeDao().getByRequestIdAndConversation(packet.requestId, conv.id) ?: return
        if (storedReq.isIncoming || storedReq.status != "WAITING") return

        val peerIdB64 = Base64.encodeToString(packet.identityPublicKey, Base64.NO_WRAP)
        val now = System.currentTimeMillis()
        if (conv.identityState == "PINNED_TOFU" && !conv.peerIdentityKeyBase64.isNullOrBlank()) {
            if (conv.peerIdentityKeyBase64 != peerIdB64) {
                triggerKeyChangedAlert(conv.id, conv.contactName, now)
                return
            }
        }

        val ourEphPriv = storedReq.ephemeralPrivateKeyBase64?.let { Base64.decode(it, Base64.NO_WRAP) }
        val ourEphKeyPair = ourEphPriv?.let {
            Curve25519Engine.KeyPairBytes(it, Curve25519Engine.getX25519PublicKeyFromPrivateKey(it))
        }

        val expectedPeerKey = conv.peerIdentityKeyBase64?.let { Base64.decode(it, Base64.NO_WRAP) }
        if (expectedPeerKey != null && !expectedPeerKey.contentEquals(packet.identityPublicKey)) {
            return
        }

        val confirmResult = try {
            handshakeManager.processResponse(
                packet = packet,
                persistedOurEphemeralKeyPair = ourEphKeyPair
            )
        } catch (_: Exception) {
            return
        }

        val outKeyB64 = Base64.encodeToString(confirmResult.sessionKeys.outboundKey, Base64.NO_WRAP)
        val inKeyB64 = Base64.encodeToString(confirmResult.sessionKeys.inboundKey, Base64.NO_WRAP)
        val confKeyB64 = Base64.encodeToString(confirmResult.sessionKeys.confirmationKey, Base64.NO_WRAP)
        val isManual = true
        val nextStatus = if (isManual) "AWAITING_ACK" else "PENDING_CONFIRM_SEND"
        val effectiveSubId = simCardManager.resolveEffectiveSimForConversation(conv.id)
        val sendAttemptId = if (isManual) null else WaslSmsSender.generate16HexId()
        val sendStatus = if (isManual) "MANUAL_PENDING" else "SENDING"
        val totalParts = if (isManual) 0 else countSmsParts(confirmResult.smsPayload, effectiveSubId)

        val peerEphB64 = Base64.encodeToString(packet.ephemeralPublicKey, Base64.NO_WRAP)
        if (isS2) {
            database.conversationDao().installInitiatorRekeyResponseAtomic(
                handshakeDao = database.handshakeDao(),
                conversationId = conv.id,
                requestId = packet.requestId,
                nextRekeyStatus = nextStatus,
                peerIdentityKeyBase64 = peerIdB64,
                sharedPacketConvId = confirmResult.sharedPacketConvId,
                sessionKeyBase64 = outKeyB64,
                inboundSessionKeyBase64 = inKeyB64,
                pendingConfirmationKeyBase64 = confKeyB64,
                sendAttemptId = sendAttemptId,
                totalParts = totalParts,
                sendStatus = sendStatus,
                payload = confirmResult.smsPayload,
                peerEphemeralPublicKeyBase64 = peerEphB64
            )
        } else {
            database.conversationDao().installInitiatorResponseSessionAtomic(
                handshakeDao = database.handshakeDao(),
                conversationId = conv.id,
                requestId = packet.requestId,
                nextHandshakeStatus = nextStatus,
                peerIdentityKeyBase64 = peerIdB64,
                sharedPacketConvId = confirmResult.sharedPacketConvId,
                sessionKeyBase64 = outKeyB64,
                inboundSessionKeyBase64 = inKeyB64,
                pendingConfirmationKeyBase64 = confKeyB64,
                sendAttemptId = sendAttemptId,
                totalParts = totalParts,
                sendStatus = sendStatus,
                payload = confirmResult.smsPayload,
                lastMsg = if (isManual) "⏳ اعرض حزمة التأكيد يدوياً وانتظر ACK" else "🔒 جاري إرسال تأكيد المصافحة...",
                timestamp = now,
                peerEphemeralPublicKeyBase64 = peerEphB64
            )
        }

        if (!isManual && sendAttemptId != null) {
            smsSender.sendHandshakePacket(
                conversationId = conv.id,
                requestId = packet.requestId,
                packetType = "CONF",
                sendAttemptId = sendAttemptId,
                payload = confirmResult.smsPayload,
                targetPhone = conv.phoneNumber,
                subscriptionId = effectiveSubId,
                isRekey = isS2
            )
        }
    }

    private suspend fun handleIncomingConfirm(
        packet: HandshakePacket.Confirm,
        comparableDigits: String
    ) {
        val conv = database.conversationDao().getConversationByComparableDigits(comparableDigits) ?: return
        if (conv.identityState == "KEY_CHANGED_ALERT" || conv.handshakeStatus == "KEY_CHANGED_ALERT") return

        val storedReq = database.handshakeDao().getByRequestIdAndConversation(packet.requestId, conv.id) ?: return
        if (!storedReq.isIncoming) return

        // 1. Duplicate CONFIRM for an already READY request (S1 or S2) -> verify MAC via stored K_conf & resend saved ACK
        if (conv.handshakeStatus == "READY" &&
            storedReq.status == "READY" &&
            (packet.requestId == conv.currentRequestId || packet.requestId == conv.previousRequestId)
        ) {
            val confKeyB64 = storedReq.ackConfirmationKeyBase64 ?: return
            val ackPayload = storedReq.ackPayload ?: return
            val confKey = Base64.decode(confKeyB64, Base64.NO_WRAP)
            if (!handshakeManager.verifyConfirm(packet, confKey)) return

            // Handshake is strictly MANUAL; never auto-send ACK via SMS.
            return
        }

        // 2. S2 CONFIRM at Responder Bob (S1 READY + activeRekeyStatus == WAITING)
        if (conv.handshakeStatus == "READY" &&
            conv.activeRekeyRequestId == packet.requestId &&
            conv.activeRekeyStatus == "WAITING" &&
            storedReq.status == "ACCEPTED"
        ) {
            val confKeyB64 = conv.pendingRekeyConfirmationKeyBase64 ?: return
            val confKey = Base64.decode(confKeyB64, Base64.NO_WRAP)
            if (!handshakeManager.verifyConfirm(packet, confKey)) return

            val peerIdB64 = storedReq.peerIdentityKeyBase64 ?: conv.peerIdentityKeyBase64 ?: return
            val peerEphB64 = storedReq.peerEphemeralPublicKeyBase64 ?: return
            val ourEphB64 = storedReq.ourEphemeralPublicKeyBase64 ?: return
            val transcriptHash = handshakeManager.computeTranscriptHash(
                requestId = packet.requestId,
                initiatorIdentityKey = Base64.decode(peerIdB64, Base64.NO_WRAP),
                initiatorEphemeralKey = Base64.decode(peerEphB64, Base64.NO_WRAP),
                responderIdentityKey = handshakeManager.getPublicIdentityKey(),
                responderEphemeralKey = Base64.decode(ourEphB64, Base64.NO_WRAP)
            )
            val (_, ackPayload) = handshakeManager.createAckPacket(
                requestId = packet.requestId,
                confirmationKey = confKey,
                transcriptHash = transcriptHash,
                confirmMac = packet.confirmationMac
            )

            val isManual = true
            val subId = simCardManager.resolveEffectiveSimForConversation(conv.id)
            val ackAttemptId = if (isManual) null else WaslSmsSender.generate16HexId()
            val ackSendStatus = if (isManual) "MANUAL_PENDING" else "SENDING"
            val ackTotalParts = if (isManual) 0 else countSmsParts(ackPayload, subId)
            val now = System.currentTimeMillis()

            database.conversationDao().promoteResponderRekeyToReadyWithAckAtomic(
                handshakeDao = database.handshakeDao(),
                conversationId = conv.id,
                rekeyRequestId = packet.requestId,
                peerIdentityKeyBase64 = peerIdB64,
                ackConfirmationKeyBase64 = confKeyB64,
                ackSendAttemptId = ackAttemptId,
                ackTotalParts = ackTotalParts,
                ackSendStatus = ackSendStatus,
                ackPayload = ackPayload,
                lastMsg = "✅ تم تحديث مفاتيح التشفير (S2) بنجاح",
                timestamp = now
            )

            if (!isManual && ackAttemptId != null) {
                smsSender.sendHandshakePacket(
                    conversationId = conv.id,
                    requestId = packet.requestId,
                    packetType = "ACK",
                    sendAttemptId = ackAttemptId,
                    payload = ackPayload,
                    targetPhone = conv.phoneNumber,
                    subscriptionId = subId,
                    isRekey = true
                )
            }
            return
        }

        // 3. Initial S1 CONFIRM at Responder Bob (handshakeStatus == WAITING)
        if (conv.handshakeStatus == "WAITING" &&
            conv.currentRequestId == packet.requestId &&
            storedReq.status == "ACCEPTED"
        ) {
            val confKeyB64 = conv.pendingConfirmationKeyBase64 ?: return
            val confKey = Base64.decode(confKeyB64, Base64.NO_WRAP)
            if (!handshakeManager.verifyConfirm(packet, confKey)) return

            val peerIdB64 = storedReq.peerIdentityKeyBase64 ?: conv.peerIdentityKeyBase64 ?: return
            val peerEphB64 = storedReq.peerEphemeralPublicKeyBase64 ?: return
            val ourEphB64 = storedReq.ourEphemeralPublicKeyBase64 ?: return
            val transcriptHash = handshakeManager.computeTranscriptHash(
                requestId = packet.requestId,
                initiatorIdentityKey = Base64.decode(peerIdB64, Base64.NO_WRAP),
                initiatorEphemeralKey = Base64.decode(peerEphB64, Base64.NO_WRAP),
                responderIdentityKey = handshakeManager.getPublicIdentityKey(),
                responderEphemeralKey = Base64.decode(ourEphB64, Base64.NO_WRAP)
            )
            val (_, ackPayload) = handshakeManager.createAckPacket(
                requestId = packet.requestId,
                confirmationKey = confKey,
                transcriptHash = transcriptHash,
                confirmMac = packet.confirmationMac
            )

            val isManual = true
            val subId = simCardManager.resolveEffectiveSimForConversation(conv.id)
            val ackAttemptId = if (isManual) null else WaslSmsSender.generate16HexId()
            val ackSendStatus = if (isManual) "MANUAL_PENDING" else "SENDING"
            val ackTotalParts = if (isManual) 0 else countSmsParts(ackPayload, subId)
            val now = System.currentTimeMillis()

            database.withTransaction {
                database.conversationDao().markResponderReadyWithAck(
                    handshakeDao = database.handshakeDao(),
                    conversationId = conv.id,
                    requestId = packet.requestId,
                    peerIdentityKeyBase64 = peerIdB64,
                    ackSendAttemptId = ackAttemptId,
                    ackTotalParts = ackTotalParts,
                    ackSendStatus = ackSendStatus,
                    ackPayload = ackPayload,
                    lastMsg = "✅ تم تأسيس التشفير بنجاح",
                    timestamp = now
                )
                // Mirror S1 ACK recovery onto req1 in handshake_requests so S1 ACK remains isolated after S2 promotion
                database.handshakeDao().insertOrUpdate(
                    storedReq.copy(
                        status = "READY",
                        rejectedAt = null,
                        ephemeralPrivateKeyBase64 = null,
                        ackConfirmationKeyBase64 = confKeyB64,
                        ackPayload = ackPayload,
                        ackSendAttemptId = ackAttemptId,
                        ackTotalParts = ackTotalParts,
                        ackSentIndices = "",
                        ackSendStatus = ackSendStatus
                    )
                )
            }

            if (!isManual && ackAttemptId != null) {
                smsSender.sendHandshakePacket(
                    conversationId = conv.id,
                    requestId = packet.requestId,
                    packetType = "ACK",
                    sendAttemptId = ackAttemptId,
                    payload = ackPayload,
                    targetPhone = conv.phoneNumber,
                    subscriptionId = subId,
                    isRekey = false
                )
            }
        }
    }

    private suspend fun handleIncomingAck(
        packet: HandshakePacket.Ack,
        comparableDigits: String
    ) {
        val conv = database.conversationDao().getConversationByComparableDigits(comparableDigits) ?: return
        if (conv.identityState == "KEY_CHANGED_ALERT" || conv.handshakeStatus == "KEY_CHANGED_ALERT") return

        val storedReq = database.handshakeDao().getByRequestIdAndConversation(packet.requestId, conv.id) ?: return
        if (storedReq.isIncoming) return

        val isS2 = conv.handshakeStatus == "READY" &&
            conv.activeRekeyRequestId == packet.requestId &&
            conv.activeRekeyStatus in listOf("PENDING_CONFIRM_SEND", "AWAITING_ACK")
        val isS1 = conv.handshakeStatus in listOf("PENDING_CONFIRM_SEND", "AWAITING_ACK") &&
            conv.currentRequestId == packet.requestId
        if (!isS1 && !isS2) return

        val confKeyB64 = (if (isS2) conv.pendingRekeyConfirmationKeyBase64 else conv.pendingConfirmationKeyBase64) ?: return
        val confKey = Base64.decode(confKeyB64, Base64.NO_WRAP)

        // Verify ACK MAC
        val peerIdB64 = conv.peerIdentityKeyBase64 ?: return
        val peerEphB64 = storedReq.peerEphemeralPublicKeyBase64 ?: return
        val ourEphB64 = storedReq.ourEphemeralPublicKeyBase64 ?: return
        val transcriptHash = handshakeManager.computeTranscriptHash(
            requestId = packet.requestId,
            initiatorIdentityKey = handshakeManager.getPublicIdentityKey(),
            initiatorEphemeralKey = Base64.decode(ourEphB64, Base64.NO_WRAP),
            responderIdentityKey = Base64.decode(peerIdB64, Base64.NO_WRAP),
            responderEphemeralKey = Base64.decode(peerEphB64, Base64.NO_WRAP)
        )
        if (!handshakeManager.verifyAck(packet, confKey, transcriptHash)) {
            return
        }

        val now = System.currentTimeMillis()
        if (isS2) {
            val s2PacketConvId = conv.pendingRekeySharedPacketConvId ?: return
            val s2InboundKeyB64 = conv.pendingRekeyInboundSessionKeyBase64 ?: return
            database.conversationDao().promoteInitiatorRekeyToReadyFromAckAtomic(
                handshakeDao = database.handshakeDao(),
                conversationId = conv.id,
                rekeyRequestId = packet.requestId,
                lastMsg = "✅ تم تحديث مفاتيح التشفير (S2) بنجاح",
                timestamp = now
            )
            drainEarlyEncryptedMessagesForSession(
                conversationId = conv.id,
                contactName = conv.contactName,
                sessionPacketConvId = s2PacketConvId,
                inboundKeyBase64 = s2InboundKeyB64,
                sessionRequestId = packet.requestId
            )
        } else {
            val s1PacketConvId = conv.sharedPacketConvId ?: return
            val s1InboundKeyB64 = conv.inboundSessionKeyBase64 ?: return
            database.conversationDao().markInitiatorReadyFromAck(
                handshakeDao = database.handshakeDao(),
                conversationId = conv.id,
                requestId = packet.requestId,
                lastMsg = "✅ تم تأسيس التشفير بنجاح",
                timestamp = now
            )
            drainEarlyEncryptedMessagesForSession(
                conversationId = conv.id,
                contactName = conv.contactName,
                sessionPacketConvId = s1PacketConvId,
                inboundKeyBase64 = s1InboundKeyB64,
                sessionRequestId = packet.requestId
            )
        }
    }

    private suspend fun handleIncomingReject(
        packet: HandshakePacket.Reject,
        comparableDigits: String
    ) {
        val conv = database.conversationDao().getConversationByComparableDigits(comparableDigits) ?: return
        if (conv.identityState == "KEY_CHANGED_ALERT" || conv.handshakeStatus == "KEY_CHANGED_ALERT") return
        if (conv.identityState != "PINNED_TOFU" || conv.peerIdentityKeyBase64.isNullOrBlank()) return

        val peerIdentityKey = Base64.decode(conv.peerIdentityKeyBase64, Base64.NO_WRAP)
        if (!handshakeManager.verifyReject(packet, peerIdentityKey)) return

        val now = System.currentTimeMillis()
        val isS2 = conv.handshakeStatus == "READY" &&
            conv.activeRekeyRequestId == packet.requestId &&
            conv.activeRekeyStatus == "WAITING"
        val isS1 = conv.handshakeStatus == "WAITING" && conv.currentRequestId == packet.requestId
        if (!isS1 && !isS2) return

        when (packet.reason) {
            HandshakePacket.RejectReason.NORMAL_REJECT -> {
                if (isS2) {
                    database.conversationDao().applyIncomingNormalRejectRekeyAtomic(
                        handshakeDao = database.handshakeDao(),
                        conversationId = conv.id,
                        rekeyRequestId = packet.requestId,
                        localReceiptTimeMs = now
                    )
                } else {
                    database.conversationDao().applyIncomingNormalRejectAtomic(
                        handshakeDao = database.handshakeDao(),
                        conversationId = conv.id,
                        requestId = packet.requestId,
                        localReceiptTimeMs = now
                    )
                }
            }
            HandshakePacket.RejectReason.TIEBREAK_LOSS -> {
                val winReqId = packet.winningRequestId ?: return
                val winTs = packet.winningInitTimestamp ?: return
                val winEk = packet.winningEphemeralPublicKey ?: return
                val winSig = packet.winningInitSignature ?: return
                val winningData = WinningInitAdoptionData(
                    requestId = winReqId,
                    phoneNumber = conv.phoneNumber,
                    peerIdentityKeyBase64 = conv.peerIdentityKeyBase64,
                    peerEphemeralPublicKeyBase64 = Base64.encodeToString(winEk, Base64.NO_WRAP),
                    peerInitTimestamp = winTs,
                    peerInitSignatureBase64 = Base64.encodeToString(winSig, Base64.NO_WRAP),
                    expiredAt = REQUEST_EXPIRY_PLACEHOLDER_MS
                )
                if (isS2) {
                    database.conversationDao().applyIncomingTieBreakRejectRekeyAtomic(
                        handshakeDao = database.handshakeDao(),
                        conversationId = conv.id,
                        losingRequestId = packet.requestId,
                        winningInit = winningData,
                        localReceiptTimeMs = now
                    )
                } else {
                    database.conversationDao().applyIncomingTieBreakRejectAtomic(
                        handshakeDao = database.handshakeDao(),
                        conversationId = conv.id,
                        losingRequestId = packet.requestId,
                        winningInit = winningData,
                        localReceiptTimeMs = now
                    )
                }
            }
        }
    }

    /**
     * Handles SentIntent reports for handshake packets (INIT, RESP, CONF, ACK, REJ) on both S1 and S2.
     */
    suspend fun onHandshakeSmsPartSent(
        conversationId: String,
        requestId: String,
        packetType: String,
        sendAttemptId: String,
        partIndex: Int,
        totalParts: Int,
        isSuccess: Boolean,
        isRekey: Boolean
    ) {
        val now = System.currentTimeMillis()
        when (packetType) {
            "ACK" -> {
                database.handshakeDao().recordAckSentPartAtomic(
                    requestId = requestId,
                    attemptId = sendAttemptId,
                    partIndex = partIndex,
                    totalParts = totalParts,
                    isSuccess = isSuccess
                )
            }
            "REJ" -> {
                database.handshakeDao().recordRejectSentPartAtomic(
                    requestId = requestId,
                    attemptId = sendAttemptId,
                    partIndex = partIndex,
                    totalParts = totalParts,
                    isSuccess = isSuccess
                )
            }
            else -> {
                if (isRekey) {
                    database.conversationDao().recordRekeyHandshakeSentPartAtomic(
                        handshakeDao = database.handshakeDao(),
                        conversationId = conversationId,
                        expectedType = packetType,
                        sendAttemptId = sendAttemptId,
                        partIndex = partIndex,
                        totalParts = totalParts,
                        isSuccess = isSuccess
                    )
                } else {
                    database.conversationDao().recordHandshakeSentPartAtomic(
                        handshakeDao = database.handshakeDao(),
                        conversationId = conversationId,
                        expectedType = packetType,
                        sendAttemptId = sendAttemptId,
                        partIndex = partIndex,
                        totalParts = totalParts,
                        isSuccess = isSuccess,
                        timestamp = now
                    )
                }
            }
        }
    }

    /**
     * Decrypts and persists complete early encrypted messages buffered in pending_message_chunks
     * after ACK verification transitions a session (S1 or S2) to READY.
     */
    suspend fun drainEarlyEncryptedMessagesForSession(
        conversationId: String,
        contactName: String,
        sessionPacketConvId: String,
        inboundKeyBase64: String,
        sessionRequestId: String
    ) {
        val allChunks = database.messageChunkDao().getChunksForLocalConversation(conversationId)
            .filter { it.conversationId == sessionPacketConvId }
        if (allChunks.isEmpty()) return

        val conv = database.conversationDao().getConversationById(conversationId)
        val primaryKey = conv?.phoneNumber?.let { YemenPhoneUtils.extractComparableKey(it) }.orEmpty()
        val inboundKey = Base64.decode(inboundKeyBase64, Base64.NO_WRAP)
        val byAttempt = allChunks.groupBy { Triple(it.messageId, it.attemptId, it.senderKey) }

        for ((key, chunks) in byAttempt) {
            val (messageId, attemptId, senderKey) = key
            if (senderKey.isBlank()) continue
            if (!MessageChunkDao.isAttemptCompleteAndValid(chunks)) continue

            val sorted = chunks.sortedBy { it.chunkIndex }
            val first = sorted.first()
            val actualSenderPhone = sorted.firstOrNull { !it.senderPhone.isNullOrBlank() }?.senderPhone
            val carrierName = actualSenderPhone?.let { YemenPhoneUtils.classifyYemeniCarrier(it) }
            val out = ByteArrayOutputStream()
            for (chunk in sorted) {
                out.write(urlB64Decoder.decode(chunk.chunkPayloadBase64))
            }
            val fullCiphertext = out.toByteArray()
            val nonce = urlB64Decoder.decode(first.nonceBase64)
            val aad = "$sessionPacketConvId:$messageId:${first.sequenceNumber}:1/${first.totalChunks}".toByteArray(Charsets.UTF_8)

            val decryptedBytes = try {
                AesGcmCipher.decrypt(inboundKey, nonce, fullCiphertext, aad)
            } catch (_: Exception) {
                continue
            }

            val plainText = String(decryptedBytes, Charsets.UTF_8)
            val now = System.currentTimeMillis()
            val messageEntity = MessageEntity(
                conversationId = conversationId,
                id = messageId,
                direction = "INCOMING",
                content = plainText,
                timestamp = now,
                status = MessageStatus.DECRYPTED.name,
                simSubscriptionId = null,
                totalParts = first.totalChunks,
                deliveredParts = first.totalChunks,
                nonceBase64 = Base64.encodeToString(nonce, Base64.NO_WRAP),
                chunkSequence = 1,
                attemptCount = 1,
                currentAttemptId = attemptId,
                ciphertextBase64 = null,
                sessionPacketConvId = sessionPacketConvId,
                handshakeRequestId = sessionRequestId,
                senderPhone = actualSenderPhone,
                peerPhone = null,
                carrierName = carrierName
            )

            val senderDigits = actualSenderPhone?.let { YemenPhoneUtils.extractComparableKey(it) }.orEmpty()
            val contactDisplayName = if (actualSenderPhone != null && senderDigits.isNotBlank() && senderDigits != primaryKey) {
                YemenPhoneUtils.lookupContactDisplayName(context, actualSenderPhone)
            } else {
                null
            }

            val inserted = database.withTransaction {
                val newlyInserted = database.messageDao().insertReassembledMessageAndClearAckIfNew(
                    handshakeDao = database.handshakeDao(),
                    conversationId = conversationId,
                    message = messageEntity,
                    conversationSnippet = plainText,
                    timestamp = now,
                    sessionRequestId = sessionRequestId
                )
                if (actualSenderPhone != null && senderDigits.isNotBlank() && senderDigits != primaryKey) {
                    database.conversationAlternatePhoneDao().upsertVerifiedAlternatePhone(
                        conversationId = conversationId,
                        phoneNumber = actualSenderPhone,
                        comparableDigits = senderDigits,
                        contactDisplayName = contactDisplayName,
                        verifiedAt = now
                    )
                }
                database.messageChunkDao().deleteChunksForAttemptBySender(
                    sessionPacketConvId,
                    messageId,
                    attemptId,
                    senderKey
                )
                newlyInserted
            }
            if (inserted) {
                notifyEncryptedMessage(conversationId, contactName, plainText)
            }
        }
    }

    private suspend fun resendHandshakePayloadIfAuto(
        conv: ConversationEntity,
        requestId: String,
        packetType: String,
        payload: String,
        isRekey: Boolean
    ) {
        // Handshake is strictly MANUAL; never auto-resend handshake payloads via SMS.
        return
        val subId = simCardManager.resolveEffectiveSimForConversation(conv.id)
        val attemptId = WaslSmsSender.generate16HexId()
        smsSender.sendHandshakePacket(
            conversationId = conv.id,
            requestId = requestId,
            packetType = packetType,
            sendAttemptId = attemptId,
            payload = payload,
            targetPhone = conv.phoneNumber,
            subscriptionId = subId,
            isRekey = isRekey
        )
    }

    private suspend fun triggerKeyChangedAlert(conversationId: String, contactName: String, now: Long) {
        runCatching {
            database.conversationDao().flagKeyChangedAlertAtomic(
                handshakeDao = database.handshakeDao(),
                conversationId = conversationId,
                lastMsg = "⚠️ تحذير أمني: تغيرت الهوية الرقمية للطرف الآخر! تم إيقاف المحادثة.",
                timestamp = now
            )
            NotificationHelper(context).showIncomingMessageNotification(
                conversationId = conversationId,
                senderName = contactName,
                decryptedContent = "تحذير: تغيرت الهوية الرقمية للطرف الآخر!",
                hideContent = true
            )
        }
    }

    private fun countSmsParts(payload: String, subscriptionId: Int?): Int {
        val smsManager = if (subscriptionId != null && subscriptionId != -1) {
            SmsManager.getSmsManagerForSubscriptionId(subscriptionId)
        } else {
            SmsManager.getDefault()
        }
        return smsManager.divideMessage(payload).size.coerceAtLeast(1)
    }

    private fun notifyHandshakeEvent(conversationId: String, title: String, message: String) {
        NotificationHelper(context).showIncomingMessageNotification(
            conversationId = conversationId,
            senderName = title,
            decryptedContent = message,
            hideContent = true
        )
    }

    private fun notifyEncryptedMessage(conversationId: String, senderName: String, plainText: String) {
        val hideContent = WaslPreferences(context).isHideNotificationContentEnabled()
        NotificationHelper(context).showIncomingMessageNotification(
            conversationId = conversationId,
            senderName = senderName,
            decryptedContent = plainText,
            hideContent = hideContent
        )
    }
}
