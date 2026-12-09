package com.wasl.secure.core.protocol

import com.wasl.secure.core.crypto.Curve25519Engine
import com.wasl.secure.core.crypto.DirectionalKeyDerivation
import com.wasl.secure.core.crypto.Hkdf
import com.wasl.secure.core.crypto.IdentityManager
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.GeneralSecurityException
import java.security.MessageDigest

/**
 * Orchestrates the cryptographic handshake lifecycle for both Initiator and Responder.
 * Enforces canonical signatures with domain separation, binds request IDs,
 * supports idempotent retries, and validates confirmation MACs.
 */
class HandshakeManager(
    private val identityManager: IdentityManager
) {
    // In-memory active handshake sessions (ephemeral state kept during handshake)
    private val keyCacheLock = Any()
    private val activeEphemeralKeys = mutableMapOf<String, Curve25519Engine.KeyPairBytes>()
    private val pendingPeerEphemeralKeys = mutableMapOf<String, ByteArray>()

    fun registerEphemeralKeyPair(requestId: String, keyPair: Curve25519Engine.KeyPairBytes) {
        synchronized(keyCacheLock) {
            activeEphemeralKeys[requestId] = keyPair
        }
    }

    fun getPublicIdentityKey(): ByteArray = identityManager.getPublicIdentityKey()

    fun getEphemeralKeyPair(requestId: String): Curve25519Engine.KeyPairBytes? {
        return synchronized(keyCacheLock) {
            activeEphemeralKeys[requestId]
        }
    }

    fun registerPendingPeerEphemeralKey(requestId: String, peerEphemeralKey: ByteArray) {
        synchronized(keyCacheLock) {
            val existing = pendingPeerEphemeralKeys[requestId]
            if (existing != null && !existing.contentEquals(peerEphemeralKey)) {
                throw SecurityException("تعارض في المفتاح المؤقت للطرف الآخر للطلب ($requestId)")
            }
            if (existing == null) {
                pendingPeerEphemeralKeys[requestId] = peerEphemeralKey.copyOf()
            }
        }
    }

    fun getPendingPeerEphemeralKey(requestId: String): ByteArray? {
        return synchronized(keyCacheLock) {
            pendingPeerEphemeralKeys[requestId]?.copyOf()
        }
    }

    fun clearEphemeralKeys(requestId: String) {
        synchronized(keyCacheLock) {
            activeEphemeralKeys.remove(requestId)
            pendingPeerEphemeralKeys.remove(requestId)
        }
    }

    data class InitResult(
        val packet: HandshakePacket.Init,
        val smsPayload: String
    )

    data class ResponseResult(
        val packet: HandshakePacket.Response,
        val smsPayload: String,
        val sessionKeys: DirectionalKeyDerivation.SessionKeys,
        val sharedPacketConvId: String = "",
        val transcriptHash: ByteArray = ByteArray(0)
    ) {
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (javaClass != other?.javaClass) return false
            other as ResponseResult
            if (packet != other.packet) return false
            if (smsPayload != other.smsPayload) return false
            if (sessionKeys != other.sessionKeys) return false
            if (sharedPacketConvId != other.sharedPacketConvId) return false
            if (!transcriptHash.contentEquals(other.transcriptHash)) return false
            return true
        }

        override fun hashCode(): Int {
            var result = packet.hashCode()
            result = 31 * result + smsPayload.hashCode()
            result = 31 * result + sessionKeys.hashCode()
            result = 31 * result + sharedPacketConvId.hashCode()
            result = 31 * result + transcriptHash.contentHashCode()
            return result
        }
    }

    data class ConfirmResult(
        val packet: HandshakePacket.Confirm,
        val smsPayload: String,
        val sessionKeys: DirectionalKeyDerivation.SessionKeys,
        val sharedPacketConvId: String = "",
        val transcriptHash: ByteArray = ByteArray(0)
    ) {
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (javaClass != other?.javaClass) return false
            other as ConfirmResult
            if (packet != other.packet) return false
            if (smsPayload != other.smsPayload) return false
            if (sessionKeys != other.sessionKeys) return false
            if (sharedPacketConvId != other.sharedPacketConvId) return false
            if (!transcriptHash.contentEquals(other.transcriptHash)) return false
            return true
        }

        override fun hashCode(): Int {
            var result = packet.hashCode()
            result = 31 * result + smsPayload.hashCode()
            result = 31 * result + sessionKeys.hashCode()
            result = 31 * result + sharedPacketConvId.hashCode()
            result = 31 * result + transcriptHash.contentHashCode()
            return result
        }
    }

    companion object {
        private const val DOMAIN_INIT = "WASL1:INIT:v1:"
        private const val DOMAIN_RESP = "WASL1:RESP:v1:"
        private const val DOMAIN_REJ_V2 = "WASL1:REJ:v2:"
        private const val DOMAIN_TRANSCRIPT = "WASL1:TRANSCRIPT:v1:"
        private const val DOMAIN_ACK_INPUT = "WASL1:ACK:v1:"

        /**
         * Compares two 32-byte Ed25519 public identity keys in unsigned byte-by-byte lexicographic order.
         * Callers must consistently pass (ourIdentityKey, peerIdentityKey).
         */
        @JvmStatic
        fun compareIdentityKeys(firstKey: ByteArray, secondKey: ByteArray): Int {
            require(firstKey.size == Curve25519Engine.KEY_SIZE) {
                "firstKey must be ${Curve25519Engine.KEY_SIZE} bytes"
            }
            require(secondKey.size == Curve25519Engine.KEY_SIZE) {
                "secondKey must be ${Curve25519Engine.KEY_SIZE} bytes"
            }
            for (i in 0 until Curve25519Engine.KEY_SIZE) {
                val a = firstKey[i].toInt() and 0xFF
                val b = secondKey[i].toInt() and 0xFF
                if (a != b) return a.compareTo(b)
            }
            return 0
        }
    }

    // ==========================================
    // Canonical Domain-Separated Signature Builders
    // ==========================================

    private fun buildInitSignData(
        requestId: String,
        ourIdentityKey: ByteArray,
        ephemeralPublicKey: ByteArray,
        timestamp: Long
    ): ByteArray {
        val domainBytes = DOMAIN_INIT.toByteArray(Charsets.UTF_8)
        val reqBytes = requestId.toByteArray(Charsets.UTF_8)
        require(reqBytes.size in 1..0xFFFF) { "requestId UTF-8 length must be in 1..65535" }
        require(ourIdentityKey.size == Curve25519Engine.KEY_SIZE)
        require(ephemeralPublicKey.size == Curve25519Engine.KEY_SIZE)
        return ByteBuffer.allocate(domainBytes.size + 2 + reqBytes.size + 32 + 32 + 8)
            .order(ByteOrder.BIG_ENDIAN)
            .put(domainBytes)
            .putShort(reqBytes.size.toShort())
            .put(reqBytes)
            .put(ourIdentityKey)
            .put(ephemeralPublicKey)
            .putLong(timestamp)
            .array()
    }

    private fun buildResponseSignData(
        requestId: String,
        responderIdentityKey: ByteArray,
        responderEphemeralKey: ByteArray,
        initiatorIdentityKey: ByteArray,
        initiatorEphemeralKey: ByteArray
    ): ByteArray {
        val domainBytes = DOMAIN_RESP.toByteArray(Charsets.UTF_8)
        val reqBytes = requestId.toByteArray(Charsets.UTF_8)
        require(reqBytes.size in 1..0xFFFF) { "requestId UTF-8 length must be in 1..65535" }
        require(responderIdentityKey.size == Curve25519Engine.KEY_SIZE)
        require(responderEphemeralKey.size == Curve25519Engine.KEY_SIZE)
        require(initiatorIdentityKey.size == Curve25519Engine.KEY_SIZE)
        require(initiatorEphemeralKey.size == Curve25519Engine.KEY_SIZE)
        return ByteBuffer.allocate(domainBytes.size + 2 + reqBytes.size + 32 + 32 + 32 + 32)
            .order(ByteOrder.BIG_ENDIAN)
            .put(domainBytes)
            .putShort(reqBytes.size.toShort())
            .put(reqBytes)
            .put(responderIdentityKey)
            .put(responderEphemeralKey)
            .put(initiatorIdentityKey)
            .put(initiatorEphemeralKey)
            .array()
    }

    fun buildTranscriptData(
        requestId: String,
        initiatorIdentityKey: ByteArray,
        initiatorEphemeralKey: ByteArray,
        responderIdentityKey: ByteArray,
        responderEphemeralKey: ByteArray
    ): ByteArray {
        val domainBytes = DOMAIN_TRANSCRIPT.toByteArray(Charsets.UTF_8)
        val reqBytes = requestId.toByteArray(Charsets.UTF_8)
        require(reqBytes.size in 1..0xFFFF) { "requestId UTF-8 length must be in 1..65535" }
        require(initiatorIdentityKey.size == Curve25519Engine.KEY_SIZE)
        require(initiatorEphemeralKey.size == Curve25519Engine.KEY_SIZE)
        require(responderIdentityKey.size == Curve25519Engine.KEY_SIZE)
        require(responderEphemeralKey.size == Curve25519Engine.KEY_SIZE)
        return ByteBuffer.allocate(domainBytes.size + 2 + reqBytes.size + 32 * 4)
            .order(ByteOrder.BIG_ENDIAN)
            .put(domainBytes)
            .putShort(reqBytes.size.toShort())
            .put(reqBytes)
            .put(initiatorIdentityKey)
            .put(initiatorEphemeralKey)
            .put(responderIdentityKey)
            .put(responderEphemeralKey)
            .array()
    }

    fun computeTranscriptHash(
        requestId: String,
        initiatorIdentityKey: ByteArray,
        initiatorEphemeralKey: ByteArray,
        responderIdentityKey: ByteArray,
        responderEphemeralKey: ByteArray
    ): ByteArray {
        val transcriptData = buildTranscriptData(
            requestId = requestId,
            initiatorIdentityKey = initiatorIdentityKey,
            initiatorEphemeralKey = initiatorEphemeralKey,
            responderIdentityKey = responderIdentityKey,
            responderEphemeralKey = responderEphemeralKey
        )
        return MessageDigest.getInstance("SHA-256").digest(transcriptData)
    }

    fun buildAckInput(
        requestId: String,
        transcriptHash: ByteArray,
        confirmMac: ByteArray
    ): ByteArray {
        val domainBytes = DOMAIN_ACK_INPUT.toByteArray(Charsets.UTF_8)
        val reqBytes = requestId.toByteArray(Charsets.UTF_8)
        require(reqBytes.size in 1..0xFFFF) { "requestId UTF-8 length must be in 1..65535" }
        require(transcriptHash.size == 32) { "transcriptHash must be 32 bytes" }
        require(confirmMac.size == 32) { "confirmMac must be 32 raw bytes" }
        return ByteBuffer.allocate(domainBytes.size + 2 + reqBytes.size + 32 + 32)
            .order(ByteOrder.BIG_ENDIAN)
            .put(domainBytes)
            .putShort(reqBytes.size.toShort())
            .put(reqBytes)
            .put(transcriptHash)
            .put(confirmMac)
            .array()
    }

    private fun buildRejectSignData(
        requestId: String,
        rejectorIdentityKey: ByteArray,
        timestamp: Long,
        reason: HandshakePacket.RejectReason,
        winningRequestId: String? = null,
        winningInitTimestamp: Long? = null,
        winningEphemeralPublicKey: ByteArray? = null,
        winningInitSignature: ByteArray? = null
    ): ByteArray {
        val domainBytes = DOMAIN_REJ_V2.toByteArray(Charsets.UTF_8)
        val reqBytes = requestId.toByteArray(Charsets.UTF_8)
        require(reqBytes.size in 1..0xFFFF) { "requestId UTF-8 length must be in 1..65535" }
        require(rejectorIdentityKey.size == Curve25519Engine.KEY_SIZE)
        val reasonBytes = reason.wireCode.toByteArray(Charsets.UTF_8)

        return when (reason) {
            HandshakePacket.RejectReason.NORMAL_REJECT -> {
                ByteBuffer.allocate(domainBytes.size + 2 + reqBytes.size + 32 + 8 + 2 + reasonBytes.size + 2)
                    .order(ByteOrder.BIG_ENDIAN)
                    .put(domainBytes)
                    .putShort(reqBytes.size.toShort())
                    .put(reqBytes)
                    .put(rejectorIdentityKey)
                    .putLong(timestamp)
                    .putShort(reasonBytes.size.toShort())
                    .put(reasonBytes)
                    .putShort(0.toShort())
                    .array()
            }
            HandshakePacket.RejectReason.TIEBREAK_LOSS -> {
                val winReq = requireNotNull(winningRequestId) { "winningRequestId required for TIEBREAK_LOSS" }
                val winReqBytes = winReq.toByteArray(Charsets.UTF_8)
                val winTs = requireNotNull(winningInitTimestamp) { "winningInitTimestamp required for TIEBREAK_LOSS" }
                val winEk = requireNotNull(winningEphemeralPublicKey) { "winningEphemeralPublicKey required for TIEBREAK_LOSS" }
                val winSig = requireNotNull(winningInitSignature) { "winningInitSignature required for TIEBREAK_LOSS" }
                require(winReqBytes.size in 1..0xFFFF)
                require(winEk.size == Curve25519Engine.KEY_SIZE)
                require(winSig.size == 64)
                ByteBuffer.allocate(
                    domainBytes.size + 2 + reqBytes.size + 32 + 8 + 2 + reasonBytes.size +
                        2 + winReqBytes.size + 8 + 32 + 64
                )
                    .order(ByteOrder.BIG_ENDIAN)
                    .put(domainBytes)
                    .putShort(reqBytes.size.toShort())
                    .put(reqBytes)
                    .put(rejectorIdentityKey)
                    .putLong(timestamp)
                    .putShort(reasonBytes.size.toShort())
                    .put(reasonBytes)
                    .putShort(winReqBytes.size.toShort())
                    .put(winReqBytes)
                    .putLong(winTs)
                    .put(winEk)
                    .put(winSig)
                    .array()
            }
        }
    }

    // ==========================================
    // 1. Initiator: Create INIT Request (Supports Retry)
    // ==========================================

    fun createInitRequest(
        existingRequestId: String? = null,
        rejectedAt: Long? = null,
        persistedEphemeralKeyPair: Curve25519Engine.KeyPairBytes? = null,
        fixedTimestamp: Long? = null
    ): InitResult {
        // Enforce 3-minute post-rejection cooldown
        val remainingCooldown = HandshakeStateMachine.checkRejectionCooldown(rejectedAt)
        if (remainingCooldown > 0) {
            throw IllegalStateException("لا يمكن إرسال طلب جديد قبل انقضاء المهلة ($remainingCooldown ثانية)")
        }

        // Reuse existing requestId and ephemeral key if resending a pending request
        val requestId = existingRequestId ?: HandshakeStateMachine.generateNewRequestId()
        val timestamp = fixedTimestamp ?: System.currentTimeMillis()
        require(timestamp > 0L) { "INIT timestamp must be positive" }

        val ephemeralKeyPair = if (persistedEphemeralKeyPair != null) {
            activeEphemeralKeys[requestId] = persistedEphemeralKeyPair
            persistedEphemeralKeyPair
        } else if (existingRequestId != null && activeEphemeralKeys.containsKey(existingRequestId)) {
            activeEphemeralKeys[existingRequestId]!!
        } else if (existingRequestId != null) {
            // Strictly prohibit generating a new key pair for an existing requestId!
            throw IllegalStateException("لا يمكن إنشاء مفتاح جديد لمعرف طلب سابق ($existingRequestId) دون مفتاحه الأصلي")
        } else {
            val generated = Curve25519Engine.generateX25519KeyPair()
            activeEphemeralKeys[requestId] = generated
            generated
        }

        val ourIdentityKey = identityManager.getPublicIdentityKey()
        val signData = buildInitSignData(requestId, ourIdentityKey, ephemeralKeyPair.publicKey, timestamp)
        val signature = identityManager.sign(signData)

        val packet = HandshakePacket.Init(
            requestId = requestId,
            identityPublicKey = ourIdentityKey,
            ephemeralPublicKey = ephemeralKeyPair.publicKey,
            timestamp = timestamp,
            signature = signature
        )

        return InitResult(packet, HandshakePacketCodec.encode(packet))
    }

    // ==========================================
    // 2. Responder: Process Incoming INIT Request
    // ==========================================

    /**
     * Pure cryptographic verification of an INIT packet without mutating caches, DB, or state machine.
     */
    fun verifyInitSignaturePure(packet: HandshakePacket.Init): Boolean {
        if (packet.timestamp <= 0L ||
            packet.identityPublicKey.size != Curve25519Engine.KEY_SIZE ||
            packet.ephemeralPublicKey.size != Curve25519Engine.KEY_SIZE ||
            packet.signature.size != 64 ||
            !HandshakePacketCodec.isValidRequestId(packet.requestId)
        ) {
            return false
        }
        val signData = buildInitSignData(
            requestId = packet.requestId,
            ourIdentityKey = packet.identityPublicKey,
            ephemeralPublicKey = packet.ephemeralPublicKey,
            timestamp = packet.timestamp
        )
        return identityManager.verifyPeerSignature(
            peerPublicKey = packet.identityPublicKey,
            data = signData,
            signature = packet.signature
        )
    }

    fun verifyIncomingInit(
        packet: HandshakePacket.Init,
        expectedPeerEphemeralKey: ByteArray? = null
    ): Boolean {
        if (expectedPeerEphemeralKey != null && !expectedPeerEphemeralKey.contentEquals(packet.ephemeralPublicKey)) {
            return false
        }

        synchronized(keyCacheLock) {
            val existingCached = pendingPeerEphemeralKeys[packet.requestId]
            if (existingCached != null && !existingCached.contentEquals(packet.ephemeralPublicKey)) {
                return false
            }
        }

        if (!verifyInitSignaturePure(packet)) return false

        synchronized(keyCacheLock) {
            if (expectedPeerEphemeralKey != null && !expectedPeerEphemeralKey.contentEquals(packet.ephemeralPublicKey)) {
                return false
            }
            val existingCached = pendingPeerEphemeralKeys[packet.requestId]
            if (existingCached != null && !existingCached.contentEquals(packet.ephemeralPublicKey)) {
                return false
            }
            if (existingCached == null) {
                pendingPeerEphemeralKeys[packet.requestId] = packet.ephemeralPublicKey.copyOf()
            }
        }

        return true
    }

    // ==========================================
    // 3. Responder: Approve and Create RESPONSE
    // ==========================================

    fun acceptInitRequest(
        requestId: String,
        peerIdentityKey: ByteArray,
        persistedPeerEphemeralKey: ByteArray? = null,
        persistedOurEphemeralKeyPair: Curve25519Engine.KeyPairBytes? = null,
        incomingPeerEphemeralKey: ByteArray? = null
    ): ResponseResult {
        val cachedPeerEphemeral = synchronized(keyCacheLock) {
            pendingPeerEphemeralKeys[requestId]?.copyOf()
        }

        val peerEphemeralKey = persistedPeerEphemeralKey
            ?: cachedPeerEphemeral
            ?: throw IllegalStateException("طلب التأسيس غير موجود أو منتهي الصلاحية")

        if (cachedPeerEphemeral != null && !cachedPeerEphemeral.contentEquals(peerEphemeralKey)) {
            throw SecurityException("تعارض المفتاح المؤقت للطرف الآخر مع المفتاح المحفوظ بالذاكرة للطلب ($requestId)")
        }
        if (incomingPeerEphemeralKey != null && !incomingPeerEphemeralKey.contentEquals(peerEphemeralKey)) {
            throw SecurityException("تعارض المفتاح المؤقت الوارد مع المفتاح المحفوظ للطلب ($requestId)")
        }

        synchronized(keyCacheLock) {
            val currentCached = pendingPeerEphemeralKeys[requestId]
            if (currentCached != null && !currentCached.contentEquals(peerEphemeralKey)) {
                throw SecurityException("تعارض المفتاح المؤقت للطرف الآخر مع المفتاح المحفوظ للطلب ($requestId)")
            }
            if (currentCached == null) {
                pendingPeerEphemeralKeys[requestId] = peerEphemeralKey.copyOf()
            }
        }

        // Retrieve existing or generate Responder's ephemeral X25519 key pair
        val ourEphemeral = synchronized(keyCacheLock) {
            val resolved = persistedOurEphemeralKeyPair
                ?: activeEphemeralKeys[requestId]
                ?: run {
                    val generated = Curve25519Engine.generateX25519KeyPair()
                    activeEphemeralKeys[requestId] = generated
                    generated
                }
            activeEphemeralKeys[requestId] = resolved
            resolved
        }

        val ourIdentityKey = identityManager.getPublicIdentityKey()

        val signData = buildResponseSignData(
            requestId = requestId,
            responderIdentityKey = ourIdentityKey,
            responderEphemeralKey = ourEphemeral.publicKey,
            initiatorIdentityKey = peerIdentityKey,
            initiatorEphemeralKey = peerEphemeralKey
        )

        val signature = identityManager.sign(signData)

        // Compute shared secret, directional keys, transcript hash, and deterministic sharedPacketConvId
        val sharedSecret = Curve25519Engine.computeSharedSecret(ourEphemeral.privateKey, peerEphemeralKey)
        val sessionKeys = DirectionalKeyDerivation.deriveForResponder(sharedSecret)
        val transcriptHash = computeTranscriptHash(
            requestId = requestId,
            initiatorIdentityKey = peerIdentityKey,
            initiatorEphemeralKey = peerEphemeralKey,
            responderIdentityKey = ourIdentityKey,
            responderEphemeralKey = ourEphemeral.publicKey
        )
        val sharedPacketConvId = DirectionalKeyDerivation.deriveSharedPacketConvId(sharedSecret, transcriptHash)

        val packet = HandshakePacket.Response(
            requestId = requestId,
            identityPublicKey = ourIdentityKey,
            ephemeralPublicKey = ourEphemeral.publicKey,
            signature = signature
        )

        return ResponseResult(
            packet = packet,
            smsPayload = HandshakePacketCodec.encode(packet),
            sessionKeys = sessionKeys,
            sharedPacketConvId = sharedPacketConvId,
            transcriptHash = transcriptHash
        )
    }

    // ==========================================
    // 4. Initiator: Process RESPONSE & Create CONFIRM
    // ==========================================

    fun processResponse(
        packet: HandshakePacket.Response,
        persistedOurEphemeralKeyPair: Curve25519Engine.KeyPairBytes? = null
    ): ConfirmResult {
        val ourEphemeral = activeEphemeralKeys[packet.requestId]
            ?: persistedOurEphemeralKeyPair
            ?: throw IllegalStateException("لم يتم العثور على طلب معلق مطابق لهذا المعرّف (${packet.requestId})")

        val ourIdentityKey = identityManager.getPublicIdentityKey()

        // Verify responder's canonical signature on (Domain || reqId || IK_B || EK_B || IK_A || EK_A)
        val signData = buildResponseSignData(
            requestId = packet.requestId,
            responderIdentityKey = packet.identityPublicKey,
            responderEphemeralKey = packet.ephemeralPublicKey,
            initiatorIdentityKey = ourIdentityKey,
            initiatorEphemeralKey = ourEphemeral.publicKey
        )

        val isSigValid = identityManager.verifyPeerSignature(
            peerPublicKey = packet.identityPublicKey,
            data = signData,
            signature = packet.signature
        )

        if (!isSigValid) {
            throw GeneralSecurityException("فشل التحقق من التوقيع الرقمي للمستلم! احتمال وجود تلاعب")
        }

        // Compute identical shared secret, directional keys, transcript hash, and sharedPacketConvId
        val sharedSecret = Curve25519Engine.computeSharedSecret(ourEphemeral.privateKey, packet.ephemeralPublicKey)
        val sessionKeys = DirectionalKeyDerivation.deriveForInitiator(sharedSecret)
        val transcriptHash = computeTranscriptHash(
            requestId = packet.requestId,
            initiatorIdentityKey = ourIdentityKey,
            initiatorEphemeralKey = ourEphemeral.publicKey,
            responderIdentityKey = packet.identityPublicKey,
            responderEphemeralKey = packet.ephemeralPublicKey
        )
        val sharedPacketConvId = DirectionalKeyDerivation.deriveSharedPacketConvId(sharedSecret, transcriptHash)

        // Compute confirmation MAC
        val confirmMac = computeConfirmMac(packet.requestId, sessionKeys.confirmationKey)
        val confirmPacket = HandshakePacket.Confirm(packet.requestId, confirmMac)

        // Clean up temporary ephemeral key
        activeEphemeralKeys.remove(packet.requestId)

        return ConfirmResult(
            packet = confirmPacket,
            smsPayload = HandshakePacketCodec.encode(confirmPacket),
            sessionKeys = sessionKeys,
            sharedPacketConvId = sharedPacketConvId,
            transcriptHash = transcriptHash
        )
    }

    fun computeConfirmMac(requestId: String, confirmationKey: ByteArray): ByteArray {
        val confirmData = (requestId + ":CONFIRM").toByteArray(Charsets.UTF_8)
        return Hkdf.extract(confirmationKey, confirmData)
    }

    /**
     * Recreates a CONFIRM packet for resending when initial transmission failed.
     */
    fun createConfirmPacket(requestId: String, confirmationKey: ByteArray): Pair<HandshakePacket.Confirm, String> {
        val confirmMac = computeConfirmMac(requestId, confirmationKey)
        val packet = HandshakePacket.Confirm(requestId, confirmMac)
        return Pair(packet, HandshakePacketCodec.encode(packet))
    }

    // ==========================================
    // 5. Responder & Initiator: CONFIRM & ACK
    // ==========================================

    fun verifyConfirm(packet: HandshakePacket.Confirm, confirmationKey: ByteArray): Boolean {
        if (packet.confirmationMac.size != 32 || confirmationKey.size != 32) {
            return false
        }
        val expectedMac = computeConfirmMac(packet.requestId, confirmationKey)
        val isValid = MessageDigest.isEqual(packet.confirmationMac, expectedMac)
        if (isValid) {
            activeEphemeralKeys.remove(packet.requestId)
            pendingPeerEphemeralKeys.remove(packet.requestId)
        }
        return isValid
    }

    fun createAckPacket(
        requestId: String,
        confirmationKey: ByteArray,
        transcriptHash: ByteArray,
        confirmMac: ByteArray
    ): Pair<HandshakePacket.Ack, String> {
        val kAck = DirectionalKeyDerivation.deriveAckKey(confirmationKey)
        val ackInput = buildAckInput(requestId, transcriptHash, confirmMac)
        val ackMac = Hkdf.hmacSha256(kAck, ackInput)
        val packet = HandshakePacket.Ack(requestId = requestId, ackMac = ackMac)
        return Pair(packet, HandshakePacketCodec.encode(packet))
    }

    fun verifyAck(
        packet: HandshakePacket.Ack,
        confirmationKey: ByteArray,
        transcriptHash: ByteArray,
        expectedConfirmMac: ByteArray? = null
    ): Boolean {
        if (packet.ackMac.size != 32 ||
            confirmationKey.size != 32 ||
            transcriptHash.size != 32 ||
            !HandshakePacketCodec.isValidRequestId(packet.requestId)
        ) {
            return false
        }
        val confirmMac = expectedConfirmMac ?: computeConfirmMac(packet.requestId, confirmationKey)
        if (confirmMac.size != 32) return false
        val kAck = DirectionalKeyDerivation.deriveAckKey(confirmationKey)
        val ackInput = buildAckInput(packet.requestId, transcriptHash, confirmMac)
        val expectedAckMac = Hkdf.hmacSha256(kAck, ackInput)
        return MessageDigest.isEqual(packet.ackMac, expectedAckMac)
    }

    fun verifyPersistedAckPayload(
        persistedAckPayload: String,
        expectedRequestId: String,
        confirmationKey: ByteArray,
        transcriptHash: ByteArray
    ): HandshakePacket.Ack? {
        val decoded = HandshakePacketCodec.decode(persistedAckPayload) as? HandshakePacket.Ack ?: return null
        if (decoded.requestId != expectedRequestId) return null
        return if (verifyAck(decoded, confirmationKey, transcriptHash)) decoded else null
    }

    // ==========================================
    // 6. Signed REJECT Creation (NORMAL_REJECT & TIEBREAK_LOSS)
    // ==========================================

    fun createRejectPacket(
        requestId: String,
        fixedTimestamp: Long? = null
    ): Pair<HandshakePacket.Reject, String> {
        activeEphemeralKeys.remove(requestId)
        pendingPeerEphemeralKeys.remove(requestId)

        val timestamp = fixedTimestamp ?: System.currentTimeMillis()
        require(timestamp > 0L) { "REJECT timestamp must be positive" }

        val ourIdentityKey = identityManager.getPublicIdentityKey()
        val signData = buildRejectSignData(
            requestId = requestId,
            rejectorIdentityKey = ourIdentityKey,
            timestamp = timestamp,
            reason = HandshakePacket.RejectReason.NORMAL_REJECT
        )
        val signature = identityManager.sign(signData)

        val packet = HandshakePacket.Reject(
            requestId = requestId,
            timestamp = timestamp,
            identityPublicKey = ourIdentityKey,
            signature = signature,
            reason = HandshakePacket.RejectReason.NORMAL_REJECT
        )
        return Pair(packet, HandshakePacketCodec.encode(packet))
    }

    fun createTieBreakRejectPacket(
        losingRequestId: String,
        winningInit: HandshakePacket.Init,
        fixedTimestamp: Long? = null
    ): Pair<HandshakePacket.Reject, String> {
        val ourIdentityKey = identityManager.getPublicIdentityKey()
        require(winningInit.requestId != losingRequestId) {
            "winningInit requestId must differ from losingRequestId"
        }
        require(winningInit.identityPublicKey.contentEquals(ourIdentityKey)) {
            "winningInit must belong to our local identity key"
        }
        require(verifyInitSignaturePure(winningInit)) {
            "winningInit signature verification failed before creating TIEBREAK_REJ"
        }

        activeEphemeralKeys.remove(losingRequestId)
        pendingPeerEphemeralKeys.remove(losingRequestId)

        val timestamp = fixedTimestamp ?: System.currentTimeMillis()
        require(timestamp > 0L) { "TIEBREAK_REJ timestamp must be positive" }

        val signData = buildRejectSignData(
            requestId = losingRequestId,
            rejectorIdentityKey = ourIdentityKey,
            timestamp = timestamp,
            reason = HandshakePacket.RejectReason.TIEBREAK_LOSS,
            winningRequestId = winningInit.requestId,
            winningInitTimestamp = winningInit.timestamp,
            winningEphemeralPublicKey = winningInit.ephemeralPublicKey,
            winningInitSignature = winningInit.signature
        )
        val signature = identityManager.sign(signData)

        val packet = HandshakePacket.Reject(
            requestId = losingRequestId,
            timestamp = timestamp,
            identityPublicKey = ourIdentityKey,
            signature = signature,
            reason = HandshakePacket.RejectReason.TIEBREAK_LOSS,
            winningRequestId = winningInit.requestId,
            winningInitTimestamp = winningInit.timestamp,
            winningEphemeralPublicKey = winningInit.ephemeralPublicKey.copyOf(),
            winningInitSignature = winningInit.signature.copyOf()
        )
        return Pair(packet, HandshakePacketCodec.encode(packet))
    }

    // ==========================================
    // 7. Pure Cryptographic REJECT Verifiers (No DB or State Machine Mutations)
    // ==========================================

    private fun hasValidCommonRejectHeader(
        packet: HandshakePacket.Reject,
        expectedPeerIdentityKey: ByteArray
    ): Boolean {
        return expectedPeerIdentityKey.size == Curve25519Engine.KEY_SIZE &&
            packet.identityPublicKey.size == Curve25519Engine.KEY_SIZE &&
            packet.identityPublicKey.contentEquals(expectedPeerIdentityKey) &&
            packet.signature.size == 64 &&
            packet.timestamp > 0L &&
            HandshakePacketCodec.isValidRequestId(packet.requestId)
    }

    fun verifyNormalReject(packet: HandshakePacket.Reject, expectedPeerIdentityKey: ByteArray): Boolean {
        if (packet.reason != HandshakePacket.RejectReason.NORMAL_REJECT) return false
        if (packet.winningRequestId != null ||
            packet.winningInitTimestamp != null ||
            packet.winningEphemeralPublicKey != null ||
            packet.winningInitSignature != null
        ) {
            return false
        }
        if (!hasValidCommonRejectHeader(packet, expectedPeerIdentityKey)) return false

        val signData = buildRejectSignData(
            requestId = packet.requestId,
            rejectorIdentityKey = expectedPeerIdentityKey,
            timestamp = packet.timestamp,
            reason = HandshakePacket.RejectReason.NORMAL_REJECT
        )
        return identityManager.verifyPeerSignature(
            peerPublicKey = expectedPeerIdentityKey,
            data = signData,
            signature = packet.signature
        )
    }

    fun verifyTieBreakRejectWithEmbeddedInit(
        packet: HandshakePacket.Reject,
        expectedPeerIdentityKey: ByteArray
    ): Boolean {
        if (packet.reason != HandshakePacket.RejectReason.TIEBREAK_LOSS) return false
        val winReqId = packet.winningRequestId ?: return false
        val winInitTs = packet.winningInitTimestamp ?: return false
        val winEk = packet.winningEphemeralPublicKey ?: return false
        val winSig = packet.winningInitSignature ?: return false

        if (!hasValidCommonRejectHeader(packet, expectedPeerIdentityKey) ||
            !HandshakePacketCodec.isValidRequestId(winReqId) ||
            winReqId == packet.requestId
        ) {
            return false
        }

        // Mathematical tie-breaker proof: sender's identity key must strictly outrank ours
        val ourIdentityKey = identityManager.getPublicIdentityKey()
        if (compareIdentityKeys(ourIdentityKey, expectedPeerIdentityKey) >= 0) {
            return false
        }

        // Verify REJ v2 signature binding the tie-break reason and full winning INIT proof
        val signData = buildRejectSignData(
            requestId = packet.requestId,
            rejectorIdentityKey = expectedPeerIdentityKey,
            timestamp = packet.timestamp,
            reason = HandshakePacket.RejectReason.TIEBREAK_LOSS,
            winningRequestId = winReqId,
            winningInitTimestamp = winInitTs,
            winningEphemeralPublicKey = winEk,
            winningInitSignature = winSig
        )
        val isRejectSigValid = identityManager.verifyPeerSignature(
            peerPublicKey = expectedPeerIdentityKey,
            data = signData,
            signature = packet.signature
        )
        if (!isRejectSigValid) return false

        // Independent cryptographic verification of the embedded winning INIT
        val embeddedInit = HandshakePacket.Init(
            requestId = winReqId,
            identityPublicKey = expectedPeerIdentityKey,
            ephemeralPublicKey = winEk,
            timestamp = winInitTs,
            signature = winSig
        )
        return verifyInitSignaturePure(embeddedInit)
    }

    fun verifyReject(packet: HandshakePacket.Reject, expectedPeerIdentityKey: ByteArray): Boolean {
        return when (packet.reason) {
            HandshakePacket.RejectReason.NORMAL_REJECT ->
                verifyNormalReject(packet, expectedPeerIdentityKey)
            HandshakePacket.RejectReason.TIEBREAK_LOSS ->
                verifyTieBreakRejectWithEmbeddedInit(packet, expectedPeerIdentityKey)
        }
    }
}
