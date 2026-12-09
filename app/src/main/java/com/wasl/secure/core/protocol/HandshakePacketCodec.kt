package com.wasl.secure.core.protocol

import java.util.Base64

/**
 * Serializes and deserializes WASL Handshake protocol packets for SMS transmission.
 * Enforces the WASL1 protocol magic prefix, strict length bounds, and canonical Base64 tokens.
 */
object HandshakePacketCodec {

    const val MAGIC_PREFIX = "WASL1"
    const val MAX_HANDSHAKE_PACKET_CHARS = 512
    const val MAX_REQUEST_ID_LENGTH = 64

    private const val DELIMITER = ":"
    private const val TYPE_INIT = "INIT"
    private const val TYPE_RESP = "RESP"
    private const val TYPE_CONF = "CONF"
    private const val TYPE_ACK = "ACK"
    private const val TYPE_REJ = "REJ"

    private const val REASON_NORM = "NORM"
    private const val REASON_TIE = "TIE"

    private const val RAW_KEY_OR_MAC_BYTES = 32
    private const val RAW_SIGNATURE_BYTES = 64

    private val REQUEST_ID_REGEX = Regex("^[A-Za-z0-9_-]{1,64}$")
    private val B64_KEY_OR_MAC_REGEX = Regex("^[A-Za-z0-9_-]{43}$")
    private val B64_SIGNATURE_REGEX = Regex("^[A-Za-z0-9_-]{86}$")
    private val POSITIVE_TIMESTAMP_REGEX = Regex("^[1-9][0-9]{0,18}$")

    private val b64Encoder = Base64.getUrlEncoder().withoutPadding()
    private val b64Decoder = Base64.getUrlDecoder()

    fun isValidRequestId(requestId: String): Boolean = REQUEST_ID_REGEX.matches(requestId)

    /**
     * Checks if a raw SMS string is a WASL handshake protocol message.
     */
    fun isWaslHandshakeMessage(smsBody: String): Boolean {
        val trimmed = smsBody.trim()
        if (trimmed.length > MAX_HANDSHAKE_PACKET_CHARS || !trimmed.startsWith(MAGIC_PREFIX + DELIMITER)) {
            return false
        }
        val parts = trimmed.split(DELIMITER)
        return parts.size >= 4 && (parts[1] in setOf(TYPE_INIT, TYPE_RESP, TYPE_CONF, TYPE_ACK, TYPE_REJ))
    }

    /**
     * Serializes a HandshakePacket into an SMS-compatible string.
     */
    fun encode(packet: HandshakePacket): String {
        require(isValidRequestId(packet.requestId)) {
            "requestId must match ^[A-Za-z0-9_-]{1,$MAX_REQUEST_ID_LENGTH}$"
        }

        val encoded = when (packet) {
            is HandshakePacket.Init -> {
                require(packet.timestamp > 0L) { "INIT timestamp must be positive" }
                require(packet.identityPublicKey.size == RAW_KEY_OR_MAC_BYTES)
                require(packet.ephemeralPublicKey.size == RAW_KEY_OR_MAC_BYTES)
                require(packet.signature.size == RAW_SIGNATURE_BYTES)
                val ikB64 = b64Encoder.encodeToString(packet.identityPublicKey)
                val ekB64 = b64Encoder.encodeToString(packet.ephemeralPublicKey)
                val sigB64 = b64Encoder.encodeToString(packet.signature)
                "$MAGIC_PREFIX:$TYPE_INIT:${packet.requestId}:${packet.timestamp}:$ikB64:$ekB64:$sigB64"
            }
            is HandshakePacket.Response -> {
                require(packet.identityPublicKey.size == RAW_KEY_OR_MAC_BYTES)
                require(packet.ephemeralPublicKey.size == RAW_KEY_OR_MAC_BYTES)
                require(packet.signature.size == RAW_SIGNATURE_BYTES)
                val ikB64 = b64Encoder.encodeToString(packet.identityPublicKey)
                val ekB64 = b64Encoder.encodeToString(packet.ephemeralPublicKey)
                val sigB64 = b64Encoder.encodeToString(packet.signature)
                "$MAGIC_PREFIX:$TYPE_RESP:${packet.requestId}:$ikB64:$ekB64:$sigB64"
            }
            is HandshakePacket.Confirm -> {
                require(packet.confirmationMac.size == RAW_KEY_OR_MAC_BYTES)
                val macB64 = b64Encoder.encodeToString(packet.confirmationMac)
                "$MAGIC_PREFIX:$TYPE_CONF:${packet.requestId}:$macB64"
            }
            is HandshakePacket.Ack -> {
                require(packet.ackMac.size == RAW_KEY_OR_MAC_BYTES)
                val macB64 = b64Encoder.encodeToString(packet.ackMac)
                "$MAGIC_PREFIX:$TYPE_ACK:${packet.requestId}:$macB64"
            }
            is HandshakePacket.Reject -> {
                require(packet.timestamp > 0L) { "REJECT timestamp must be positive" }
                require(packet.identityPublicKey.size == RAW_KEY_OR_MAC_BYTES)
                require(packet.signature.size == RAW_SIGNATURE_BYTES)
                val ikB64 = b64Encoder.encodeToString(packet.identityPublicKey)
                val sigB64 = b64Encoder.encodeToString(packet.signature)
                when (packet.reason) {
                    HandshakePacket.RejectReason.NORMAL_REJECT -> {
                        require(
                            packet.winningRequestId == null &&
                                packet.winningInitTimestamp == null &&
                                packet.winningEphemeralPublicKey == null &&
                                packet.winningInitSignature == null
                        ) { "NORMAL_REJECT must not carry tie-break winning INIT proof fields" }
                        "$MAGIC_PREFIX:$TYPE_REJ:${packet.requestId}:${packet.timestamp}:$ikB64:$sigB64:$REASON_NORM"
                    }
                    HandshakePacket.RejectReason.TIEBREAK_LOSS -> {
                        val winReqId = requireNotNull(packet.winningRequestId) {
                            "TIEBREAK_LOSS requires winningRequestId"
                        }
                        require(isValidRequestId(winReqId) && winReqId != packet.requestId) {
                            "Invalid winningRequestId for TIEBREAK_LOSS"
                        }
                        val winInitTs = requireNotNull(packet.winningInitTimestamp) {
                            "TIEBREAK_LOSS requires winningInitTimestamp"
                        }
                        require(winInitTs > 0L) { "winningInitTimestamp must be positive" }
                        val winEk = requireNotNull(packet.winningEphemeralPublicKey) {
                            "TIEBREAK_LOSS requires winningEphemeralPublicKey"
                        }
                        val winSig = requireNotNull(packet.winningInitSignature) {
                            "TIEBREAK_LOSS requires winningInitSignature"
                        }
                        require(winEk.size == RAW_KEY_OR_MAC_BYTES)
                        require(winSig.size == RAW_SIGNATURE_BYTES)
                        val winEkB64 = b64Encoder.encodeToString(winEk)
                        val winSigB64 = b64Encoder.encodeToString(winSig)
                        "$MAGIC_PREFIX:$TYPE_REJ:${packet.requestId}:${packet.timestamp}:$ikB64:$sigB64:$REASON_TIE:$winReqId:$winInitTs:$winEkB64:$winSigB64"
                    }
                }
            }
        }
        require(encoded.length <= MAX_HANDSHAKE_PACKET_CHARS) {
            "Encoded handshake packet exceeds MAX_HANDSHAKE_PACKET_CHARS ($MAX_HANDSHAKE_PACKET_CHARS)"
        }
        return encoded
    }

    /**
     * Parses an incoming SMS text into a HandshakePacket.
     * Returns null if the SMS does not belong to WASL, exceeds limits, or is truncated/malformed.
     */
    fun decode(smsBody: String): HandshakePacket? {
        return try {
            val trimmed = smsBody.trim()
            if (trimmed.length > MAX_HANDSHAKE_PACKET_CHARS) return null

            val parts = trimmed.split(DELIMITER)
            if (parts.size < 4 || parts[0] != MAGIC_PREFIX) return null

            val type = parts[1]
            val requestId = parts[2]
            if (!isValidRequestId(requestId)) return null

            when (type) {
                TYPE_INIT -> {
                    if (parts.size != 7) return null
                    val timestamp = parsePositiveTimestamp(parts[3]) ?: return null
                    val identityKey = decodeKeyOrMac(parts[4]) ?: return null
                    val ephemeralKey = decodeKeyOrMac(parts[5]) ?: return null
                    val signature = decodeSignature(parts[6]) ?: return null
                    HandshakePacket.Init(requestId, identityKey, ephemeralKey, timestamp, signature)
                }
                TYPE_RESP -> {
                    if (parts.size != 6) return null
                    val identityKey = decodeKeyOrMac(parts[3]) ?: return null
                    val ephemeralKey = decodeKeyOrMac(parts[4]) ?: return null
                    val signature = decodeSignature(parts[5]) ?: return null
                    HandshakePacket.Response(requestId, identityKey, ephemeralKey, signature)
                }
                TYPE_CONF -> {
                    if (parts.size != 4) return null
                    val mac = decodeKeyOrMac(parts[3]) ?: return null
                    HandshakePacket.Confirm(requestId, mac)
                }
                TYPE_ACK -> {
                    if (parts.size != 4) return null
                    val ackMac = decodeKeyOrMac(parts[3]) ?: return null
                    HandshakePacket.Ack(requestId, ackMac)
                }
                TYPE_REJ -> decodeRejectParts(requestId, parts)
                else -> null
            }
        } catch (_: Exception) {
            null
        }
    }

    private fun decodeRejectParts(requestId: String, parts: List<String>): HandshakePacket.Reject? {
        if (parts.size < 7) return null
        val timestamp = parsePositiveTimestamp(parts[3]) ?: return null
        val identityKey = decodeKeyOrMac(parts[4]) ?: return null
        val signature = decodeSignature(parts[5]) ?: return null

        return when (parts[6]) {
            REASON_NORM -> {
                if (parts.size != 7) return null
                HandshakePacket.Reject(
                    requestId = requestId,
                    timestamp = timestamp,
                    identityPublicKey = identityKey,
                    signature = signature,
                    reason = HandshakePacket.RejectReason.NORMAL_REJECT
                )
            }
            REASON_TIE -> {
                if (parts.size != 11) return null
                val winningRequestId = parts[7]
                if (!isValidRequestId(winningRequestId) || winningRequestId == requestId) return null
                val winningInitTimestamp = parsePositiveTimestamp(parts[8]) ?: return null
                val winningEphemeralKey = decodeKeyOrMac(parts[9]) ?: return null
                val winningInitSignature = decodeSignature(parts[10]) ?: return null
                HandshakePacket.Reject(
                    requestId = requestId,
                    timestamp = timestamp,
                    identityPublicKey = identityKey,
                    signature = signature,
                    reason = HandshakePacket.RejectReason.TIEBREAK_LOSS,
                    winningRequestId = winningRequestId,
                    winningInitTimestamp = winningInitTimestamp,
                    winningEphemeralPublicKey = winningEphemeralKey,
                    winningInitSignature = winningInitSignature
                )
            }
            else -> null
        }
    }

    private fun parsePositiveTimestamp(raw: String): Long? {
        if (!POSITIVE_TIMESTAMP_REGEX.matches(raw)) return null
        return raw.toLongOrNull()?.takeIf { it > 0L }
    }

    private fun decodeKeyOrMac(rawToken: String): ByteArray? {
        return decodeCanonicalBase64(rawToken, B64_KEY_OR_MAC_REGEX, RAW_KEY_OR_MAC_BYTES)
    }

    private fun decodeSignature(rawToken: String): ByteArray? {
        return decodeCanonicalBase64(rawToken, B64_SIGNATURE_REGEX, RAW_SIGNATURE_BYTES)
    }

    private fun decodeCanonicalBase64(
        rawToken: String,
        tokenRegex: Regex,
        expectedByteLength: Int
    ): ByteArray? {
        if (!tokenRegex.matches(rawToken)) return null
        val decoded = b64Decoder.decode(rawToken)
        if (decoded.size != expectedByteLength) return null
        if (b64Encoder.encodeToString(decoded) != rawToken) return null
        return decoded
    }
}
