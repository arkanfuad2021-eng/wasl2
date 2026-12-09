package com.wasl.secure.core.protocol

sealed class HandshakePacket {
    abstract val requestId: String

    enum class RejectReason(val wireCode: String) {
        NORMAL_REJECT("NORM"),
        TIEBREAK_LOSS("TIE")
    }

    data class Init(
        override val requestId: String,
        val identityPublicKey: ByteArray,
        val ephemeralPublicKey: ByteArray,
        val timestamp: Long,
        val signature: ByteArray
    ) : HandshakePacket() {
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (javaClass != other?.javaClass) return false
            other as Init
            if (requestId != other.requestId) return false
            if (!identityPublicKey.contentEquals(other.identityPublicKey)) return false
            if (!ephemeralPublicKey.contentEquals(other.ephemeralPublicKey)) return false
            if (timestamp != other.timestamp) return false
            if (!signature.contentEquals(other.signature)) return false
            return true
        }

        override fun hashCode(): Int {
            var result = requestId.hashCode()
            result = 31 * result + identityPublicKey.contentHashCode()
            result = 31 * result + ephemeralPublicKey.contentHashCode()
            result = 31 * result + timestamp.hashCode()
            result = 31 * result + signature.contentHashCode()
            return result
        }
    }

    data class Response(
        override val requestId: String,
        val identityPublicKey: ByteArray,
        val ephemeralPublicKey: ByteArray,
        val signature: ByteArray
    ) : HandshakePacket() {
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (javaClass != other?.javaClass) return false
            other as Response
            if (requestId != other.requestId) return false
            if (!identityPublicKey.contentEquals(other.identityPublicKey)) return false
            if (!ephemeralPublicKey.contentEquals(other.ephemeralPublicKey)) return false
            if (!signature.contentEquals(other.signature)) return false
            return true
        }

        override fun hashCode(): Int {
            var result = requestId.hashCode()
            result = 31 * result + identityPublicKey.contentHashCode()
            result = 31 * result + ephemeralPublicKey.contentHashCode()
            result = 31 * result + signature.contentHashCode()
            return result
        }
    }

    data class Confirm(
        override val requestId: String,
        val confirmationMac: ByteArray
    ) : HandshakePacket() {
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (javaClass != other?.javaClass) return false
            other as Confirm
            if (requestId != other.requestId) return false
            if (!confirmationMac.contentEquals(other.confirmationMac)) return false
            return true
        }

        override fun hashCode(): Int {
            var result = requestId.hashCode()
            result = 31 * result + confirmationMac.contentHashCode()
            return result
        }
    }

    data class Ack(
        override val requestId: String,
        val ackMac: ByteArray
    ) : HandshakePacket() {
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (javaClass != other?.javaClass) return false
            other as Ack
            if (requestId != other.requestId) return false
            if (!ackMac.contentEquals(other.ackMac)) return false
            return true
        }

        override fun hashCode(): Int {
            var result = requestId.hashCode()
            result = 31 * result + ackMac.contentHashCode()
            return result
        }
    }

    data class Reject(
        override val requestId: String,
        val timestamp: Long = 0L,
        val identityPublicKey: ByteArray = ByteArray(0),
        val signature: ByteArray = ByteArray(0),
        val reason: RejectReason = RejectReason.NORMAL_REJECT,
        val winningRequestId: String? = null,
        val winningInitTimestamp: Long? = null,
        val winningEphemeralPublicKey: ByteArray? = null,
        val winningInitSignature: ByteArray? = null
    ) : HandshakePacket() {
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (javaClass != other?.javaClass) return false
            other as Reject
            if (requestId != other.requestId) return false
            if (timestamp != other.timestamp) return false
            if (!identityPublicKey.contentEquals(other.identityPublicKey)) return false
            if (!signature.contentEquals(other.signature)) return false
            if (reason != other.reason) return false
            if (winningRequestId != other.winningRequestId) return false
            if (winningInitTimestamp != other.winningInitTimestamp) return false
            if (!nullableContentEquals(winningEphemeralPublicKey, other.winningEphemeralPublicKey)) return false
            if (!nullableContentEquals(winningInitSignature, other.winningInitSignature)) return false
            return true
        }

        override fun hashCode(): Int {
            var result = requestId.hashCode()
            result = 31 * result + timestamp.hashCode()
            result = 31 * result + identityPublicKey.contentHashCode()
            result = 31 * result + signature.contentHashCode()
            result = 31 * result + reason.hashCode()
            result = 31 * result + (winningRequestId?.hashCode() ?: 0)
            result = 31 * result + (winningInitTimestamp?.hashCode() ?: 0)
            result = 31 * result + (winningEphemeralPublicKey?.contentHashCode() ?: 0)
            result = 31 * result + (winningInitSignature?.contentHashCode() ?: 0)
            return result
        }

        private companion object {
            fun nullableContentEquals(first: ByteArray?, second: ByteArray?): Boolean {
                if (first === second) return true
                if (first == null || second == null) return false
                return first.contentEquals(second)
            }
        }
    }
}
