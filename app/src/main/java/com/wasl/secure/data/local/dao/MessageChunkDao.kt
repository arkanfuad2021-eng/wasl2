package com.wasl.secure.data.local.dao

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import androidx.room.Transaction
import com.wasl.secure.data.local.entity.MessageChunkEntity

sealed class ProcessChunkResult {
    data class Complete(val sortedChunks: List<MessageChunkEntity>) : ProcessChunkResult()
    object Incomplete : ProcessChunkResult()
    object Conflicted : ProcessChunkResult()
    object CapacityExceeded : ProcessChunkResult()
}

@Dao
interface MessageChunkDao {

    companion object {
        const val INITIAL_MAX_TOTAL_CHUNKS = 99
        const val MAX_UNVERIFIED_CHUNKS_PER_CONVERSATION = 50
        const val MAX_AMBIGUOUS_CHUNKS = 100
        const val MAX_CHUNKS_PER_CONVERSATION = 200
        const val MAX_TOTAL_CHUNKS_GLOBAL = 1000

        private data class AttemptKey(
            val conversationId: String,
            val messageId: String,
            val attemptId: String,
            val senderKey: String
        )

        fun isAttemptCompleteAndValid(chunks: List<MessageChunkEntity>): Boolean {
            if (chunks.isEmpty()) return false
            if (chunks.any { it.isConflicted || it.chunkIndex <= 0 || it.senderKey.isBlank() }) {
                return false
            }
            val distinctSenders = chunks.map { it.senderKey }.distinct()
            if (distinctSenders.size != 1) return false
            val expectedTotal = chunks.first().totalChunks
            if (expectedTotal !in 1..INITIAL_MAX_TOTAL_CHUNKS) return false
            if (chunks.any { it.totalChunks != expectedTotal }) return false
            if (chunks.size != expectedTotal) return false
            val sorted = chunks.sortedBy { it.chunkIndex }
            return sorted.mapIndexed { idx, entity -> entity.chunkIndex == idx + 1 }.all { it }
        }
    }

    @Insert(onConflict = OnConflictStrategy.IGNORE)
    suspend fun insertChunk(chunk: MessageChunkEntity): Long

    @Query("SELECT * FROM pending_message_chunks WHERE conversationId = :conversationId AND messageId = :messageId AND attemptId = :attemptId ORDER BY chunkIndex ASC")
    suspend fun getChunksForAttempt(conversationId: String, messageId: String, attemptId: String): List<MessageChunkEntity>

    @Query("SELECT * FROM pending_message_chunks WHERE conversationId = :conversationId AND messageId = :messageId AND attemptId = :attemptId AND senderKey = :senderKey ORDER BY chunkIndex ASC")
    suspend fun getChunksForAttemptBySender(conversationId: String, messageId: String, attemptId: String, senderKey: String): List<MessageChunkEntity>

    @Query("SELECT COUNT(*) FROM pending_message_chunks WHERE conversationId = :conversationId AND messageId = :messageId AND attemptId = :attemptId")
    suspend fun getChunkCountForAttempt(conversationId: String, messageId: String, attemptId: String): Int

    @Query("SELECT * FROM pending_message_chunks WHERE localConversationId = :localConversationId ORDER BY receivedAt ASC, chunkIndex ASC")
    suspend fun getChunksForLocalConversation(localConversationId: String): List<MessageChunkEntity>

    @Query("SELECT * FROM pending_message_chunks ORDER BY receivedAt ASC, chunkIndex ASC")
    suspend fun getAllChunks(): List<MessageChunkEntity>

    @Query("SELECT COUNT(*) FROM pending_message_chunks WHERE localConversationId = :localConversationId")
    suspend fun getChunkCountForLocalConversation(localConversationId: String): Int

    @Query("SELECT COUNT(*) FROM pending_message_chunks")
    suspend fun getTotalChunkCount(): Int

    @Query("SELECT COUNT(*) FROM pending_message_chunks WHERE conversationId = :packetConvId")
    suspend fun countChunksForPacketConvId(packetConvId: String): Int

    @Query("SELECT COUNT(*) FROM pending_message_chunks WHERE localConversationId = :localConversationId AND conversationId = :packetConvId")
    suspend fun countChunksForSession(localConversationId: String, packetConvId: String): Int

    @Query("UPDATE pending_message_chunks SET isConflicted = 1 WHERE conversationId = :conversationId AND messageId = :messageId AND attemptId = :attemptId")
    suspend fun markAttemptConflicted(conversationId: String, messageId: String, attemptId: String): Int

    @Query("UPDATE pending_message_chunks SET isConflicted = 1 WHERE conversationId = :conversationId AND messageId = :messageId AND attemptId = :attemptId AND senderKey = :senderKey")
    suspend fun markAttemptConflictedBySender(conversationId: String, messageId: String, attemptId: String, senderKey: String): Int

    @Query("DELETE FROM pending_message_chunks WHERE conversationId = :conversationId AND messageId = :messageId AND attemptId = :attemptId")
    suspend fun deleteChunksForAttempt(conversationId: String, messageId: String, attemptId: String)

    @Query("DELETE FROM pending_message_chunks WHERE conversationId = :conversationId AND messageId = :messageId AND attemptId = :attemptId AND senderKey = :senderKey")
    suspend fun deleteChunksForAttemptBySender(conversationId: String, messageId: String, attemptId: String, senderKey: String)

    @Query("DELETE FROM pending_message_chunks WHERE conversationId = :conversationId AND messageId = :messageId")
    suspend fun deleteChunksForMessage(conversationId: String, messageId: String)

    @Query("DELETE FROM pending_message_chunks WHERE messageId = :messageId")
    suspend fun deleteChunksForMessage(messageId: String)

    @Query("DELETE FROM pending_message_chunks WHERE localConversationId = :localConversationId")
    suspend fun deleteChunksForLocalConversation(localConversationId: String)

    @Query("DELETE FROM pending_message_chunks WHERE localConversationId = :conversationId OR conversationId = :conversationId OR conversationId = :packetConversationId")
    suspend fun deleteChunksForConversation(conversationId: String, packetConversationId: String)

    @Query("DELETE FROM pending_message_chunks WHERE receivedAt < :expiryTimestamp")
    suspend fun deleteExpiredChunks(expiryTimestamp: Long)

    /**
     * Atomically deletes expired incomplete or conflicted attempts (grouped as an atomic unit
     * per attempt) whose latest chunk activity is strictly older than [expiryTimestamp].
     * Complete, non-conflicted undrained attempts are preserved regardless of age.
     */
    @Transaction
    suspend fun purgeExpiredAttemptsAtomic(expiryTimestamp: Long): Int {
        val allChunks = getAllChunks()
        if (allChunks.isEmpty()) return 0

        var deletedRows = 0
        val groupedAttempts = allChunks.groupBy {
            AttemptKey(it.conversationId, it.messageId, it.attemptId, it.senderKey)
        }
        for ((attemptKey, chunks) in groupedAttempts) {
            val maxReceivedAt = chunks.maxOf { it.receivedAt }
            if (maxReceivedAt < expiryTimestamp && !isAttemptCompleteAndValid(chunks)) {
                deleteChunksForAttemptBySender(
                    attemptKey.conversationId,
                    attemptKey.messageId,
                    attemptKey.attemptId,
                    attemptKey.senderKey
                )
                deletedRows += chunks.size
            }
        }
        return deletedRows
    }

    @Transaction
    suspend fun processAndCheckChunkAtomic(
        chunk: MessageChunkEntity
    ): ProcessChunkResult = processAndCheckChunkAtomic(chunk, emptySet())

    /**
     * Atomically validates chunk bounds (1..99) and non-blank [senderKey], isolates attempts by
     * (conversationId, messageId, attemptId, senderKey), enforces ambiguous (100), unverified (50),
     * per-conversation (200), and global (1000) caps with attempt-level eviction protecting verified
     * and complete attempts, inserts the chunk, and evaluates completeness.
     */
    @Transaction
    suspend fun processAndCheckChunkAtomic(
        chunk: MessageChunkEntity,
        verifiedSenderKeys: Set<String>
    ): ProcessChunkResult {
        if (chunk.senderKey.isBlank() ||
            chunk.chunkIndex < 1 ||
            chunk.totalChunks < 1 ||
            chunk.totalChunks > INITIAL_MAX_TOTAL_CHUNKS ||
            chunk.chunkIndex > chunk.totalChunks
        ) {
            return ProcessChunkResult.Conflicted
        }

        val existingChunks = getChunksForAttemptBySender(
            chunk.conversationId,
            chunk.messageId,
            chunk.attemptId,
            chunk.senderKey
        )

        // 1. Check if this sender's attempt was already marked conflicted
        if (existingChunks.any { it.isConflicted || it.chunkIndex == 0 }) {
            return ProcessChunkResult.Conflicted
        }

        // 2. Metadata consistency & duplicate-index payload conflict check within this sender's attempt
        val validExisting = existingChunks.filter { it.chunkIndex > 0 }
        if (validExisting.isNotEmpty()) {
            val first = validExisting.first()
            val sameIndexExisting = validExisting.find { it.chunkIndex == chunk.chunkIndex }
            val hasPayloadConflict = sameIndexExisting != null &&
                sameIndexExisting.chunkPayloadBase64 != chunk.chunkPayloadBase64

            if (chunk.totalChunks != first.totalChunks ||
                chunk.nonceBase64 != first.nonceBase64 ||
                chunk.sequenceNumber != first.sequenceNumber ||
                hasPayloadConflict
            ) {
                markAttemptConflictedBySender(
                    chunk.conversationId,
                    chunk.messageId,
                    chunk.attemptId,
                    chunk.senderKey
                )
                return ProcessChunkResult.Conflicted
            }

            // Idempotent duplicate chunk already stored: evaluate completeness without consuming quota
            if (sameIndexExisting != null) {
                if (validExisting.size == chunk.totalChunks) {
                    val sorted = validExisting.sortedBy { it.chunkIndex }
                    val isContiguous = sorted.mapIndexed { idx, entity -> entity.chunkIndex == idx + 1 }.all { it }
                    if (isContiguous) {
                        return ProcessChunkResult.Complete(sorted)
                    }
                }
                return ProcessChunkResult.Incomplete
            }
        }

        val isCurrentAttempt = { key: AttemptKey ->
            key.conversationId == chunk.conversationId &&
                key.messageId == chunk.messageId &&
                key.attemptId == chunk.attemptId &&
                key.senderKey == chunk.senderKey
        }
        val isVerifiedSender = chunk.localConversationId.isNotBlank() && chunk.senderKey in verifiedSenderKeys

        // 3a. Ambiguous chunks (multi-candidate resolution pending): isolated cap = 100
        if (chunk.localConversationId.isBlank()) {
            val ambiguousChunks = getChunksForLocalConversation("")
            var ambiguousCount = ambiguousChunks.size
            if (ambiguousCount >= MAX_AMBIGUOUS_CHUNKS) {
                val evictableAmbiguous = ambiguousChunks
                    .groupBy { AttemptKey(it.conversationId, it.messageId, it.attemptId, it.senderKey) }
                    .filter { (key, attemptChunks) ->
                        !isCurrentAttempt(key) && !isAttemptCompleteAndValid(attemptChunks)
                    }
                    .entries
                    .sortedBy { it.value.maxOf { item -> item.receivedAt } }

                for ((attemptKey, attemptChunks) in evictableAmbiguous) {
                    if (ambiguousCount < MAX_AMBIGUOUS_CHUNKS) break
                    deleteChunksForAttemptBySender(
                        attemptKey.conversationId,
                        attemptKey.messageId,
                        attemptKey.attemptId,
                        attemptKey.senderKey
                    )
                    ambiguousCount -= attemptChunks.size
                }
                if (ambiguousCount >= MAX_AMBIGUOUS_CHUNKS) {
                    return ProcessChunkResult.CapacityExceeded
                }
            }
        } else {
            // 3b. Per-conversation unverified cap (50) & overall conversation cap (200)
            val localChunks = getChunksForLocalConversation(chunk.localConversationId)
            if (!isVerifiedSender) {
                var unverifiedCount = localChunks.count { it.senderKey !in verifiedSenderKeys }
                if (unverifiedCount >= MAX_UNVERIFIED_CHUNKS_PER_CONVERSATION) {
                    val evictableUnverified = localChunks
                        .filter { it.senderKey !in verifiedSenderKeys }
                        .groupBy { AttemptKey(it.conversationId, it.messageId, it.attemptId, it.senderKey) }
                        .filter { (key, attemptChunks) ->
                            !isCurrentAttempt(key) && !isAttemptCompleteAndValid(attemptChunks)
                        }
                        .entries
                        .sortedBy { it.value.maxOf { item -> item.receivedAt } }

                    for ((attemptKey, attemptChunks) in evictableUnverified) {
                        if (unverifiedCount < MAX_UNVERIFIED_CHUNKS_PER_CONVERSATION) break
                        deleteChunksForAttemptBySender(
                            attemptKey.conversationId,
                            attemptKey.messageId,
                            attemptKey.attemptId,
                            attemptKey.senderKey
                        )
                        unverifiedCount -= attemptChunks.size
                    }
                    if (unverifiedCount >= MAX_UNVERIFIED_CHUNKS_PER_CONVERSATION) {
                        return ProcessChunkResult.CapacityExceeded
                    }
                }
            }

            val refreshedLocal = getChunksForLocalConversation(chunk.localConversationId)
            var localCount = refreshedLocal.size
            if (localCount >= MAX_CHUNKS_PER_CONVERSATION) {
                val evictableLocal = refreshedLocal
                    .groupBy { AttemptKey(it.conversationId, it.messageId, it.attemptId, it.senderKey) }
                    .filter { (key, attemptChunks) ->
                        val allowedByVerification = isVerifiedSender || (key.senderKey !in verifiedSenderKeys)
                        allowedByVerification && !isCurrentAttempt(key) && !isAttemptCompleteAndValid(attemptChunks)
                    }
                    .entries
                    .sortedWith(
                        compareBy<Map.Entry<AttemptKey, List<MessageChunkEntity>>> {
                            // Evict unverified attempts before verified ones
                            if (it.key.senderKey in verifiedSenderKeys) 1 else 0
                        }.thenBy {
                            it.value.maxOf { item -> item.receivedAt }
                        }
                    )

                for ((attemptKey, attemptChunks) in evictableLocal) {
                    if (localCount < MAX_CHUNKS_PER_CONVERSATION) break
                    deleteChunksForAttemptBySender(
                        attemptKey.conversationId,
                        attemptKey.messageId,
                        attemptKey.attemptId,
                        attemptKey.senderKey
                    )
                    localCount -= attemptChunks.size
                }
                if (localCount >= MAX_CHUNKS_PER_CONVERSATION) {
                    return ProcessChunkResult.CapacityExceeded
                }
            }
        }

        // 4. Enforce global (1000) capacity cap prioritizing ambiguous/unverified attempts
        val allChunks = getAllChunks()
        var globalCount = allChunks.size
        if (globalCount >= MAX_TOTAL_CHUNKS_GLOBAL) {
            val evictableGlobal = allChunks
                .groupBy { AttemptKey(it.conversationId, it.messageId, it.attemptId, it.senderKey) }
                .filter { (key, attemptChunks) ->
                    val entryIsVerified = attemptChunks.any { it.localConversationId.isNotBlank() && it.senderKey in verifiedSenderKeys }
                    val allowedByVerification = isVerifiedSender || !entryIsVerified
                    allowedByVerification && !isCurrentAttempt(key) && !isAttemptCompleteAndValid(attemptChunks)
                }
                .entries
                .sortedWith(
                    compareBy<Map.Entry<AttemptKey, List<MessageChunkEntity>>> { entry ->
                        val hasLocal = entry.value.any { it.localConversationId.isNotBlank() }
                        val isVerifiedEntry = hasLocal && entry.key.senderKey in verifiedSenderKeys
                        when {
                            !hasLocal -> 0
                            !isVerifiedEntry -> 1
                            else -> 2
                        }
                    }.thenBy { entry ->
                        entry.value.maxOf { item -> item.receivedAt }
                    }
                )

            for ((attemptKey, attemptChunks) in evictableGlobal) {
                if (globalCount < MAX_TOTAL_CHUNKS_GLOBAL) break
                deleteChunksForAttemptBySender(
                    attemptKey.conversationId,
                    attemptKey.messageId,
                    attemptKey.attemptId,
                    attemptKey.senderKey
                )
                globalCount -= attemptChunks.size
            }
            if (globalCount >= MAX_TOTAL_CHUNKS_GLOBAL) {
                return ProcessChunkResult.CapacityExceeded
            }
        }

        // 5. Insert chunk (never force-conflicted on fresh insert)
        insertChunk(chunk.copy(isConflicted = false))

        // 6. Check completeness and ordering for this specific senderKey
        val updatedChunks = getChunksForAttemptBySender(
            chunk.conversationId,
            chunk.messageId,
            chunk.attemptId,
            chunk.senderKey
        )
        val validChunks = updatedChunks.filter { it.chunkIndex > 0 && !it.isConflicted }

        if (validChunks.size == chunk.totalChunks) {
            val sorted = validChunks.sortedBy { it.chunkIndex }
            val isContiguous = sorted.mapIndexed { idx, entity -> entity.chunkIndex == idx + 1 }.all { it }
            if (isContiguous) {
                return ProcessChunkResult.Complete(sorted)
            }
        }

        return ProcessChunkResult.Incomplete
    }
}
