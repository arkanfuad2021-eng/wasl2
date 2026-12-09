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
}

@Dao
interface MessageChunkDao {

    companion object {
        const val INITIAL_MAX_TOTAL_CHUNKS = 99
        const val MAX_CHUNKS_PER_CONVERSATION = 200
        const val MAX_TOTAL_CHUNKS_GLOBAL = 1000

        fun isAttemptCompleteAndValid(chunks: List<MessageChunkEntity>): Boolean {
            if (chunks.isEmpty()) return false
            if (chunks.any { it.isConflicted || it.chunkIndex <= 0 }) {
                return false
            }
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

    @Query("DELETE FROM pending_message_chunks WHERE conversationId = :conversationId AND messageId = :messageId AND attemptId = :attemptId")
    suspend fun deleteChunksForAttempt(conversationId: String, messageId: String, attemptId: String)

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
            Triple(it.conversationId, it.messageId, it.attemptId)
        }
        for ((attemptKey, chunks) in groupedAttempts) {
            val maxReceivedAt = chunks.maxOf { it.receivedAt }
            if (maxReceivedAt < expiryTimestamp && !isAttemptCompleteAndValid(chunks)) {
                deleteChunksForAttempt(attemptKey.first, attemptKey.second, attemptKey.third)
                deletedRows += chunks.size
            }
        }
        return deletedRows
    }

    /**
     * Atomically validates chunk bounds (1..99), detects payload/metadata conflicts,
     * enforces per-conversation (200) and global (1000) caps while preserving complete
     * non-conflicted attempts and the current attempt, inserts the chunk, and evaluates completeness.
     */
    @Transaction
    suspend fun processAndCheckChunkAtomic(
        chunk: MessageChunkEntity
    ): ProcessChunkResult {
        if (chunk.chunkIndex < 1 ||
            chunk.totalChunks < 1 ||
            chunk.totalChunks > INITIAL_MAX_TOTAL_CHUNKS ||
            chunk.chunkIndex > chunk.totalChunks
        ) {
            return ProcessChunkResult.Conflicted
        }

        val existingChunks = getChunksForAttempt(chunk.conversationId, chunk.messageId, chunk.attemptId)

        // 1. Check if attempt was already marked conflicted
        if (existingChunks.any { it.isConflicted || it.chunkIndex == 0 }) {
            return ProcessChunkResult.Conflicted
        }

        // 2. Metadata consistency & duplicate-index payload conflict check across chunks of this attempt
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
                // Conflict detected! Mark all existing chunks of this attempt conflicted without adding a bogus row
                markAttemptConflicted(chunk.conversationId, chunk.messageId, chunk.attemptId)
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

        // 3. Enforce per-conversation (200) capacity cap before inserting a new chunk
        if (chunk.localConversationId.isNotBlank()) {
            val localChunks = getChunksForLocalConversation(chunk.localConversationId)
            var localCount = localChunks.size
            if (localCount >= MAX_CHUNKS_PER_CONVERSATION) {
                val evictableLocal = localChunks
                    .groupBy { Triple(it.conversationId, it.messageId, it.attemptId) }
                    .filter { (key, attemptChunks) ->
                        !(key.first == chunk.conversationId &&
                            key.second == chunk.messageId &&
                            key.third == chunk.attemptId) &&
                            !isAttemptCompleteAndValid(attemptChunks)
                    }
                    .entries
                    .sortedBy { it.value.maxOf { item -> item.receivedAt } }

                for ((attemptKey, attemptChunks) in evictableLocal) {
                    if (localCount < MAX_CHUNKS_PER_CONVERSATION) break
                    deleteChunksForAttempt(attemptKey.first, attemptKey.second, attemptKey.third)
                    localCount -= attemptChunks.size
                }
                if (localCount >= MAX_CHUNKS_PER_CONVERSATION) {
                    return ProcessChunkResult.Incomplete
                }
            }
        }

        // 4. Enforce global (1000) capacity cap before inserting a new chunk
        val allChunks = getAllChunks()
        var globalCount = allChunks.size
        if (globalCount >= MAX_TOTAL_CHUNKS_GLOBAL) {
            val evictableGlobal = allChunks
                .groupBy { Triple(it.conversationId, it.messageId, it.attemptId) }
                .filter { (key, attemptChunks) ->
                    !(key.first == chunk.conversationId &&
                        key.second == chunk.messageId &&
                        key.third == chunk.attemptId) &&
                        !isAttemptCompleteAndValid(attemptChunks)
                }
                .entries
                .sortedBy { it.value.maxOf { item -> item.receivedAt } }

            for ((attemptKey, attemptChunks) in evictableGlobal) {
                if (globalCount < MAX_TOTAL_CHUNKS_GLOBAL) break
                deleteChunksForAttempt(attemptKey.first, attemptKey.second, attemptKey.third)
                globalCount -= attemptChunks.size
            }
            if (globalCount >= MAX_TOTAL_CHUNKS_GLOBAL) {
                return ProcessChunkResult.Incomplete
            }
        }

        // 5. Insert chunk (never force-conflicted on fresh insert)
        insertChunk(chunk.copy(isConflicted = false))

        // 6. Check completeness and ordering
        val updatedChunks = getChunksForAttempt(chunk.conversationId, chunk.messageId, chunk.attemptId)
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
