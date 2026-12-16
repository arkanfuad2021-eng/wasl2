package com.wasl.secure.data.local.dao

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import androidx.room.Transaction
import com.wasl.secure.data.local.entity.ConversationAlternatePhoneEntity
import kotlinx.coroutines.flow.Flow

@Dao
interface ConversationAlternatePhoneDao {

    @Query("SELECT * FROM conversation_alternate_phones WHERE conversationId = :conversationId ORDER BY verifiedAt ASC")
    fun observeForConversation(conversationId: String): Flow<List<ConversationAlternatePhoneEntity>>

    @Query("SELECT * FROM conversation_alternate_phones WHERE conversationId = :conversationId ORDER BY verifiedAt ASC")
    suspend fun getForConversation(conversationId: String): List<ConversationAlternatePhoneEntity>

    @Query("SELECT * FROM conversation_alternate_phones WHERE conversationId = :conversationId AND comparableDigits = :comparableDigits LIMIT 1")
    suspend fun getByConversationAndDigits(conversationId: String, comparableDigits: String): ConversationAlternatePhoneEntity?

    @Insert(onConflict = OnConflictStrategy.IGNORE)
    suspend fun insertIgnore(entity: ConversationAlternatePhoneEntity): Long

    @Query("UPDATE conversation_alternate_phones SET preferredSubscriptionId = :subId WHERE conversationId = :conversationId AND comparableDigits = :comparableDigits")
    suspend fun updatePreferredSubscriptionId(conversationId: String, comparableDigits: String, subId: Int?)

    @Query("UPDATE conversation_alternate_phones SET contactDisplayName = :displayName WHERE conversationId = :conversationId AND comparableDigits = :comparableDigits")
    suspend fun updateContactDisplayName(conversationId: String, comparableDigits: String, displayName: String?)

    @Transaction
    suspend fun upsertVerifiedAlternatePhone(
        conversationId: String,
        phoneNumber: String,
        comparableDigits: String,
        contactDisplayName: String?,
        verifiedAt: Long
    ) {
        if (comparableDigits.isBlank() || phoneNumber.isBlank()) return
        val existing = getByConversationAndDigits(conversationId, comparableDigits)
        if (existing == null) {
            insertIgnore(
                ConversationAlternatePhoneEntity(
                    conversationId = conversationId,
                    phoneNumber = phoneNumber,
                    comparableDigits = comparableDigits,
                    contactDisplayName = contactDisplayName,
                    preferredSubscriptionId = null,
                    verifiedAt = verifiedAt
                )
            )
        } else if (existing.contactDisplayName.isNullOrBlank() && !contactDisplayName.isNullOrBlank()) {
            updateContactDisplayName(conversationId, comparableDigits, contactDisplayName)
        }
    }
}
