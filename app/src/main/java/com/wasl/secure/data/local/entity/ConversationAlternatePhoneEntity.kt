package com.wasl.secure.data.local.entity

import androidx.room.Entity
import androidx.room.ForeignKey
import androidx.room.Index

@Entity(
    tableName = "conversation_alternate_phones",
    primaryKeys = ["conversationId", "comparableDigits"],
    foreignKeys = [
        ForeignKey(
            entity = ConversationEntity::class,
            parentColumns = ["id"],
            childColumns = ["conversationId"],
            onDelete = ForeignKey.CASCADE
        )
    ],
    indices = [
        Index(
            value = ["comparableDigits"],
            name = "index_conversation_alternate_phones_comparableDigits"
        )
    ]
)
data class ConversationAlternatePhoneEntity(
    val conversationId: String,
    val phoneNumber: String,
    val comparableDigits: String,
    val contactDisplayName: String? = null,
    val preferredSubscriptionId: Int? = null,
    val verifiedAt: Long = System.currentTimeMillis()
)
