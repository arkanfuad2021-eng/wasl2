package com.wasl.secure.domain.usecase

import com.wasl.secure.core.util.YemenPhoneUtils
import com.wasl.secure.data.local.WaslDatabase
import com.wasl.secure.domain.model.MessageStatus
import com.wasl.secure.telephony.SimCardManager
import com.wasl.secure.telephony.WaslSmsSender
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * Thrown when the previously selected SIM is no longer active and a fallback SIM
 * has been selected for the conversation without sending the current message automatically.
 */
class SimUnavailableFallbackException(
    val fallbackSubId: Int,
    val fallbackSimLabel: String,
    message: String
) : IllegalStateException(message)

/**
 * UseCase for sending a new encrypted message.
 * Enforces SIM validation, fallback selection without auto-sending, and dispatches via WaslSmsSender.
 */
class SendMessageUseCase(
    private val smsSender: WaslSmsSender,
    private val simCardManager: SimCardManager,
    private val database: WaslDatabase
) {
    suspend operator fun invoke(
        conversationId: String,
        plainText: String,
        targetPhone: String,
        requestedSubId: Int? = null
    ): Result<String> = withContext(Dispatchers.IO) {
        val activeSims = simCardManager.getActiveSimCards()
        if (activeSims.isEmpty()) {
            return@withContext Result.failure(
                IllegalStateException("لا توجد شريحة اتصال نشطة لإرسال الرسالة")
            )
        }

        val effectiveSubId = if (requestedSubId != null && requestedSubId != -1) {
            if (activeSims.any { it.subscriptionId == requestedSubId }) {
                requestedSubId
            } else {
                val fallbackSubId = simCardManager.resolveEffectiveSimForConversation(conversationId)
                val fallbackSim = activeSims.find { it.subscriptionId == fallbackSubId } ?: activeSims.first()
                val fallbackLabel = "${fallbackSim.displayName} (${fallbackSim.carrierName})"
                return@withContext Result.failure(
                    SimUnavailableFallbackException(
                        fallbackSubId = fallbackSim.subscriptionId,
                        fallbackSimLabel = fallbackLabel,
                        message = "الشريحة المختارة سابقاً أُزيلت أو لم تعد نشطة. تم تحديد الشريحة البديلة: $fallbackLabel — اضغط إرسال مرة أخرى."
                    )
                )
            }
        } else {
            val targetDigits = YemenPhoneUtils.extractComparableKey(targetPhone)
            val altPrefSubId = if (targetDigits.isNotBlank()) {
                database.conversationAlternatePhoneDao()
                    .getByConversationAndDigits(conversationId, targetDigits)
                    ?.preferredSubscriptionId
            } else {
                null
            }
            val resolved = if (altPrefSubId != null && activeSims.any { it.subscriptionId == altPrefSubId }) {
                altPrefSubId
            } else {
                simCardManager.resolveEffectiveSimForConversation(conversationId)
            }
            if (activeSims.none { it.subscriptionId == resolved }) {
                return@withContext Result.failure(
                    IllegalStateException("لا توجد شريحة اتصال نشطة لإرسال الرسالة")
                )
            }
            resolved
        }

        smsSender.sendEncryptedMessage(
            conversationId = conversationId,
            plainText = plainText,
            targetPhone = targetPhone,
            subscriptionId = effectiveSubId
        )
    }
}

/**
 * UseCase for manually retrying a previously failed message.
 * Reuses the stored ciphertext, Nonce, and original SIM, creating only a new attemptId.
 */
class RetrySendMessageUseCase(
    private val smsSender: WaslSmsSender,
    private val database: WaslDatabase
) {
    suspend operator fun invoke(
        conversationId: String,
        messageId: String,
        targetPhone: String
    ): Result<String> = withContext(Dispatchers.IO) {
        val message = database.messageDao().getMessageByConversationAndId(conversationId, messageId)
            ?: return@withContext Result.failure(IllegalStateException("الرسالة غير موجودة في هذه المحادثة"))

        if (message.status != MessageStatus.FAILED.name) {
            return@withContext Result.failure(IllegalStateException("لا يمكن إعادة إرسال رسالة لم تفشل"))
        }

        smsSender.resendMessage(
            conversationId = conversationId,
            messageId = messageId,
            targetPhone = targetPhone,
            subscriptionId = message.simSubscriptionId
        )
    }
}
