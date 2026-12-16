package com.wasl.secure.presentation.conversation

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.widget.Toast
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.ime
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBars
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextDirection
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.wasl.secure.R
import com.wasl.secure.core.theme.LocalWaslColors
import com.wasl.secure.core.theme.ThmanyahBlack
import com.wasl.secure.core.theme.WaslAmberPending
import com.wasl.secure.core.theme.WaslEmeraldActive
import com.wasl.secure.core.theme.WaslRoseReject
import com.wasl.secure.core.theme.WaslTealPrimary
import com.wasl.secure.core.theme.isPhoneNumberDisplay
import com.wasl.secure.core.util.YemenPhoneUtils
import com.wasl.secure.data.local.entity.ConversationAlternatePhoneEntity
import com.wasl.secure.domain.model.Conversation
import com.wasl.secure.domain.model.HandshakeMode
import com.wasl.secure.domain.model.HandshakeStatus
import com.wasl.secure.domain.model.Message
import com.wasl.secure.domain.model.MessageDirection
import com.wasl.secure.domain.model.MessageStatus
import com.wasl.secure.domain.model.SimInfo
import com.wasl.secure.telephony.MessageChunkManager
import com.wasl.secure.presentation.conversation.components.MessageBubble
import com.wasl.secure.presentation.conversation.components.MessageInputBar
import com.wasl.secure.presentation.conversation.components.SimSelectionDialog
import com.wasl.secure.presentation.handshake.HandshakeRejectionConfirmationDialog
import kotlinx.coroutines.delay
import java.util.Locale

data class FailedDraft(
    val requestId: Long,
    val text: String
)

data class SendDispatch(
    val requestId: Long,
    val text: String
)

/**
 * Pure deterministic state machine managing input draft preservation across asynchronous SMS send attempts.
 * Identifies failed drafts by [requestId], prevents duplicate sends while in-flight, clears input only on
 * matching success when unmodified, and preserves all independent failed drafts without similarity heuristics.
 */
data class MessageInputDraftState(
    val inputText: String = "",
    val nextRequestId: Long = 1L,
    val inFlightSendId: Long? = null,
    val inFlightSendText: String? = null,
    val activeFailedDraft: FailedDraft? = null,
    val failedDrafts: List<FailedDraft> = emptyList()
) {
    val isSending: Boolean get() = inFlightSendId != null

    private fun appendFailedDraft(drafts: List<FailedDraft>, draft: FailedDraft): List<FailedDraft> =
        if (draft.text.isBlank() || drafts.any { it.requestId == draft.requestId }) {
            drafts
        } else {
            drafts + draft
        }

    fun onInputChanged(newText: String): MessageInputDraftState {
        val currentFailed = activeFailedDraft
        return if (currentFailed != null) {
            if (newText.isBlank()) {
                copy(
                    inputText = newText,
                    activeFailedDraft = null,
                    failedDrafts = appendFailedDraft(failedDrafts, currentFailed)
                )
            } else {
                copy(
                    inputText = newText,
                    activeFailedDraft = currentFailed.copy(text = newText)
                )
            }
        } else {
            copy(inputText = newText)
        }
    }

    fun startNewDraft(newText: String = ""): MessageInputDraftState {
        val currentFailed = activeFailedDraft
        val updatedDrafts = if (currentFailed != null) {
            appendFailedDraft(failedDrafts, currentFailed)
        } else {
            failedDrafts
        }
        return copy(
            inputText = newText,
            activeFailedDraft = null,
            failedDrafts = updatedDrafts
        )
    }

    fun beginSend(): Pair<MessageInputDraftState, SendDispatch?> {
        if (inFlightSendId != null || inputText.isBlank()) {
            return this to null
        }
        val requestId = nextRequestId
        val textToSend = inputText
        return copy(
            nextRequestId = requestId + 1L,
            inFlightSendId = requestId,
            inFlightSendText = textToSend,
            activeFailedDraft = null
        ) to SendDispatch(requestId = requestId, text = textToSend)
    }

    fun onSendResult(requestId: Long, sentText: String, isSuccess: Boolean): MessageInputDraftState {
        if (inFlightSendId != requestId || inFlightSendText != sentText) {
            return this
        }
        val nextBase = copy(
            inFlightSendId = null,
            inFlightSendText = null
        )
        return if (isSuccess) {
            if (nextBase.inputText == sentText) {
                nextBase.copy(inputText = "")
            } else {
                nextBase
            }
        } else {
            val failedDraft = FailedDraft(requestId = requestId, text = sentText)
            when {
                nextBase.inputText == sentText ->
                    nextBase.copy(activeFailedDraft = failedDraft)
                nextBase.inputText.isEmpty() ->
                    nextBase.copy(inputText = sentText, activeFailedDraft = failedDraft)
                else ->
                    nextBase.copy(failedDrafts = appendFailedDraft(nextBase.failedDrafts, failedDraft))
            }
        }
    }

    fun restoreFailedDrafts(): MessageInputDraftState {
        if (failedDrafts.isEmpty()) return this
        val parts = failedDrafts.map { it.text } + listOfNotNull(inputText.takeIf { it.isNotBlank() })
        return copy(
            inputText = parts.joinToString("\n"),
            activeFailedDraft = null,
            failedDrafts = emptyList()
        )
    }

    fun dismissFailedDrafts(): MessageInputDraftState =
        copy(failedDrafts = emptyList())
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ConversationScreen(
    conversation: Conversation,
    messages: List<Message>,
    availableSims: List<SimInfo>,
    currentSubId: Int?,
    alternatePhones: List<ConversationAlternatePhoneEntity> = emptyList(),
    selectedTargetPhone: String = conversation.phoneNumber,
    onSelectTargetPhone: (String) -> Unit = {},
    warnHighSmsParts: Boolean = true,
    isIncomingPendingHandshake: Boolean = false,
    isIncomingAcceptedHandshake: Boolean = false,
    hasManualAckPayload: Boolean = false,
    manualAckPayload: String? = null,
    onBackClick: () -> Unit,
    onOpenDetails: () -> Unit = {},
    onSendMessage: (String, Int?, String, (Boolean) -> Unit) -> Unit,
    onSelectSim: (Int) -> Unit,
    onDeleteMessage: (String) -> Unit,
    onInitiateHandshake: () -> Unit,
    onAcceptHandshake: () -> Unit,
    onRejectHandshake: () -> Unit,
    onResendConfirm: () -> Unit = {},
    onResendMessage: (String) -> Unit = {},
    onAcceptRekey: () -> Unit = {},
    onDismissRekey: () -> Unit = {},
    onOpenManualHandshake: () -> Unit = {},
    onRetryPendingHandshake: () -> Unit = {},
    onSelectHandshakeMode: (HandshakeMode) -> Unit = {},
    onOpenManualPaste: () -> Unit = {}
) {
    val context = LocalContext.current
    val customColors = LocalWaslColors.current
    var draftState by remember(conversation.id) { mutableStateOf(MessageInputDraftState()) }
    var showSimDialog by remember { mutableStateOf(false) }
    var showRejectConfirmDialog by remember { mutableStateOf(false) }
    var selectedMessageForAction by remember { mutableStateOf<Message?>(null) }
    var showHighCostSmsWarning by remember { mutableStateOf(false) }

    var remainingCooldown by remember(conversation.rejectedAt, conversation.handshakeStatus) {
        mutableStateOf(conversation.remainingCooldownSeconds())
    }

    LaunchedEffect(conversation.rejectedAt, conversation.handshakeStatus) {
        remainingCooldown = conversation.remainingCooldownSeconds()
        if (conversation.handshakeStatus == HandshakeStatus.REJECTED) {
            while (remainingCooldown > 0) {
                delay(1000L)
                remainingCooldown = conversation.remainingCooldownSeconds()
            }
        }
    }

    val listState = rememberLazyListState()
    val headerItemCount = 1

    LaunchedEffect(messages.size) {
        if (messages.isNotEmpty()) {
            val lastMessageIndex = headerItemCount + messages.size - 1
            listState.animateScrollToItem(lastMessageIndex)
        }
    }

    val dispatchSend: () -> Unit = {
        val (nextState, dispatch) = draftState.beginSend()
        if (dispatch != null) {
            draftState = nextState
            onSendMessage(dispatch.text, currentSubId, selectedTargetPhone) { isSuccess ->
                draftState = draftState.onSendResult(dispatch.requestId, dispatch.text, isSuccess)
            }
        }
    }

    Scaffold(
        contentWindowInsets = WindowInsets.statusBars,
        topBar = {
            TopAppBar(
                title = {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier
                            .clip(RoundedCornerShape(10.dp))
                            .clickable(onClick = onOpenDetails)
                            .padding(end = 6.dp)
                    ) {
                        // Contact Avatar
                        Box(
                            modifier = Modifier
                                .size(38.dp)
                                .clip(RoundedCornerShape(12.dp))
                                .background(customColors.sentBubble.copy(alpha = 0.15f)),
                            contentAlignment = Alignment.Center
                        ) {
                            Text(
                                text = conversation.contactName.firstOrNull()?.toString() ?: "و",
                                fontFamily = ThmanyahBlack,
                                fontSize = 16.sp,
                                color = customColors.securityBadgeText
                            )
                        }

                        Spacer(modifier = Modifier.width(10.dp))

                        // Contact Name & Discrete Security Pill
                        Column {
                            Text(
                                text = conversation.contactName,
                                style = if (isPhoneNumberDisplay(conversation.contactName)) {
                                    androidx.compose.ui.text.TextStyle(
                                        fontFamily = ThmanyahBlack,
                                        fontSize = 15.sp,
                                        textDirection = TextDirection.Ltr
                                    )
                                } else {
                                    androidx.compose.ui.text.TextStyle(
                                        fontFamily = ThmanyahBlack,
                                        fontSize = 15.sp
                                    )
                                },
                                color = customColors.textPrimary
                            )
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                val (statusText, statusDotColor) = when (conversation.handshakeStatus) {
                                    HandshakeStatus.READY -> when {
                                        conversation.pendingIncomingRekeyRequestId != null ->
                                            "مشفر (S1) • طلب تحديث مفاتيح" to WaslAmberPending
                                        conversation.activeRekeyRequestId != null ->
                                            "مشفر (S1) • جاري تحديث المفاتيح" to WaslAmberPending
                                        else -> "مشفر عبر SMS" to WaslEmeraldActive
                                    }
                                    HandshakeStatus.KEY_CHANGED_ALERT -> "⚠️ تغيرت الهوية الرقمية" to MaterialTheme.colorScheme.error
                                    HandshakeStatus.REJECTED -> "تم رفض طلب المصافحة" to WaslRoseReject
                                    HandshakeStatus.PENDING_CONFIRM_SEND -> "جاري تأكيد التشفير..." to WaslAmberPending
                                    HandshakeStatus.AWAITING_ACK -> "بانتظار إقرار الجاهزية (ACK)..." to WaslAmberPending
                                    else -> "في انتظار تأسيس المفاتيح" to WaslAmberPending
                                }
                                Box(
                                    modifier = Modifier
                                        .size(6.dp)
                                        .clip(RoundedCornerShape(3.dp))
                                        .background(statusDotColor)
                                )
                                Spacer(modifier = Modifier.width(4.dp))
                                Text(
                                    text = statusText,
                                    style = MaterialTheme.typography.labelSmall,
                                    color = statusDotColor,
                                    fontSize = 10.sp
                                )
                            }
                        }
                    }
                },
                navigationIcon = {
                    IconButton(onClick = onBackClick) {
                        Icon(
                            imageVector = Icons.AutoMirrored.Filled.ArrowBack,
                            contentDescription = "Back",
                            tint = customColors.textPrimary
                        )
                    }
                },
                actions = {
                    // Conversation & Security Details screen button
                    IconButton(onClick = onOpenDetails) {
                        Icon(
                            imageVector = Icons.Default.Info,
                            contentDescription = "Security Info",
                            tint = customColors.textSecondary
                        )
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = MaterialTheme.colorScheme.surfaceVariant
                )
            )
        },
        bottomBar = {
            if (conversation.handshakeStatus == HandshakeStatus.READY) {
                Column(modifier = Modifier.fillMaxWidth()) {
                    val isManual = conversation.handshakeMode == HandshakeMode.MANUAL
                    if (conversation.pendingIncomingRekeyRequestId != null) {
                        Box(
                            modifier = Modifier
                                .fillMaxWidth()
                                .background(MaterialTheme.colorScheme.surfaceVariant)
                                .padding(horizontal = 16.dp, vertical = 10.dp)
                        ) {
                            Column(horizontalAlignment = Alignment.CenterHorizontally, modifier = Modifier.fillMaxWidth()) {
                                Text(
                                    text = "🔄 طلب تحديث مفاتيح التشفير (S2) وارد — تبقى S1 نشطة",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = customColors.textSecondary
                                )
                                Spacer(modifier = Modifier.height(6.dp))
                                Row {
                                    Button(
                                        onClick = onAcceptRekey,
                                        colors = ButtonDefaults.buttonColors(containerColor = customColors.sentBubble),
                                        shape = RoundedCornerShape(10.dp)
                                    ) {
                                        Text("قبول التحديث")
                                    }
                                    Spacer(modifier = Modifier.width(8.dp))
                                    OutlinedButton(
                                        onClick = onDismissRekey,
                                        shape = RoundedCornerShape(10.dp)
                                    ) {
                                        Text("تجاهل", color = MaterialTheme.colorScheme.error)
                                    }
                                }
                            }
                        }
                    } else if (conversation.activeRekeyRequestId != null) {
                        Box(
                            modifier = Modifier
                                .fillMaxWidth()
                                .background(MaterialTheme.colorScheme.surfaceVariant)
                                .padding(horizontal = 16.dp, vertical = 8.dp)
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Text(
                                    text = when (conversation.activeRekeyStatus) {
                                        "AWAITING_ACK" -> "⏳ S2: بانتظار ACK من الطرف الآخر (S1 نشطة)"
                                        "PENDING_CONFIRM_SEND" -> "⏳ S2: جاري إرسال CONFIRM2 (S1 نشطة)"
                                        else -> "⏳ S2: تفاوض إعادة التأسيس جارٍ (S1 نشطة)"
                                    },
                                    style = MaterialTheme.typography.bodySmall,
                                    color = WaslAmberPending,
                                    modifier = Modifier.weight(1f)
                                )
                                if (isManual || true) {
                                    TextButton(onClick = onOpenManualHandshake) {
                                        Text("يدوي", color = customColors.securityBadgeText, fontFamily = ThmanyahBlack)
                                    }
                                }
                            }
                        }
                    }

                    if (draftState.activeFailedDraft != null) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .background(WaslAmberPending.copy(alpha = 0.12f))
                                .padding(horizontal = 12.dp, vertical = 4.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                text = "لم يُرسل النص الحالي — يمكنك تعديله أو بدء رسالة جديدة",
                                style = MaterialTheme.typography.bodySmall,
                                color = WaslAmberPending,
                                maxLines = 1,
                                modifier = Modifier.weight(1f)
                            )
                            TextButton(onClick = { draftState = draftState.startNewDraft() }) {
                                Text("رسالة جديدة", color = customColors.securityBadgeText, fontFamily = ThmanyahBlack)
                            }
                        }
                    }

                    if (draftState.failedDrafts.isNotEmpty()) {
                        val preview = draftState.failedDrafts.last().text
                        val countLabel = if (draftState.failedDrafts.size > 1) {
                            "مسودات فاشلة (${draftState.failedDrafts.size}): $preview"
                        } else {
                            "فشل إرسال مسودة سابقة: $preview"
                        }
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .background(WaslRoseReject.copy(alpha = 0.14f))
                                .padding(horizontal = 12.dp, vertical = 6.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                text = countLabel,
                                style = MaterialTheme.typography.bodySmall,
                                color = WaslRoseReject,
                                maxLines = 1,
                                modifier = Modifier.weight(1f)
                            )
                            TextButton(onClick = { draftState = draftState.restoreFailedDrafts() }) {
                                Text("استعادة", color = customColors.securityBadgeText, fontFamily = ThmanyahBlack)
                            }
                            TextButton(onClick = { draftState = draftState.dismissFailedDrafts() }) {
                                Text("تجاهل", color = customColors.textSecondary)
                            }
                        }
                    }

                    if (alternatePhones.isNotEmpty()) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .background(MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.7f))
                                .padding(horizontal = 10.dp, vertical = 4.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            Text(
                                text = "الإرسال إلى:",
                                style = MaterialTheme.typography.labelSmall,
                                color = customColors.textSecondary
                            )
                            val primarySelected = YemenPhoneUtils.extractComparableKey(selectedTargetPhone) ==
                                YemenPhoneUtils.extractComparableKey(conversation.phoneNumber)
                            val primaryCarrier = YemenPhoneUtils.classifyYemeniCarrier(conversation.phoneNumber)
                            OutlinedButton(
                                onClick = { onSelectTargetPhone(conversation.phoneNumber) },
                                shape = RoundedCornerShape(10.dp),
                                colors = ButtonDefaults.outlinedButtonColors(
                                    containerColor = if (primarySelected) customColors.sentBubble.copy(alpha = 0.16f) else androidx.compose.ui.graphics.Color.Transparent,
                                    contentColor = if (primarySelected) customColors.sentBubble else customColors.textSecondary
                                )
                            ) {
                                Text(
                                    text = if (primaryCarrier != null) "أساسي ($primaryCarrier)" else "أساسي",
                                    fontSize = 11.sp
                                )
                            }
                            alternatePhones.forEach { alt ->
                                val isSelected = YemenPhoneUtils.extractComparableKey(selectedTargetPhone) == alt.comparableDigits
                                val altCarrier = YemenPhoneUtils.classifyYemeniCarrier(alt.phoneNumber)
                                OutlinedButton(
                                    onClick = { onSelectTargetPhone(alt.phoneNumber) },
                                    shape = RoundedCornerShape(10.dp),
                                    colors = ButtonDefaults.outlinedButtonColors(
                                        containerColor = if (isSelected) customColors.sentBubble.copy(alpha = 0.16f) else androidx.compose.ui.graphics.Color.Transparent,
                                        contentColor = if (isSelected) customColors.sentBubble else customColors.textSecondary
                                    )
                                ) {
                                    Text(
                                        text = altCarrier ?: alt.phoneNumber,
                                        fontSize = 11.sp
                                    )
                                }
                            }
                        }
                    }

                    MessageInputBar(
                        text = draftState.inputText,
                        onTextChanged = { draftState = draftState.onInputChanged(it) },
                        onSendClick = {
                            if (draftState.isSending) return@MessageInputBar
                            val estimatedParts = MessageChunkManager.estimateEncryptedSmsParts(draftState.inputText)

                            if (warnHighSmsParts && estimatedParts > 10) {
                                showHighCostSmsWarning = true
                            } else {
                                dispatchSend()
                            }
                        },
                        onSendLongClick = {
                            if (availableSims.size > 1) {
                                showSimDialog = true
                            } else {
                                val activeSim = availableSims.firstOrNull()
                                val simDesc = if (activeSim != null) "${activeSim.displayName} (${activeSim.carrierName})" else "SIM 1"
                                Toast.makeText(context, "الشريحة الوحيدة: $simDesc", Toast.LENGTH_SHORT).show()
                            }
                        },
                        simDisplayName = availableSims.find { it.subscriptionId == currentSubId }?.displayName
                    )
                }
            } else {
                // Handshake Action Bar
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .navigationBarsPadding()
                        .imePadding()
                        .background(MaterialTheme.colorScheme.surfaceVariant)
                        .padding(16.dp),
                    contentAlignment = Alignment.Center
                ) {
                    when (conversation.handshakeStatus) {
                        HandshakeStatus.WAITING -> {
                            if (isIncomingPendingHandshake) {
                                Column(horizontalAlignment = Alignment.CenterHorizontally) {
                                    Text(
                                        text = "📩 طلب تأسيس محادثة مشفرة وارد من ${conversation.contactName}",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = customColors.textSecondary
                                    )
                                    Spacer(modifier = Modifier.height(10.dp))
                                    Row {
                                        Button(
                                            onClick = onAcceptHandshake,
                                            colors = ButtonDefaults.buttonColors(containerColor = customColors.sentBubble),
                                            shape = RoundedCornerShape(10.dp)
                                        ) {
                                            Text("قبول وتبادل المفاتيح")
                                        }
                                        Spacer(modifier = Modifier.width(8.dp))
                                        OutlinedButton(
                                            onClick = { showRejectConfirmDialog = true },
                                            shape = RoundedCornerShape(10.dp)
                                        ) {
                                            Text("رفض الطلب", color = MaterialTheme.colorScheme.error)
                                        }
                                    }
                                }
                            } else if (isIncomingAcceptedHandshake) {
                                Column(horizontalAlignment = Alignment.CenterHorizontally) {
                                    Text(
                                        text = "⏳ تم قبول الطلب وإرسال الرد، بانتظار تأكيد الطرف الآخر...",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = customColors.textSecondary
                                    )
                                    Spacer(modifier = Modifier.height(8.dp))
                                    Button(
                                        onClick = onOpenManualHandshake,
                                        colors = ButtonDefaults.buttonColors(containerColor = customColors.sentBubble),
                                        shape = RoundedCornerShape(10.dp)
                                    ) {
                                        Text("فتح المصافحة اليدوية")
                                    }
                                }
                            } else if (conversation.currentRequestId == null) {
                                ManualHandshakeWideStartButton(
                                    onClick = onOpenManualHandshake
                                )
                            } else {
                                Column(horizontalAlignment = Alignment.CenterHorizontally) {
                                    Text(
                                        text = "⏳ تم توليد طلب المصافحة، بانتظار إكمال الخطوات اليدوية...",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = customColors.textSecondary
                                    )
                                    Spacer(modifier = Modifier.height(8.dp))
                                    Button(
                                        onClick = onOpenManualHandshake,
                                        colors = ButtonDefaults.buttonColors(containerColor = customColors.sentBubble),
                                        shape = RoundedCornerShape(10.dp)
                                    ) {
                                        Text("فتح المصافحة اليدوية")
                                    }
                                }
                            }
                        }
                        HandshakeStatus.PENDING_CONFIRM_SEND -> {
                            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                                Text(
                                    text = "⏳ بانتظار مشاركة تأكيد المصافحة (CONFIRM) يدوياً...",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = customColors.textSecondary
                                )
                                Spacer(modifier = Modifier.height(8.dp))
                                Button(
                                    onClick = onOpenManualHandshake,
                                    colors = ButtonDefaults.buttonColors(containerColor = customColors.sentBubble),
                                    shape = RoundedCornerShape(10.dp)
                                ) {
                                    Text("فتح المصافحة اليدوية")
                                }
                            }
                        }
                        HandshakeStatus.AWAITING_ACK -> {
                            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                                Text(
                                    text = "⏳ بانتظار لصق إقرار الجاهزية (ACK) من الطرف الآخر...",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = customColors.textSecondary
                                )
                                Spacer(modifier = Modifier.height(8.dp))
                                Button(
                                    onClick = onOpenManualHandshake,
                                    colors = ButtonDefaults.buttonColors(containerColor = customColors.sentBubble),
                                    shape = RoundedCornerShape(10.dp)
                                ) {
                                    Text("فتح المصافحة اليدوية")
                                }
                            }
                        }
                        HandshakeStatus.KEY_CHANGED_ALERT -> {
                            Column(
                                horizontalAlignment = Alignment.CenterHorizontally,
                                modifier = Modifier.padding(8.dp)
                            ) {
                                Text(
                                    text = "⚠️ تحذير أمني خطير: تغيرت الهوية الرقمية للطرف الآخر!\nتم إيقاف وحظر إرسال الرسائل لحمايتك من التجسس.",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.error,
                                    textAlign = androidx.compose.ui.text.style.TextAlign.Center
                                )
                            }
                        }
                        HandshakeStatus.REJECTED -> {
                            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                                val rejectInfoText = if (remainingCooldown > 0) {
                                    val minutes = remainingCooldown / 60
                                    val seconds = remainingCooldown % 60
                                    String.format(
                                        Locale.getDefault(),
                                        "تم رفض الطلب. يمكنك إرسال طلب جديد بعد %02d:%02d",
                                        minutes,
                                        seconds
                                    )
                                } else {
                                    "تم رفض طلب الاتصال المشفر سابقاً. يمكنك إرسال طلب جديد الآن."
                                }
                                Text(
                                    text = rejectInfoText,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.error
                                )
                                Spacer(modifier = Modifier.height(8.dp))
                                Button(
                                    onClick = onInitiateHandshake,
                                    enabled = remainingCooldown == 0L,
                                    colors = ButtonDefaults.buttonColors(containerColor = customColors.sentBubble),
                                    shape = RoundedCornerShape(10.dp)
                                ) {
                                    Text("محاولة التأسيس مجدداً")
                                }
                            }
                        }
                        else -> {
                            ManualHandshakeWideStartButton(
                                onClick = onOpenManualHandshake
                            )
                        }
                    }
                }
            }
        },
        containerColor = MaterialTheme.colorScheme.background
    ) { paddingValues ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(paddingValues)
        ) {
            if (conversation.handshakeStatus == HandshakeStatus.READY &&
                conversation.handshakeMode == HandshakeMode.MANUAL &&
                hasManualAckPayload &&
                messages.isEmpty()
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 12.dp, vertical = 8.dp)
                        .clip(RoundedCornerShape(14.dp))
                        .background(customColors.securityBadgeBackground)
                        .border(1.5.dp, customColors.securityBadgeText, RoundedCornerShape(14.dp))
                        .padding(horizontal = 12.dp, vertical = 8.dp),
                    horizontalArrangement = androidx.compose.foundation.layout.Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = "🔑 الرمز الأخير للطرف الآخر:",
                        fontFamily = ThmanyahBlack,
                        fontSize = 12.sp,
                        color = customColors.textPrimary,
                        modifier = Modifier.weight(1f)
                    )
                    Button(
                        onClick = {
                            if (!manualAckPayload.isNullOrBlank()) {
                                val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                                clipboard.setPrimaryClip(ClipData.newPlainText("WASL Final Ack", manualAckPayload))
                                Toast.makeText(context, "تم نسخ الرمز الأخير", Toast.LENGTH_SHORT).show()
                            } else {
                                onOpenManualHandshake()
                            }
                        },
                        colors = ButtonDefaults.buttonColors(
                            containerColor = androidx.compose.ui.graphics.Color(0xFF0284C7),
                            contentColor = androidx.compose.ui.graphics.Color.White
                        ),
                        shape = RoundedCornerShape(10.dp)
                    ) {
                        Text("نسخ الرمز الأخير", fontFamily = ThmanyahBlack, fontSize = 11.sp)
                    }
                }
            }

            LazyColumn(
                state = listState,
                modifier = Modifier
                    .fillMaxSize()
                    .padding(vertical = 8.dp)
            ) {
                // Discrete System Security Bubble in center
                item {
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(vertical = 12.dp),
                        contentAlignment = Alignment.Center
                    ) {
                        Box(
                            modifier = Modifier
                                .clip(RoundedCornerShape(12.dp))
                                .background(customColors.securityBadgeBackground)
                                .padding(horizontal = 14.dp, vertical = 6.dp)
                        ) {
                            Text(
                                text = when {
                                    conversation.handshakeStatus == HandshakeStatus.READY && messages.isNotEmpty() ->
                                        "🔒 محادثة مشفرة"
                                    conversation.handshakeStatus == HandshakeStatus.READY ->
                                        "🔒 " + stringResource(R.string.handshake_completed)
                                    else ->
                                        "🔒 محادثة عبر شبكة الرسائل الخلوية - بدون إنترنت"
                                },
                                style = MaterialTheme.typography.labelSmall,
                                color = customColors.securityBadgeText,
                                fontSize = 11.sp
                            )
                        }
                    }
                }

                // Chat Messages Stream
                items(messages, key = { it.id }) { message ->
                    MessageBubble(
                        message = message,
                        onLongClick = { selectedMessageForAction = message }
                    )
                }
            }
        }
    }

    // Handshake Rejection Confirmation Dialog (Incoming requests only)
    if (showRejectConfirmDialog && isIncomingPendingHandshake) {
        HandshakeRejectionConfirmationDialog(
            contactName = conversation.contactName,
            onConfirmReject = {
                showRejectConfirmDialog = false
                onRejectHandshake()
            },
            onDismiss = { showRejectConfirmDialog = false }
        )
    }

    // High SMS parts confirmation dialog (> 10 SMS parts)
    if (showHighCostSmsWarning) {
        AlertDialog(
            onDismissRequest = { showHighCostSmsWarning = false },
            title = {
                Text(
                    text = "تنبيه استهلاك رسائل SMS",
                    fontFamily = ThmanyahBlack,
                    color = customColors.textPrimary
                )
            },
            text = {
                Text(
                    text = "هذه الرسالة طويلة وستُرسل كأكثر من 10 رسائل SMS مجزأة عبر شبكة الاتصالات. هل تود المتابعة وخصم الرصيد الخلوي؟",
                    style = MaterialTheme.typography.bodyMedium,
                    color = customColors.textSecondary
                )
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        showHighCostSmsWarning = false
                        dispatchSend()
                    }
                ) {
                    Text(
                        text = "متابعة الإرسال",
                        color = customColors.sentBubble,
                        style = MaterialTheme.typography.labelLarge
                    )
                }
            },
            dismissButton = {
                TextButton(onClick = { showHighCostSmsWarning = false }) {
                    Text(
                        text = "إلغاء",
                        color = customColors.textPrimary,
                        style = MaterialTheme.typography.labelLarge
                    )
                }
            },
            containerColor = MaterialTheme.colorScheme.surface
        )
    }

    // Long-press Message Action Dialog (Copy / Delete)
    selectedMessageForAction?.let { message ->
        AlertDialog(
            onDismissRequest = { selectedMessageForAction = null },
            title = {
                Text(
                    text = "خيارات الرسالة المشفرة",
                    fontFamily = ThmanyahBlack,
                    color = customColors.textPrimary
                )
            },
            text = {
                Column {
                    Text(
                        text = "المحتوى المفكوك: \"${message.content.take(30)}...\"",
                        style = MaterialTheme.typography.bodySmall,
                        color = customColors.textSecondary
                    )
                }
            },
            confirmButton = {
                val canResend = message.direction == MessageDirection.OUTGOING &&
                        message.status == MessageStatus.FAILED &&
                        conversation.handshakeStatus == HandshakeStatus.READY &&
                        !message.sessionPacketConvId.isNullOrBlank() &&
                        !message.handshakeRequestId.isNullOrBlank() &&
                        message.sessionPacketConvId == conversation.sharedPacketConvId &&
                        message.handshakeRequestId == conversation.currentRequestId
                Column(horizontalAlignment = Alignment.End) {
                    if (canResend) {
                        TextButton(
                            onClick = {
                                onResendMessage(message.id)
                                selectedMessageForAction = null
                            }
                        ) {
                            Text(
                                text = "إعادة الإرسال",
                                color = customColors.sentBubble,
                                style = MaterialTheme.typography.labelLarge
                            )
                        }
                    }
                    Row {
                        TextButton(
                            onClick = {
                                val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                                val clip = ClipData.newPlainText("Decrypted WASL Message", message.content)
                                clipboard.setPrimaryClip(clip)
                                Toast.makeText(context, "تم نسخ النص المفكوك", Toast.LENGTH_SHORT).show()
                                selectedMessageForAction = null
                            }
                        ) {
                            Text(
                                text = "نسخ النص",
                                color = customColors.sentBubble,
                                style = MaterialTheme.typography.labelLarge
                            )
                        }

                        TextButton(
                            onClick = {
                                onDeleteMessage(message.id)
                                selectedMessageForAction = null
                            }
                        ) {
                            Text(
                                text = "مسح محلياً",
                                color = MaterialTheme.colorScheme.error,
                                style = MaterialTheme.typography.labelLarge
                            )
                        }
                    }
                }
            },
            dismissButton = {
                TextButton(onClick = { selectedMessageForAction = null }) {
                    Text(
                        text = stringResource(R.string.return_button),
                        color = customColors.textPrimary,
                        style = MaterialTheme.typography.labelLarge
                    )
                }
            },
            containerColor = MaterialTheme.colorScheme.surface
        )
    }

    // SIM Selection Bottom Sheet / Dialog
    if (showSimDialog) {
        SimSelectionDialog(
            availableSims = availableSims,
            selectedSubId = currentSubId,
            onSimSelected = { subId ->
                onSelectSim(subId)
                showSimDialog = false
            },
            onDismiss = { showSimDialog = false }
        )
    }
}

@Composable
private fun ManualHandshakeWideStartButton(
    onClick: () -> Unit
) {
    val customColors = LocalWaslColors.current
    Button(
        onClick = onClick,
        colors = ButtonDefaults.buttonColors(
            containerColor = customColors.sentBubble,
            contentColor = androidx.compose.ui.graphics.Color.White
        ),
        shape = RoundedCornerShape(14.dp),
        modifier = Modifier
            .fillMaxWidth()
            .height(50.dp)
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.Center
        ) {
            Icon(
                imageVector = Icons.Default.Lock,
                contentDescription = null,
                modifier = Modifier.size(18.dp)
            )
            Spacer(modifier = Modifier.width(8.dp))
            Text(
                text = "بدء المصافحة اليدوية",
                fontFamily = ThmanyahBlack,
                fontSize = 14.sp
            )
        }
    }
}
