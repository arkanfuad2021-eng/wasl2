package com.wasl.secure.presentation.handshake

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.widget.Toast
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInVertically
import androidx.compose.animation.slideOutVertically
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.relocation.BringIntoViewRequester
import androidx.compose.foundation.relocation.bringIntoViewRequester
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.focus.onFocusEvent
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.wasl.secure.core.protocol.HandshakePacketCodec
import com.wasl.secure.core.theme.LocalWaslColors
import com.wasl.secure.core.theme.ThmanyahBlack
import com.wasl.secure.core.theme.WaslAmberPending
import com.wasl.secure.core.theme.WaslEmeraldActive
import com.wasl.secure.core.theme.WaslTealPrimary
import kotlinx.coroutines.launch

data class ManualHandshakeStageInfo(
    val stageKey: String,
    val completedSteps: Int,
    val activeStep: Int,
    val outgoingStepNumber: Int?,
    val outgoingTag: String?,
    val incomingStepNumber: Int,
    val incomingTag: String,
    val pasteTitle: String,
    val pasteButtonLabel: String,
    val guidance: String,
    val isReady: Boolean = false
)

private data class StepTagMeta(val num: Int, val shortTag: String)

private val MANUAL_STEP_TAGS = listOf(
    StepTagMeta(1, "طلب البدء"),
    StepTagMeta(2, "رد القبول"),
    StepTagMeta(3, "التأكيد"),
    StepTagMeta(4, "الإقرار")
)

/**
 * Bottom sheet for MANUAL handshake mode:
 * - Shows a 4-step Arabic progress indicator with color-coded completed/active/pending stages.
 * - Displays numbered outgoing/incoming blocks with mutual accordion collapse and upward fade transitions.
 * - Supports quick paste and IME keyboard padding + BringIntoViewRequester so the input field stays visible.
 */
@OptIn(ExperimentalMaterial3Api::class, ExperimentalFoundationApi::class)
@Composable
fun ManualHandshakeBottomSheet(
    contactName: String,
    outgoingPacketLabel: String?,
    outgoingPayload: String?,
    secondaryPacketLabel: String? = null,
    secondaryPayload: String? = null,
    stageInfo: ManualHandshakeStageInfo? = null,
    onSubmitIncomingPacket: (String) -> Unit,
    onDismiss: () -> Unit
) {
    val context = LocalContext.current
    val customColors = LocalWaslColors.current
    val coroutineScope = rememberCoroutineScope()
    val bringIntoViewRequester = remember { BringIntoViewRequester() }

    val stageKey = stageInfo?.stageKey ?: "${outgoingPacketLabel.orEmpty()}_${!outgoingPayload.isNullOrBlank()}"
    var incomingText by remember(stageKey) { mutableStateOf("") }
    var parseError by remember(stageKey) { mutableStateOf<String?>(null) }
    var outgoingExpanded by remember(stageKey) { mutableStateOf(true) }
    var incomingExpanded by remember(stageKey) { mutableStateOf(outgoingPayload.isNullOrBlank()) }

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        containerColor = MaterialTheme.colorScheme.surface
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .navigationBarsPadding()
                .imePadding()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 18.dp, vertical = 10.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = "المصافحة اليدوية مع $contactName",
                    fontFamily = ThmanyahBlack,
                    fontSize = 16.sp,
                    color = customColors.textPrimary,
                    modifier = Modifier.weight(1f),
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                TextButton(onClick = onDismiss) {
                    Text("إغلاق", color = customColors.textSecondary)
                }
            }

            if (stageInfo != null) {
                ManualHandshakeStepper(stageInfo = stageInfo)
            }

            AnimatedContent(
                targetState = stageKey,
                transitionSpec = {
                    (fadeIn(tween(240)) + slideInVertically(tween(240)) { it / 4 }) togetherWith
                        (fadeOut(tween(180)) + slideOutVertically(tween(180)) { -it / 4 })
                },
                label = "manual_handshake_stage"
            ) { _ ->
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    if (!outgoingPayload.isNullOrBlank()) {
                        val outNum = stageInfo?.outgoingStepNumber
                        val outTag = stageInfo?.outgoingTag ?: outgoingPacketLabel ?: "الحزمة الصادرة"
                        val outBadgeText = if (outNum != null) "صادر ($outNum) ⬆" else "صادر ⬆"

                        if (outgoingExpanded) {
                            OutgoingPacketCopyBlock(
                                badgeText = outBadgeText,
                                title = outTag,
                                payload = outgoingPayload,
                                copySuccessMessage = "تم نسخ «$outTag»"
                            )
                        } else {
                            CollapsedStagePill(
                                badgeText = outBadgeText,
                                badgeColor = WaslTealPrimary,
                                badgeTextColor = Color.White,
                                title = outTag,
                                titleColor = customColors.securityBadgeText,
                                containerColor = customColors.securityBadgeBackground,
                                borderColor = customColors.securityBadgeBorder,
                                onClick = {
                                    outgoingExpanded = true
                                    incomingExpanded = false
                                }
                            )
                        }
                    }

                    if (!secondaryPayload.isNullOrBlank()) {
                        OutgoingPacketCopyBlock(
                            badgeText = "إقرار ⬆",
                            title = secondaryPacketLabel ?: "حزمة إقرار الجاهزية المحفوظة:",
                            payload = secondaryPayload,
                            copySuccessMessage = "تم نسخ حزمة إقرار الجاهزية"
                        )
                    }

                    if (stageInfo == null || !stageInfo.isReady) {
                        val inNum = stageInfo?.incomingStepNumber ?: 1
                        val inTag = stageInfo?.incomingTag ?: "الحزمة الواردة"
                        val inBadgeText = if (stageInfo != null) "وارد ($inNum) ⬇" else "وارد ⬇"
                        val pasteTitle = stageInfo?.pasteTitle ?: "لصق الحزمة الواردة من الطرف الآخر:"
                        val pasteBtnLabel = stageInfo?.pasteButtonLabel ?: "معالجة الحزمة"

                        if (incomingExpanded) {
                            Column(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clip(RoundedCornerShape(14.dp))
                                    .background(WaslAmberPending.copy(alpha = 0.08f))
                                    .border(1.5.dp, WaslAmberPending.copy(alpha = 0.55f), RoundedCornerShape(14.dp))
                                    .padding(12.dp),
                                verticalArrangement = Arrangement.spacedBy(10.dp)
                            ) {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Row(
                                        modifier = Modifier.weight(1f),
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                                    ) {
                                        Box(
                                            modifier = Modifier
                                                .clip(RoundedCornerShape(6.dp))
                                                .background(WaslAmberPending)
                                                .padding(horizontal = 6.dp, vertical = 2.dp)
                                        ) {
                                            Text(
                                                text = inBadgeText,
                                                fontFamily = ThmanyahBlack,
                                                fontSize = 10.sp,
                                                color = Color(0xFF111827)
                                            )
                                        }
                                        Text(
                                            text = pasteTitle,
                                            style = MaterialTheme.typography.labelMedium,
                                            color = customColors.textPrimary,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis
                                        )
                                    }

                                    Row(verticalAlignment = Alignment.CenterVertically) {
                                        OutlinedButton(
                                            onClick = {
                                                val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                                                val clipText = clipboard.primaryClip?.getItemAt(0)?.coerceToText(context)?.toString().orEmpty()
                                                if (clipText.isNotBlank()) {
                                                    incomingText = clipText.trim()
                                                    parseError = null
                                                } else {
                                                    Toast.makeText(context, "الحافظة فارغة", Toast.LENGTH_SHORT).show()
                                                }
                                            },
                                            shape = RoundedCornerShape(8.dp),
                                            border = BorderStroke(1.dp, WaslAmberPending.copy(alpha = 0.6f))
                                        ) {
                                            Text("لصق سريع", fontSize = 11.sp, color = WaslAmberPending)
                                        }
                                        if (!outgoingPayload.isNullOrBlank()) {
                                            TextButton(onClick = {
                                                incomingExpanded = false
                                                outgoingExpanded = true
                                            }) {
                                                Text("▲", color = customColors.textSecondary)
                                            }
                                        }
                                    }
                                }

                                CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                                    OutlinedTextField(
                                        value = incomingText,
                                        onValueChange = {
                                            incomingText = it
                                            parseError = null
                                        },
                                        placeholder = { Text("WASL1:...") },
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .bringIntoViewRequester(bringIntoViewRequester)
                                            .onFocusEvent { focusState ->
                                                if (focusState.isFocused) {
                                                    coroutineScope.launch {
                                                        bringIntoViewRequester.bringIntoView()
                                                    }
                                                }
                                            },
                                        shape = RoundedCornerShape(12.dp),
                                        minLines = 2,
                                        maxLines = 4,
                                        isError = parseError != null
                                    )
                                }

                                if (parseError != null) {
                                    Text(
                                        text = parseError!!,
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.error
                                    )
                                }

                                Button(
                                    onClick = {
                                        val trimmed = incomingText.trim()
                                        if (HandshakePacketCodec.decode(trimmed) == null) {
                                            parseError = "صيغة حزمة المصافحة غير صالحة أو تالفة"
                                        } else {
                                            onSubmitIncomingPacket(trimmed)
                                            incomingText = ""
                                            if (stageInfo == null) {
                                                onDismiss()
                                            }
                                        }
                                    },
                                    enabled = incomingText.isNotBlank(),
                                    colors = ButtonDefaults.buttonColors(containerColor = customColors.sentBubble),
                                    shape = RoundedCornerShape(10.dp),
                                    modifier = Modifier.fillMaxWidth()
                                ) {
                                    Text(pasteBtnLabel, fontFamily = ThmanyahBlack)
                                }
                            }
                        } else {
                            CollapsedStagePill(
                                badgeText = inBadgeText,
                                badgeColor = WaslAmberPending,
                                badgeTextColor = Color(0xFF111827),
                                title = "لصق «$inTag»",
                                titleColor = customColors.textPrimary,
                                containerColor = WaslAmberPending.copy(alpha = 0.08f),
                                borderColor = WaslAmberPending.copy(alpha = 0.55f),
                                onClick = {
                                    incomingExpanded = true
                                    if (!outgoingPayload.isNullOrBlank()) {
                                        outgoingExpanded = false
                                    }
                                }
                            )
                        }
                    }
                }
            }

            Spacer(modifier = Modifier.height(8.dp))
        }
    }
}

@Composable
private fun ManualHandshakeStepper(stageInfo: ManualHandshakeStageInfo) {
    val customColors = LocalWaslColors.current
    val remaining = (4 - stageInfo.completedSteps).coerceAtLeast(0)

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(14.dp))
            .background(MaterialTheme.colorScheme.background)
            .border(1.dp, customColors.divider, RoundedCornerShape(14.dp))
            .padding(10.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                text = "المراحل المنجزة: ${stageInfo.completedSteps} من 4",
                fontFamily = ThmanyahBlack,
                fontSize = 12.sp,
                color = customColors.textPrimary
            )
            Text(
                text = if (remaining == 0) "مكتمل ✓" else "متبقي $remaining ${if (remaining == 1) "خطوة" else "خطوات"}",
                fontFamily = ThmanyahBlack,
                fontSize = 12.sp,
                color = if (remaining == 0) WaslEmeraldActive else WaslAmberPending
            )
        }

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            MANUAL_STEP_TAGS.forEach { step ->
                val isDone = step.num <= stageInfo.completedSteps
                val isCurrent = step.num == stageInfo.activeStep
                val bgColor = when {
                    isDone -> WaslEmeraldActive.copy(alpha = 0.14f)
                    isCurrent -> WaslAmberPending.copy(alpha = 0.14f)
                    else -> MaterialTheme.colorScheme.surface
                }
                val borderColor = when {
                    isDone -> WaslEmeraldActive
                    isCurrent -> WaslAmberPending
                    else -> customColors.divider
                }
                val textColor = when {
                    isDone -> WaslEmeraldActive
                    isCurrent -> WaslAmberPending
                    else -> customColors.textTertiary
                }
                val prefix = if (isDone) "✓" else "${step.num}"

                Box(
                    modifier = Modifier
                        .weight(1f)
                        .clip(RoundedCornerShape(8.dp))
                        .background(bgColor)
                        .border(1.dp, borderColor, RoundedCornerShape(8.dp))
                        .padding(vertical = 6.dp, horizontal = 4.dp),
                    contentAlignment = Alignment.Center
                ) {
                    Text(
                        text = "$prefix. ${step.shortTag}",
                        fontFamily = ThmanyahBlack,
                        fontSize = 10.sp,
                        color = textColor,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }
        }

        Text(
            text = stageInfo.guidance,
            style = MaterialTheme.typography.bodySmall,
            color = customColors.textSecondary
        )
    }
}

@Composable
private fun CollapsedStagePill(
    badgeText: String,
    badgeColor: Color,
    badgeTextColor: Color,
    title: String,
    titleColor: Color,
    containerColor: Color,
    borderColor: Color,
    onClick: () -> Unit
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .alpha(0.72f)
            .clip(RoundedCornerShape(14.dp))
            .background(containerColor)
            .border(1.5.dp, borderColor, RoundedCornerShape(14.dp))
            .clickable(onClick = onClick)
            .padding(horizontal = 12.dp, vertical = 10.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Row(
            modifier = Modifier.weight(1f),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Box(
                modifier = Modifier
                    .clip(RoundedCornerShape(6.dp))
                    .background(badgeColor)
                    .padding(horizontal = 6.dp, vertical = 2.dp)
            ) {
                Text(
                    text = badgeText,
                    fontFamily = ThmanyahBlack,
                    fontSize = 10.sp,
                    color = badgeTextColor
                )
            }
            Text(
                text = title,
                fontFamily = ThmanyahBlack,
                fontSize = 12.sp,
                color = titleColor,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
        Text(
            text = "اضغط للفتح ▼",
            fontFamily = ThmanyahBlack,
            fontSize = 11.sp,
            color = titleColor
        )
    }
}

@Composable
private fun OutgoingPacketCopyBlock(
    badgeText: String,
    title: String,
    payload: String,
    copySuccessMessage: String
) {
    val context = LocalContext.current
    val customColors = LocalWaslColors.current

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(14.dp))
            .background(customColors.securityBadgeBackground)
            .border(1.5.dp, customColors.securityBadgeBorder, RoundedCornerShape(14.dp))
            .padding(12.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Row(
                modifier = Modifier.weight(1f),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                Box(
                    modifier = Modifier
                        .clip(RoundedCornerShape(6.dp))
                        .background(WaslTealPrimary)
                        .padding(horizontal = 6.dp, vertical = 2.dp)
                ) {
                    Text(
                        text = badgeText,
                        fontFamily = ThmanyahBlack,
                        fontSize = 10.sp,
                        color = Color.White
                    )
                }
                Text(
                    text = title,
                    fontFamily = ThmanyahBlack,
                    fontSize = 12.sp,
                    color = customColors.securityBadgeText,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }

            Button(
                onClick = {
                    val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                    clipboard.setPrimaryClip(ClipData.newPlainText("WASL Handshake Packet", payload))
                    Toast.makeText(context, copySuccessMessage, Toast.LENGTH_SHORT).show()
                },
                colors = ButtonDefaults.buttonColors(containerColor = WaslTealPrimary),
                shape = RoundedCornerShape(8.dp)
            ) {
                Icon(
                    imageVector = Icons.Default.ContentCopy,
                    contentDescription = null,
                    modifier = Modifier.size(14.dp)
                )
                Spacer(modifier = Modifier.width(6.dp))
                Text("نسخ", fontFamily = ThmanyahBlack, fontSize = 11.sp)
            }
        }

        Box(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(10.dp))
                .background(MaterialTheme.colorScheme.background)
                .padding(10.dp)
        ) {
            CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                Text(
                    text = payload,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 11.sp,
                    color = customColors.textPrimary
                )
            }
        }
    }
}
