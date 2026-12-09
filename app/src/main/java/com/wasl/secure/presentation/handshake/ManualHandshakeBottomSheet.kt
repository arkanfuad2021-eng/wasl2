package com.wasl.secure.presentation.handshake

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.widget.Toast
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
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
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.wasl.secure.core.protocol.HandshakePacketCodec
import com.wasl.secure.core.theme.LocalWaslColors
import com.wasl.secure.core.theme.ThmanyahBlack

/**
 * Bottom sheet for MANUAL handshake mode:
 * - Displays the current outgoing handshake packet (INIT, RESP, CONF, ACK, or REJ) for copying.
 * - Accepts an incoming peer handshake packet (WASL1:...) and validates its format before routing
 *   to the exact same HandshakeSessionCoordinator engine used by AUTO_SMS.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ManualHandshakeBottomSheet(
    contactName: String,
    outgoingPacketLabel: String?,
    outgoingPayload: String?,
    secondaryPacketLabel: String? = null,
    secondaryPayload: String? = null,
    onSubmitIncomingPacket: (String) -> Unit,
    onDismiss: () -> Unit
) {
    val context = LocalContext.current
    val customColors = LocalWaslColors.current
    var incomingText by remember { mutableStateOf("") }
    var parseError by remember { mutableStateOf<String?>(null) }

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        containerColor = MaterialTheme.colorScheme.surface
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .navigationBarsPadding()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 20.dp, vertical = 12.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Text(
                text = "المصافحة اليدوية مع $contactName",
                fontFamily = ThmanyahBlack,
                fontSize = 17.sp,
                color = customColors.textPrimary
            )

            Text(
                text = "يستخدم الوضع اليدوي نفس التشفير والتحقق التلقائي، مع تبادل حزم المصافحة عبر النسخ واللصق.",
                style = MaterialTheme.typography.bodySmall,
                color = customColors.textSecondary
            )

            if (!outgoingPayload.isNullOrBlank()) {
                OutgoingPacketCopyBlock(
                    label = outgoingPacketLabel ?: "الحزمة الصادرة الجاهزة للإرسال:",
                    payload = outgoingPayload,
                    copySuccessMessage = "تم نسخ الحزمة الصادرة"
                )
            }

            if (!secondaryPayload.isNullOrBlank()) {
                OutgoingPacketCopyBlock(
                    label = secondaryPacketLabel ?: "حزمة ACK السابقة المحفوظة:",
                    payload = secondaryPayload,
                    copySuccessMessage = "تم نسخ حزمة ACK السابقة"
                )
            }

            Text(
                text = "لصق حزمة المصافحة الواردة من الطرف الآخر:",
                style = MaterialTheme.typography.labelMedium,
                color = customColors.textPrimary
            )

            CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                OutlinedTextField(
                    value = incomingText,
                    onValueChange = {
                        incomingText = it
                        parseError = null
                    },
                    placeholder = { Text("WASL1:...") },
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(12.dp),
                    minLines = 3,
                    maxLines = 5,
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

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.End,
                verticalAlignment = Alignment.CenterVertically
            ) {
                TextButton(onClick = onDismiss) {
                    Text("إغلاق", color = customColors.textSecondary)
                }
                Spacer(modifier = Modifier.width(8.dp))
                Button(
                    onClick = {
                        val trimmed = incomingText.trim()
                        if (HandshakePacketCodec.decode(trimmed) == null) {
                            parseError = "صيغة حزمة المصافحة غير صالحة أو تالفة"
                        } else {
                            onSubmitIncomingPacket(trimmed)
                            incomingText = ""
                            onDismiss()
                        }
                    },
                    enabled = incomingText.isNotBlank(),
                    colors = ButtonDefaults.buttonColors(containerColor = customColors.sentBubble),
                    shape = RoundedCornerShape(10.dp)
                ) {
                    Text("معالجة الحزمة")
                }
            }

            Spacer(modifier = Modifier.height(8.dp))
        }
    }
}

@Composable
private fun OutgoingPacketCopyBlock(
    label: String,
    payload: String,
    copySuccessMessage: String
) {
    val context = LocalContext.current
    val customColors = LocalWaslColors.current

    Text(
        text = label,
        style = MaterialTheme.typography.labelMedium,
        color = customColors.textPrimary
    )

    Box(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(12.dp))
            .background(customColors.sentBubble.copy(alpha = 0.08f))
            .border(1.dp, customColors.divider, RoundedCornerShape(12.dp))
            .padding(12.dp)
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

    OutlinedButton(
        onClick = {
            val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
            clipboard.setPrimaryClip(ClipData.newPlainText("WASL Handshake Packet", payload))
            Toast.makeText(context, copySuccessMessage, Toast.LENGTH_SHORT).show()
        },
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(12.dp),
        border = BorderStroke(1.dp, customColors.divider)
    ) {
        Icon(
            imageVector = Icons.Default.ContentCopy,
            contentDescription = null,
            modifier = Modifier.size(16.dp),
            tint = customColors.sentBubble
        )
        Spacer(modifier = Modifier.width(8.dp))
        Text(
            text = "نسخ الحزمة",
            fontFamily = ThmanyahBlack,
            fontSize = 13.sp,
            color = customColors.sentBubble
        )
    }
}
