package com.wasl.secure.presentation.chats.components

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
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.focus.onFocusChanged
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.wasl.secure.core.theme.LocalWaslColors
import com.wasl.secure.core.theme.ThmanyahBlack
import com.wasl.secure.core.theme.WaslAmberPending
import com.wasl.secure.core.theme.WaslTealPrimary
import com.wasl.secure.core.util.YemenPhoneUtils
import com.wasl.secure.domain.model.HandshakeMode

@Composable
fun NewChatDialog(
    onDismiss: () -> Unit,
    onPickFromContacts: () -> Unit,
    onStartChat: (name: String, phone: String, handshakeMode: HandshakeMode) -> Unit
) {
    val context = LocalContext.current
    val customColors = LocalWaslColors.current
    var name by remember { mutableStateOf("") }
    var nameEditedByUser by remember { mutableStateOf(false) }
    var localDigits by remember { mutableStateOf("") }
    var nameFocused by remember { mutableStateOf(false) }
    var phoneFocused by remember { mutableStateOf(false) }

    val nameBorderColor = if (nameFocused || name.isNotBlank()) WaslAmberPending else customColors.inputBorder
    val phoneBorderColor = if (phoneFocused || localDigits.isNotEmpty()) WaslAmberPending else customColors.inputBorder

    val normalizedPhone = YemenPhoneUtils.normalize("+967$localDigits")
    val isValid = localDigits.length >= 9 && normalizedPhone.length >= 10

    LaunchedEffect(localDigits) {
        if (!nameEditedByUser) {
            if (localDigits.length == 9) {
                name = YemenPhoneUtils.lookupContactDisplayName(context, normalizedPhone).orEmpty()
            } else {
                name = ""
            }
        }
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = {
            Text(
                text = "بدء محادثة مشفرة جديدة",
                fontFamily = ThmanyahBlack,
                color = customColors.textPrimary
            )
        },
        text = {
            Column(modifier = Modifier.fillMaxWidth()) {
                Text(
                    text = "اختر جهة اتصال من هاتفك أو أدخل الرقم المباشر:",
                    style = MaterialTheme.typography.bodySmall,
                    color = customColors.textSecondary
                )

                Spacer(modifier = Modifier.height(14.dp))

                OutlinedButton(
                    onClick = onPickFromContacts,
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(12.dp),
                    border = BorderStroke(2.dp, customColors.securityBadgeText),
                    colors = ButtonDefaults.outlinedButtonColors(
                        containerColor = customColors.securityBadgeText.copy(alpha = 0.14f)
                    )
                ) {
                    Text(
                        text = "📖 اختيار من جهات الاتصال",
                        fontFamily = ThmanyahBlack,
                        fontSize = 13.sp,
                        color = customColors.securityBadgeText
                    )
                }

                Spacer(modifier = Modifier.height(14.dp))

                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(14.dp))
                        .background(MaterialTheme.colorScheme.background)
                        .border(1.dp, customColors.divider, RoundedCornerShape(14.dp))
                        .padding(10.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    // Contact Name Input (2.dp border, amber when focused or non-blank)
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(12.dp))
                            .background(customColors.receivedBubble.copy(alpha = 0.65f))
                            .border(2.dp, nameBorderColor, RoundedCornerShape(12.dp))
                            .padding(horizontal = 12.dp, vertical = 11.dp)
                    ) {
                        if (name.isEmpty()) {
                            Text(
                                text = "اسم جهة الاتصال (اختياري)",
                                style = MaterialTheme.typography.bodySmall,
                                color = customColors.textTertiary
                            )
                        }
                        BasicTextField(
                            value = name,
                            onValueChange = {
                                name = it
                                nameEditedByUser = it.isNotBlank()
                            },
                            singleLine = true,
                            textStyle = MaterialTheme.typography.bodyMedium.copy(
                                color = customColors.textPrimary
                            ),
                            cursorBrush = SolidColor(WaslAmberPending),
                            modifier = Modifier
                                .fillMaxWidth()
                                .onFocusChanged { nameFocused = it.isFocused }
                        )
                    }

                    // Fixed +967 Prefix Phone Input (2.dp border, amber when focused or non-empty)
                    CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(12.dp))
                                .background(customColors.receivedBubble.copy(alpha = 0.65f))
                                .border(2.dp, phoneBorderColor, RoundedCornerShape(12.dp)),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Box(
                                modifier = Modifier
                                    .background(WaslTealPrimary.copy(alpha = 0.18f))
                                    .padding(horizontal = 12.dp, vertical = 11.dp)
                            ) {
                                Text(
                                    text = "+967",
                                    fontFamily = FontFamily.Monospace,
                                    fontWeight = FontWeight.Bold,
                                    fontSize = 13.sp,
                                    color = customColors.securityBadgeText
                                )
                            }
                            Box(
                                modifier = Modifier
                                    .weight(1f)
                                    .padding(horizontal = 10.dp, vertical = 11.dp)
                            ) {
                                if (localDigits.isEmpty()) {
                                    Text(
                                        text = "7xxxxxxxx",
                                        fontFamily = FontFamily.Monospace,
                                        fontSize = 13.sp,
                                        color = customColors.textTertiary
                                    )
                                }
                                BasicTextField(
                                    value = localDigits,
                                    onValueChange = { input ->
                                        localDigits = input.filter { it.isDigit() }.take(9)
                                    },
                                    singleLine = true,
                                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Phone),
                                    textStyle = MaterialTheme.typography.bodyMedium.copy(
                                        fontFamily = FontFamily.Monospace,
                                        color = customColors.textPrimary
                                    ),
                                    cursorBrush = SolidColor(WaslAmberPending),
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .onFocusChanged { phoneFocused = it.isFocused }
                                )
                            }
                        }
                    }
                }
            }
        },
        confirmButton = {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.Center
            ) {
                Button(
                    onClick = {
                        if (isValid) {
                            val effectiveName = if (name.isNotBlank()) name else normalizedPhone
                            onStartChat(effectiveName, normalizedPhone, HandshakeMode.MANUAL)
                            onDismiss()
                        }
                    },
                    enabled = isValid,
                    colors = ButtonDefaults.buttonColors(
                        containerColor = customColors.sentBubble,
                        disabledContainerColor = customColors.sentBubble.copy(alpha = 0.35f)
                    ),
                    shape = RoundedCornerShape(12.dp)
                ) {
                    Text(
                        text = "بدء المحادثة",
                        fontFamily = ThmanyahBlack
                    )
                }
            }
        },
        containerColor = MaterialTheme.colorScheme.surface
    )
}
