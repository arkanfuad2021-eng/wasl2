package com.wasl.secure

import android.Manifest
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.ContactsContract
import android.provider.Settings
import android.telephony.SmsManager
import android.util.Base64
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLifecycleOwner
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.ContextCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.navigation.NavType
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.rememberNavController
import androidx.navigation.navArgument
import androidx.room.withTransaction
import com.wasl.secure.core.preferences.WaslPreferences
import com.wasl.secure.core.theme.LocalWaslColors
import com.wasl.secure.core.theme.ThmanyahBlack
import com.wasl.secure.core.theme.WaslTheme
import com.wasl.secure.core.protocol.HandshakePacketCodec
import com.wasl.secure.domain.model.HandshakeMode
import com.wasl.secure.presentation.handshake.ManualHandshakeBottomSheet
import com.wasl.secure.presentation.handshake.ManualHandshakeStageInfo
import com.wasl.secure.core.util.YemenPhoneUtils
import com.wasl.secure.data.local.entity.ConversationEntity
import com.wasl.secure.data.local.entity.HandshakeEntity
import com.wasl.secure.data.local.entity.MessageEntity
import com.wasl.secure.domain.model.Conversation
import com.wasl.secure.domain.model.HandshakeStatus
import com.wasl.secure.domain.model.Message
import com.wasl.secure.domain.model.MessageDirection
import com.wasl.secure.domain.model.MessageStatus
import com.wasl.secure.domain.model.SimInfo
import com.wasl.secure.domain.usecase.RetrySendMessageUseCase
import com.wasl.secure.domain.usecase.SendMessageUseCase
import com.wasl.secure.domain.usecase.SimUnavailableFallbackException
import com.wasl.secure.presentation.chats.ChatsListScreen
import com.wasl.secure.presentation.chats.components.NewChatDialog
import com.wasl.secure.presentation.conversation.ConversationScreen
import com.wasl.secure.presentation.details.ConversationDetailsScreen
import com.wasl.secure.presentation.navigation.Screen
import com.wasl.secure.presentation.settings.SettingsScreen
import com.wasl.secure.telephony.NotificationHelper
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.UUID

class MainActivity : ComponentActivity() {

    private val notificationConversationId = mutableStateOf<String?>(null)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        notificationConversationId.value = intent?.getStringExtra("conversationId")

        setContent {
            val preferences = remember { WaslPreferences(applicationContext) }
            var isDarkTheme by remember { mutableStateOf(preferences.isDarkTheme()) }

            WaslTheme(darkTheme = isDarkTheme) {
                WaslAppNavigation(
                    isDarkTheme = isDarkTheme,
                    onDarkThemeChange = { enabled ->
                        isDarkTheme = enabled
                        preferences.setDarkTheme(enabled)
                    },
                    preferences = preferences,
                    pendingNotificationConvId = notificationConversationId.value,
                    onNotificationConvHandled = { notificationConversationId.value = null }
                )
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        notificationConversationId.value = intent.getStringExtra("conversationId")
    }
}

@Composable
fun WaslAppNavigation(
    isDarkTheme: Boolean,
    onDarkThemeChange: (Boolean) -> Unit,
    preferences: WaslPreferences,
    pendingNotificationConvId: String? = null,
    onNotificationConvHandled: () -> Unit = {}
) {
    val context = LocalContext.current
    val app = context.applicationContext as WaslApplication
    val scope = rememberCoroutineScope()
    val navController = rememberNavController()
    val customColors = LocalWaslColors.current

    var warnHighSmsParts by remember { mutableStateOf(preferences.isWarnHighSmsPartsEnabled()) }
    var hideNotificationContent by remember { mutableStateOf(preferences.isHideNotificationContentEnabled()) }
    var defaultGlobalSubId by remember { mutableStateOf(preferences.getDefaultGlobalSubId()) }

    // Check runtime permissions and refresh upon returning from system settings
    var hasPermissions by remember {
        mutableStateOf(checkRequiredPermissions(context))
    }
    var hasPhoneStatePermission by remember {
        mutableStateOf(app.simCardManager.hasPhoneStatePermission())
    }
    var allPermissionsGranted by remember {
        mutableStateOf(checkAllAppPermissions(context))
    }

    var simRefreshTick by remember { mutableStateOf(0) }

    val lifecycleOwner = LocalLifecycleOwner.current
    DisposableEffect(lifecycleOwner) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_RESUME) {
                hasPermissions = checkRequiredPermissions(context)
                hasPhoneStatePermission = app.simCardManager.hasPhoneStatePermission()
                allPermissionsGranted = checkAllAppPermissions(context)
                simRefreshTick++
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }

    val permissionsToRequest = remember {
        val list = mutableListOf(
            Manifest.permission.SEND_SMS,
            Manifest.permission.RECEIVE_SMS,
            Manifest.permission.READ_PHONE_STATE,
            Manifest.permission.READ_CONTACTS
        )
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            list.add(Manifest.permission.POST_NOTIFICATIONS)
        }
        list.toTypedArray()
    }

    val permissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestMultiplePermissions()
    ) { results ->
        val smsGranted = results[Manifest.permission.SEND_SMS] == true &&
                results[Manifest.permission.RECEIVE_SMS] == true
        hasPermissions = smsGranted
        hasPhoneStatePermission = app.simCardManager.hasPhoneStatePermission()
        allPermissionsGranted = checkAllAppPermissions(context)
    }

    if (app.isSecurityLockdown) {
        // Critical Security Lockdown Screen (Identity Key Lost / Inaccessible)
        Box(
            modifier = Modifier
                .fillMaxSize()
                .background(MaterialTheme.colorScheme.background)
                .padding(24.dp),
            contentAlignment = Alignment.Center
        ) {
            Column(
                horizontalAlignment = Alignment.CenterHorizontally,
                modifier = Modifier.fillMaxWidth()
            ) {
                Box(
                    modifier = Modifier
                        .size(80.dp)
                        .clip(RoundedCornerShape(24.dp))
                        .background(MaterialTheme.colorScheme.error.copy(alpha = 0.12f)),
                    contentAlignment = Alignment.Center
                ) {
                    Text(text = "⚠️", fontSize = 36.sp)
                }

                Spacer(modifier = Modifier.height(24.dp))

                Text(
                    text = "إغلاق أمني: تعذر الوصول لمفتاح الهوية",
                    fontFamily = ThmanyahBlack,
                    fontSize = 20.sp,
                    color = MaterialTheme.colorScheme.error,
                    textAlign = TextAlign.Center
                )

                Spacer(modifier = Modifier.height(12.dp))

                Text(
                    text = "تعذر الوصول إلى مفتاح الهوية المحمي في عتاد الجهاز (Android Keystore).\n\nلحمايتك من انتحال الهوية وتزوير التوقيعات الرقمية، تم إيقاف التطبيق أمنياً. يُمنع توليد مفاتيح جديدة بصمت.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = customColors.textSecondary,
                    textAlign = TextAlign.Center,
                    lineHeight = 22.sp
                )
            }
        }
        return
    }

    if (!hasPermissions) {
        // Permissions Onboarding Screen
        Box(
            modifier = Modifier
                .fillMaxSize()
                .background(MaterialTheme.colorScheme.background)
                .padding(24.dp),
            contentAlignment = Alignment.Center
        ) {
            Column(
                horizontalAlignment = Alignment.CenterHorizontally,
                modifier = Modifier.fillMaxWidth()
            ) {
                Box(
                    modifier = Modifier
                        .size(88.dp)
                        .clip(RoundedCornerShape(24.dp))
                        .background(
                            if (isDarkTheme) Color(0xFFF1F5F9)
                            else customColors.sentBubble.copy(alpha = 0.08f)
                        )
                        .padding(10.dp),
                    contentAlignment = Alignment.Center
                ) {
                    Image(
                        painter = painterResource(id = R.drawable.wasl_logo_mark),
                        contentDescription = "شعار وَصْل",
                        modifier = Modifier.fillMaxSize(),
                        contentScale = ContentScale.Fit
                    )
                }

                Spacer(modifier = Modifier.height(24.dp))

                Text(
                    text = "مرحباً بك في وَصْل",
                    fontFamily = ThmanyahBlack,
                    fontSize = 22.sp,
                    color = customColors.textPrimary
                )

                Spacer(modifier = Modifier.height(12.dp))

                Text(
                    text = "نظام المراسلة الآمن والمشفر المخصص لليمن.\nيعمل التطبيق بدون أي اتصال بالإنترنت عبر شبكة الرسائل الخلوية (SMS).\n\nلتأمين تشفير الرسائل واكتشاف الشرائح، يرجى منح أذونات الرسائل والهاتف.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = customColors.textSecondary,
                    textAlign = TextAlign.Center,
                    lineHeight = 22.sp
                )

                Spacer(modifier = Modifier.height(32.dp))

                Button(
                    onClick = { permissionLauncher.launch(permissionsToRequest) },
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(14.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = customColors.sentBubble)
                ) {
                    Text(
                        text = "منح الأذونات والبدء",
                        style = MaterialTheme.typography.labelLarge,
                        modifier = Modifier.padding(vertical = 4.dp)
                    )
                }
            }
        }
        return
    }

    // Active SIM cards discovery (refreshes on permissions change or ON_RESUME)
    val activeSims = remember(hasPermissions, hasPhoneStatePermission, simRefreshTick) {
        app.simCardManager.getActiveSimCards()
    }

    // Observe real Room Database conversations
    val conversationEntities by app.database.conversationDao().getAllConversations()
        .collectAsState(initial = emptyList())
    val latestMessagesList by app.database.messageDao().observeLatestMessagesPerConversation()
        .collectAsState(initial = emptyList())
    val latestMessagesByConv = remember(latestMessagesList) {
        latestMessagesList.associateBy { it.conversationId }
    }

    val sendMessageUseCase = remember(app) {
        SendMessageUseCase(app.smsSender, app.simCardManager, app.database)
    }
    val retrySendMessageUseCase = remember(app) {
        RetrySendMessageUseCase(app.smsSender, app.database)
    }

    LaunchedEffect(pendingNotificationConvId, conversationEntities) {
        val targetId = pendingNotificationConvId
        if (!targetId.isNullOrBlank() && conversationEntities.any { it.id == targetId }) {
            val currentOpenConvId = navController.currentBackStackEntry?.arguments?.getString("conversationId")
            if (currentOpenConvId != targetId) {
                navController.navigate(Screen.Conversation.createRoute(targetId)) {
                    popUpTo(Screen.ChatsList.route)
                }
            }
            onNotificationConvHandled()
        }
    }

    val conversations = remember(conversationEntities, latestMessagesByConv) {
        conversationEntities.map { entity ->
            val latestMsg = latestMessagesByConv[entity.id]
            entity.toDomainModel(latestMsg)
        }
    }

    var showNewChatDialog by remember { mutableStateOf(false) }

    // Contact Picker
    val contactPickerLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.PickContact()
    ) { contactUri: Uri? ->
        contactUri?.let { uri ->
            try {
                val cursor = context.contentResolver.query(uri, null, null, null, null)
                cursor?.use {
                    if (it.moveToFirst()) {
                        val nameIndex = it.getColumnIndex(ContactsContract.Contacts.DISPLAY_NAME)
                        val idIndex = it.getColumnIndex(ContactsContract.Contacts._ID)
                        val contactName = if (nameIndex >= 0) it.getString(nameIndex) else "جهة اتصال"
                        val contactId = if (idIndex >= 0) it.getString(idIndex) else ""

                        var rawPhone = ""
                        val phonesCursor = context.contentResolver.query(
                            ContactsContract.CommonDataKinds.Phone.CONTENT_URI,
                            null,
                            ContactsContract.CommonDataKinds.Phone.CONTACT_ID + " = ?",
                            arrayOf(contactId),
                            null
                        )
                        phonesCursor?.use { pCursor ->
                            if (pCursor.moveToFirst()) {
                                val pIndex = pCursor.getColumnIndex(ContactsContract.CommonDataKinds.Phone.NUMBER)
                                if (pIndex >= 0) {
                                    rawPhone = pCursor.getString(pIndex)
                                }
                            }
                        }

                        if (rawPhone.isNotBlank()) {
                            val normalizedPhone = YemenPhoneUtils.normalize(rawPhone)
                            scope.launch(Dispatchers.IO) {
                                val comparable = YemenPhoneUtils.extractComparableKey(normalizedPhone)
                                var conv = app.database.conversationDao().getConversationByComparableDigits(comparable)
                                if (conv == null) {
                                    val newId = UUID.randomUUID().toString()
                                    conv = ConversationEntity(
                                        id = newId,
                                        contactName = contactName,
                                        phoneNumber = normalizedPhone,
                                        lastMessage = null,
                                        lastMessageTimestamp = System.currentTimeMillis(),
                                        unreadCount = 0,
                                        handshakeStatus = "NEW",
                                        defaultSubscriptionId = resolveInitialSimId(defaultGlobalSubId, activeSims),
                                        rejectedAt = null,
                                        currentRequestId = null,
                                        peerIdentityKeyBase64 = null,
                                        sessionKeyBase64 = null,
                                        inboundSessionKeyBase64 = null,
                                        nextOutboundCounter = 1L,
                                        handshakeMode = HandshakeMode.MANUAL.name
                                    )
                                    app.database.conversationDao().insertOrUpdate(conv)
                                }
                                withContext(Dispatchers.Main) {
                                    navController.navigate(Screen.Conversation.createRoute(conv.id))
                                }
                            }
                        }
                    }
                }
            } catch (e: Exception) {
                Toast.makeText(context, "تعذر قراءة جهة الاتصال", Toast.LENGTH_SHORT).show()
            }
        }
    }

    NavHost(
        navController = navController,
        startDestination = Screen.ChatsList.route
    ) {
        composable(Screen.ChatsList.route) {
            ChatsListScreen(
                conversations = conversations,
                isDarkTheme = isDarkTheme,
                onToggleTheme = { onDarkThemeChange(!isDarkTheme) },
                onChatClick = { conversationId ->
                    navController.navigate(Screen.Conversation.createRoute(conversationId))
                },
                onNewChatClick = {
                    showNewChatDialog = true
                },
                onDeleteChat = { conversationId ->
                    deleteConversationLocally(app, context, scope, conversationId)
                },
                onSettingsClick = {
                    navController.navigate(Screen.Settings.route)
                }
            )

            if (showNewChatDialog) {
                NewChatDialog(
                    onDismiss = { showNewChatDialog = false },
                    onPickFromContacts = {
                        showNewChatDialog = false
                        contactPickerLauncher.launch(null)
                    },
                    onStartChat = { name, phone, mode ->
                        val normalizedPhone = YemenPhoneUtils.normalize(phone)
                        scope.launch(Dispatchers.IO) {
                            val comparable = YemenPhoneUtils.extractComparableKey(normalizedPhone)
                            var conv = app.database.conversationDao().getConversationByComparableDigits(comparable)
                            if (conv == null) {
                                val newId = UUID.randomUUID().toString()
                                conv = ConversationEntity(
                                    id = newId,
                                    contactName = name,
                                    phoneNumber = normalizedPhone,
                                    lastMessage = null,
                                    lastMessageTimestamp = System.currentTimeMillis(),
                                    unreadCount = 0,
                                    handshakeStatus = "NEW",
                                    defaultSubscriptionId = resolveInitialSimId(defaultGlobalSubId, activeSims),
                                    rejectedAt = null,
                                    currentRequestId = null,
                                    peerIdentityKeyBase64 = null,
                                    sessionKeyBase64 = null,
                                    inboundSessionKeyBase64 = null,
                                    nextOutboundCounter = 1L,
                                    handshakeMode = HandshakeMode.MANUAL.name
                                )
                                app.database.conversationDao().insertOrUpdate(conv)
                            }
                            withContext(Dispatchers.Main) {
                                navController.navigate(Screen.Conversation.createRoute(conv.id))
                            }
                        }
                    }
                )
            }
        }

        composable(
            route = Screen.Conversation.route,
            arguments = listOf(navArgument("conversationId") { type = NavType.StringType })
        ) { backStackEntry ->
            val conversationId = backStackEntry.arguments?.getString("conversationId") ?: ""
            val convEntity = conversationEntities.find { it.id == conversationId }

            if (convEntity != null) {
                val conversation = remember(convEntity) { convEntity.toDomainModel() }

                val messageEntities by app.database.messageDao().getMessagesForConversation(conversationId)
                    .collectAsState(initial = emptyList())

                val messages = remember(messageEntities) {
                    messageEntities.map { m ->
                        Message(
                            id = m.id,
                            conversationId = m.conversationId,
                            direction = if (m.direction == "INCOMING") MessageDirection.INCOMING else MessageDirection.OUTGOING,
                            content = m.content,
                            timestamp = m.timestamp,
                            status = try {
                                MessageStatus.valueOf(m.status)
                            } catch (e: Exception) {
                                MessageStatus.DELIVERED
                            },
                            simSubscriptionId = m.simSubscriptionId,
                            totalParts = m.totalParts,
                            deliveredParts = m.deliveredParts,
                            sessionPacketConvId = m.sessionPacketConvId,
                            handshakeRequestId = m.handshakeRequestId,
                            senderPhone = m.senderPhone,
                            peerPhone = m.peerPhone,
                            carrierName = m.carrierName
                        )
                    }
                }

                var showManualHandshakeSheet by remember(conversationId) { mutableStateOf(false) }

                var activeSubId by remember(conversationId) {
                    mutableStateOf(convEntity.defaultSubscriptionId ?: activeSims.firstOrNull()?.subscriptionId)
                }

                LaunchedEffect(conversationId, convEntity.defaultSubscriptionId, activeSims) {
                    activeSubId = app.simCardManager.resolveEffectiveSimForConversation(conversationId)
                }

                LaunchedEffect(conversationId, convEntity.unreadCount) {
                    NotificationHelper(context).cancelConversationNotification(conversationId)
                    if (convEntity.unreadCount > 0) {
                        app.database.conversationDao().markConversationAsRead(conversationId)
                    }
                }

                val currentReqId = convEntity.currentRequestId
                val currentHandshakeReq by remember(currentReqId) {
                    if (currentReqId != null) {
                        app.database.handshakeDao().observeByRequestId(currentReqId)
                    } else {
                        flowOf(null)
                    }
                }.collectAsState(initial = null)

                val prevReqId = convEntity.previousRequestId
                val previousHandshakeReq by remember(prevReqId) {
                    if (prevReqId != null) {
                        app.database.handshakeDao().observeByRequestId(prevReqId)
                    } else {
                        flowOf(null)
                    }
                }.collectAsState(initial = null)

                val isIncomingPendingHandshake =
                    conversation.handshakeStatus == HandshakeStatus.WAITING &&
                    currentHandshakeReq != null &&
                    currentHandshakeReq!!.isIncoming &&
                    currentHandshakeReq!!.status == "WAITING"

                val isIncomingAcceptedHandshake =
                    conversation.handshakeStatus == HandshakeStatus.WAITING &&
                    currentHandshakeReq != null &&
                    currentHandshakeReq!!.isIncoming &&
                    currentHandshakeReq!!.status == "ACCEPTED"

                val manualAckPayload = if (conversation.handshakeStatus == HandshakeStatus.READY) {
                    currentHandshakeReq?.takeIf { it.isIncoming && it.status == "READY" && !it.ackPayload.isNullOrBlank() }?.ackPayload
                        ?: previousHandshakeReq?.takeIf { it.isIncoming && it.status == "READY" && !it.ackPayload.isNullOrBlank() }?.ackPayload
                } else {
                    null
                }
                val hasManualAckPayload = !manualAckPayload.isNullOrBlank()

                var selectedModeOverride by remember(conversationId) { mutableStateOf<HandshakeMode?>(null) }

                val alternatePhones by remember(conversationId) {
                    app.database.conversationAlternatePhoneDao().observeForConversation(conversationId)
                }.collectAsState(initial = emptyList())

                var selectedTargetPhone by remember(conversationId) {
                    mutableStateOf(conversation.phoneNumber)
                }

                ConversationScreen(
                    conversation = conversation,
                    messages = messages,
                    availableSims = activeSims,
                    currentSubId = activeSubId,
                    alternatePhones = alternatePhones,
                    selectedTargetPhone = selectedTargetPhone,
                    onSelectTargetPhone = { chosenPhone ->
                        selectedTargetPhone = chosenPhone
                        val chosenDigits = YemenPhoneUtils.extractComparableKey(chosenPhone)
                        val primaryDigits = YemenPhoneUtils.extractComparableKey(conversation.phoneNumber)
                        if (chosenDigits == primaryDigits) {
                            scope.launch(Dispatchers.IO) {
                                val resolved = app.simCardManager.resolveEffectiveSimForConversation(conversationId)
                                withContext(Dispatchers.Main) {
                                    activeSubId = resolved
                                }
                            }
                        } else {
                            val altPrefSubId = alternatePhones
                                .find { it.comparableDigits == chosenDigits }
                                ?.preferredSubscriptionId
                            if (altPrefSubId != null && activeSims.any { it.subscriptionId == altPrefSubId }) {
                                activeSubId = altPrefSubId
                            }
                        }
                    },
                    warnHighSmsParts = warnHighSmsParts,
                    isIncomingPendingHandshake = isIncomingPendingHandshake,
                    isIncomingAcceptedHandshake = isIncomingAcceptedHandshake,
                    hasManualAckPayload = hasManualAckPayload,
                    manualAckPayload = manualAckPayload,
                    onBackClick = { navController.popBackStack() },
                    onOpenDetails = {
                        navController.navigate(Screen.ConversationDetails.createRoute(conversation.id))
                    },
                    onSendMessage = { text, subId, targetPhone, onResult ->
                        scope.launch(Dispatchers.IO) {
                            val res = sendMessageUseCase(
                                conversationId = conversation.id,
                                plainText = text,
                                targetPhone = targetPhone,
                                requestedSubId = subId
                            )
                            withContext(Dispatchers.Main) {
                                onResult(res.isSuccess)
                                if (res.isFailure) {
                                    val ex = res.exceptionOrNull()
                                    if (ex is SimUnavailableFallbackException) {
                                        activeSubId = ex.fallbackSubId
                                        simRefreshTick++
                                        Toast.makeText(context, ex.message, Toast.LENGTH_LONG).show()
                                    } else {
                                        Toast.makeText(context, "فشل الإرسال: ${ex?.message}", Toast.LENGTH_SHORT).show()
                                    }
                                }
                            }
                        }
                    },
                    onSelectSim = { newSubId ->
                        activeSubId = newSubId
                        val chosenDigits = YemenPhoneUtils.extractComparableKey(selectedTargetPhone)
                        val primaryDigits = YemenPhoneUtils.extractComparableKey(conversation.phoneNumber)
                        scope.launch(Dispatchers.IO) {
                            if (chosenDigits == primaryDigits) {
                                app.simCardManager.setConversationSimPreference(conversationId, newSubId)
                            } else {
                                app.database.conversationAlternatePhoneDao().updatePreferredSubscriptionId(
                                    conversationId = conversationId,
                                    comparableDigits = chosenDigits,
                                    subId = newSubId
                                )
                            }
                        }
                    },
                    onDeleteMessage = { messageId ->
                        scope.launch(Dispatchers.IO) {
                            app.database.messageDao().deleteMessageAndRefreshConversation(conversationId, messageId)
                        }
                    },
                    onInitiateHandshake = {
                        scope.launch(Dispatchers.IO) {
                            app.database.conversationDao().updateHandshakeMode(conversation.id, HandshakeMode.MANUAL.name)
                            val res = app.handshakeSessionCoordinator.startOutgoingHandshake(
                                conversationId = conversation.id,
                                targetPhone = conversation.phoneNumber,
                                subscriptionId = activeSubId
                            )
                            withContext(Dispatchers.Main) {
                                if (res.isSuccess) {
                                    showManualHandshakeSheet = true
                                } else {
                                    Toast.makeText(
                                        context,
                                        res.exceptionOrNull()?.message ?: "فشل تجهيز طلب المصافحة",
                                        Toast.LENGTH_SHORT
                                    ).show()
                                }
                            }
                        }
                    },
                    onAcceptHandshake = {
                        scope.launch(Dispatchers.IO) {
                            val reqId = convEntity.currentRequestId
                            if (reqId == null) {
                                withContext(Dispatchers.Main) {
                                    Toast.makeText(context, "لا يوجد طلب تأسيس وارد صالح للقبول", Toast.LENGTH_SHORT).show()
                                }
                                return@launch
                            }
                            app.database.conversationDao().updateHandshakeMode(conversation.id, HandshakeMode.MANUAL.name)
                            val res = app.handshakeSessionCoordinator.acceptIncomingRequest(
                                conversationId = conversation.id,
                                requestId = reqId,
                                subscriptionId = activeSubId
                            )
                            withContext(Dispatchers.Main) {
                                if (res.isSuccess) {
                                    showManualHandshakeSheet = true
                                } else {
                                    Toast.makeText(
                                        context,
                                        res.exceptionOrNull()?.message ?: "فشل قبول المصافحة",
                                        Toast.LENGTH_SHORT
                                    ).show()
                                }
                            }
                        }
                    },
                    onRejectHandshake = {
                        scope.launch(Dispatchers.IO) {
                            val reqId = convEntity.currentRequestId
                            if (reqId == null) {
                                withContext(Dispatchers.Main) {
                                    Toast.makeText(context, "لا يوجد طلب وارد معلق لرفضه", Toast.LENGTH_SHORT).show()
                                }
                                return@launch
                            }
                            app.database.conversationDao().updateHandshakeMode(conversation.id, HandshakeMode.MANUAL.name)
                            val res = app.handshakeSessionCoordinator.dismissIncomingRequest(
                                conversationId = conversation.id,
                                requestId = reqId,
                                subscriptionId = activeSubId
                            )
                            withContext(Dispatchers.Main) {
                                if (res.isSuccess) {
                                    showManualHandshakeSheet = true
                                } else {
                                    Toast.makeText(
                                        context,
                                        "فشل تجهيز حزمة الرفض: ${res.exceptionOrNull()?.message}",
                                        Toast.LENGTH_SHORT
                                    ).show()
                                }
                            }
                        }
                    },
                    onResendConfirm = {
                        scope.launch(Dispatchers.IO) {
                            val latestConv = app.database.conversationDao().getConversationById(conversation.id)
                                ?: return@launch
                            val hasSavedConfirm =
                                !latestConv.pendingRekeyPayload.isNullOrBlank() ||
                                    !latestConv.pendingHandshakePayload.isNullOrBlank()
                            withContext(Dispatchers.Main) {
                                if (hasSavedConfirm) {
                                    showManualHandshakeSheet = true
                                } else {
                                    Toast.makeText(context, "لا توجد حزمة تأكيد محفوظة للعرض", Toast.LENGTH_SHORT).show()
                                }
                            }
                        }
                    },
                    onResendMessage = { messageId ->
                        scope.launch(Dispatchers.IO) {
                            val res = retrySendMessageUseCase(
                                conversationId = conversation.id,
                                messageId = messageId,
                                targetPhone = conversation.phoneNumber
                            )
                            if (res.isFailure) {
                                withContext(Dispatchers.Main) {
                                    Toast.makeText(
                                        context,
                                        "فشلت إعادة الإرسال: ${res.exceptionOrNull()?.message}",
                                        Toast.LENGTH_SHORT
                                    ).show()
                                }
                            }
                        }
                    },
                    onAcceptRekey = {
                        scope.launch(Dispatchers.IO) {
                            val rekeyReqId = convEntity.pendingIncomingRekeyRequestId ?: return@launch
                            app.database.conversationDao().updateHandshakeMode(conversation.id, HandshakeMode.MANUAL.name)
                            val res = app.handshakeSessionCoordinator.acceptIncomingRequest(
                                conversationId = conversation.id,
                                requestId = rekeyReqId,
                                subscriptionId = activeSubId
                            )
                            withContext(Dispatchers.Main) {
                                if (res.isSuccess) {
                                    showManualHandshakeSheet = true
                                } else {
                                    Toast.makeText(context, res.exceptionOrNull()?.message ?: "فشل قبول التحديث", Toast.LENGTH_SHORT).show()
                                }
                            }
                        }
                    },
                    onDismissRekey = {
                        scope.launch(Dispatchers.IO) {
                            val rekeyReqId = convEntity.pendingIncomingRekeyRequestId ?: return@launch
                            val res = app.handshakeSessionCoordinator.dismissIncomingRequest(
                                conversationId = conversation.id,
                                requestId = rekeyReqId,
                                subscriptionId = activeSubId
                            )
                            withContext(Dispatchers.Main) {
                                if (res.isSuccess) {
                                    Toast.makeText(context, "تم تجاهل طلب التحديث مع بقاء الجلسة الحالية", Toast.LENGTH_SHORT).show()
                                } else {
                                    Toast.makeText(context, res.exceptionOrNull()?.message ?: "فشل تجاهل الطلب", Toast.LENGTH_SHORT).show()
                                }
                            }
                        }
                    },
                    onOpenManualHandshake = {
                        showManualHandshakeSheet = true
                    },
                    onSelectHandshakeMode = { mode ->
                        selectedModeOverride = mode
                        scope.launch(Dispatchers.IO) {
                            app.database.conversationDao().updateHandshakeMode(conversation.id, mode.name)
                        }
                    },
                    onOpenManualPaste = {
                        selectedModeOverride = HandshakeMode.MANUAL
                        showManualHandshakeSheet = true
                        scope.launch(Dispatchers.IO) {
                            app.database.conversationDao().updateHandshakeMode(conversation.id, HandshakeMode.MANUAL.name)
                        }
                    },
                    onRetryPendingHandshake = {
                        scope.launch(Dispatchers.IO) {
                            val latestConv = app.database.conversationDao().getConversationById(conversation.id)
                                ?: return@launch
                            val hasSavedPacket =
                                !latestConv.pendingRekeyPayload.isNullOrBlank() ||
                                    !latestConv.pendingHandshakePayload.isNullOrBlank()
                            withContext(Dispatchers.Main) {
                                if (hasSavedPacket) {
                                    showManualHandshakeSheet = true
                                } else {
                                    Toast.makeText(context, "لا توجد حزمة مصافحة محفوظة للعرض", Toast.LENGTH_SHORT).show()
                                }
                            }
                        }
                    }
                )

                if (showManualHandshakeSheet) {
                    val currentAckReady = convEntity.handshakeStatus == "READY" &&
                        currentHandshakeReq?.let {
                            it.requestId == convEntity.currentRequestId &&
                                it.isIncoming &&
                                it.status == "READY" &&
                                !it.ackPayload.isNullOrBlank()
                        } == true
                    val previousAckReady = convEntity.handshakeStatus == "READY" &&
                        previousHandshakeReq?.let {
                            it.requestId == convEntity.previousRequestId &&
                                it.isIncoming &&
                                it.status == "READY" &&
                                !it.ackPayload.isNullOrBlank()
                        } == true

                    val (outgoingLabel, outgoingPayload) = when {
                        convEntity.handshakeStatus == "READY" &&
                            convEntity.activeRekeyRequestId != null &&
                            !convEntity.pendingRekeyPayload.isNullOrBlank() ->
                            Pair(
                                "حزمة S2 الصادرة (${convEntity.pendingRekeySendType ?: "HANDSHAKE"} - طلب: ${convEntity.activeRekeyRequestId}):",
                                convEntity.pendingRekeyPayload
                            )
                        convEntity.handshakeStatus != "READY" &&
                            convEntity.currentRequestId != null &&
                            !convEntity.pendingHandshakePayload.isNullOrBlank() ->
                            Pair(
                                "حزمة المصافحة الصادرة (${convEntity.pendingHandshakeType ?: "HANDSHAKE"} - طلب: ${convEntity.currentRequestId}):",
                                convEntity.pendingHandshakePayload
                            )
                        convEntity.handshakeStatus == "REJECTED" &&
                            !currentHandshakeReq?.rejectPayload.isNullOrBlank() ->
                            Pair(
                                "حزمة الرفض الصادرة (REJ - طلب: ${currentHandshakeReq!!.requestId}):",
                                currentHandshakeReq!!.rejectPayload
                            )
                        currentAckReady ->
                            Pair(
                                "حزمة ACK للجلسة الحالية (طلب: ${currentHandshakeReq!!.requestId}):",
                                currentHandshakeReq!!.ackPayload
                            )
                        previousAckReady ->
                            Pair(
                                "حزمة ACK1 للجلسة السابقة S1 (طلب: ${previousHandshakeReq!!.requestId}):",
                                previousHandshakeReq!!.ackPayload
                            )
                        else -> Pair(null, null)
                    }

                    val (secondaryLabel, secondaryPayload) = when {
                        previousAckReady && outgoingPayload != previousHandshakeReq!!.ackPayload ->
                            Pair(
                                "حزمة ACK1 للجلسة السابقة S1 (طلب: ${previousHandshakeReq!!.requestId}):",
                                previousHandshakeReq!!.ackPayload
                            )
                        convEntity.activeRekeyRequestId != null &&
                            currentAckReady &&
                            outgoingPayload != currentHandshakeReq!!.ackPayload ->
                            Pair(
                                "حزمة ACK1 للجلسة النشطة S1 (طلب: ${currentHandshakeReq!!.requestId}):",
                                currentHandshakeReq!!.ackPayload
                            )
                        else -> Pair(null, null)
                    }

                    val isRekeyFlow = convEntity.handshakeStatus == "READY" && convEntity.activeRekeyRequestId != null
                    val activeType = if (isRekeyFlow) convEntity.pendingRekeySendType else convEntity.pendingHandshakeType
                    val activeStatus = if (isRekeyFlow) convEntity.activeRekeyStatus else convEntity.handshakeStatus
                    val activeReqId = if (isRekeyFlow) convEntity.activeRekeyRequestId else convEntity.currentRequestId

                    val computedStageInfo = when {
                        convEntity.handshakeStatus == "READY" && !isRekeyFlow -> ManualHandshakeStageInfo(
                            stageKey = "READY_${activeReqId ?: "none"}",
                            completedSteps = 4,
                            activeStep = 5,
                            outgoingStepNumber = 4,
                            outgoingTag = "إقرار الجاهزية",
                            incomingStepNumber = 4,
                            incomingTag = "إقرار الجاهزية",
                            pasteTitle = "",
                            pasteButtonLabel = "",
                            guidance = "القناة مشفرة وجاهزة ✓ — انسخ «إقرار الجاهزية» وأرسله للطرف الآخر إذا لم يكتمل لديه بعد.",
                            isReady = true
                        )
                        activeType == "INIT" -> ManualHandshakeStageInfo(
                            stageKey = "INIT_${activeReqId ?: "none"}",
                            completedSteps = 1,
                            activeStep = 2,
                            outgoingStepNumber = 1,
                            outgoingTag = "طلب البدء",
                            incomingStepNumber = 2,
                            incomingTag = "رد القبول",
                            pasteTitle = "الصق «رد القبول» الوارد:",
                            pasteButtonLabel = "اعتماد الرد وتوليد «تأكيد المفاتيح»",
                            guidance = "انسخ «طلب البدء» وأرسله للطرف الآخر، ثم الصق «رد القبول» عندما يصلك."
                        )
                        activeType == "CONF" || activeStatus in listOf("PENDING_CONFIRM_SEND", "AWAITING_ACK") -> ManualHandshakeStageInfo(
                            stageKey = "CONF_${activeReqId ?: "none"}",
                            completedSteps = 3,
                            activeStep = 4,
                            outgoingStepNumber = 3,
                            outgoingTag = "تأكيد المفاتيح",
                            incomingStepNumber = 4,
                            incomingTag = "إقرار الجاهزية",
                            pasteTitle = "الصق «إقرار الجاهزية» النهائي:",
                            pasteButtonLabel = "إتمام المصادقة وفتح المحادثة",
                            guidance = "انسخ «تأكيد المفاتيح» وأرسله للطرف الآخر، ثم الصق «إقرار الجاهزية» الأخير هنا."
                        )
                        activeType == "RESP" || isIncomingAcceptedHandshake -> ManualHandshakeStageInfo(
                            stageKey = "RESP_${activeReqId ?: "none"}",
                            completedSteps = 2,
                            activeStep = 3,
                            outgoingStepNumber = 2,
                            outgoingTag = "رد القبول",
                            incomingStepNumber = 3,
                            incomingTag = "تأكيد المفاتيح",
                            pasteTitle = "الصق «تأكيد المفاتيح» الوارد:",
                            pasteButtonLabel = "تفعيل المحادثة وتوليد «إقرار الجاهزية»",
                            guidance = "انسخ «رد القبول» وأرسله للطرف الآخر، ثم الصق «تأكيد المفاتيح» عندما يصلك."
                        )
                        else -> ManualHandshakeStageInfo(
                            stageKey = "PASTE_INIT_${activeReqId ?: "none"}",
                            completedSteps = 0,
                            activeStep = 1,
                            outgoingStepNumber = null,
                            outgoingTag = if (convEntity.handshakeStatus == "REJECTED" && !currentHandshakeReq?.rejectPayload.isNullOrBlank()) "رفض الطلب (REJ)" else null,
                            incomingStepNumber = 1,
                            incomingTag = "طلب البدء",
                            pasteTitle = "الصق «طلب البدء» الوارد:",
                            pasteButtonLabel = "قبول الطلب وتوليد «رد القبول»",
                            guidance = "اختر «توليد طلب البدء» للبدء كمبادر، أو «لصق طلب البدء» لاستقبال حزمة الطرف الآخر.",
                            awaitingRoleChoice = convEntity.currentRequestId == null && !isIncomingAcceptedHandshake
                        )
                    }

                    ManualHandshakeBottomSheet(
                        contactName = conversation.contactName,
                        outgoingPacketLabel = outgoingLabel,
                        outgoingPayload = outgoingPayload,
                        secondaryPacketLabel = secondaryLabel,
                        secondaryPayload = secondaryPayload,
                        stageInfo = computedStageInfo,
                        onGenerateInit = {
                            scope.launch(Dispatchers.IO) {
                                app.database.conversationDao().updateHandshakeMode(conversation.id, HandshakeMode.MANUAL.name)
                                val res = app.handshakeSessionCoordinator.startOutgoingHandshake(
                                    conversationId = conversation.id,
                                    targetPhone = conversation.phoneNumber,
                                    subscriptionId = activeSubId
                                )
                                if (res.isFailure) {
                                    withContext(Dispatchers.Main) {
                                        Toast.makeText(
                                            context,
                                            res.exceptionOrNull()?.message ?: "تعذر توليد طلب البدء",
                                            Toast.LENGTH_SHORT
                                        ).show()
                                    }
                                }
                            }
                        },
                        onSubmitIncomingPacket = { pastedText ->
                            val decoded = HandshakePacketCodec.decode(pastedText)
                            if (decoded != null) {
                                scope.launch(Dispatchers.IO) {
                                    app.database.conversationDao().updateHandshakeMode(conversation.id, HandshakeMode.MANUAL.name)
                                    val wasReadyBefore = convEntity.handshakeStatus == "READY"
                                    app.handshakeSessionCoordinator.handleIncomingHandshakePacket(
                                        packet = decoded,
                                        fromPhone = conversation.phoneNumber
                                    )
                                    if (decoded is com.wasl.secure.core.protocol.HandshakePacket.Init) {
                                        val req = app.database.handshakeDao().getByRequestId(decoded.requestId)
                                        if (req != null && req.isIncoming && req.status == "WAITING") {
                                            app.handshakeSessionCoordinator.acceptIncomingRequest(
                                                conversationId = conversation.id,
                                                requestId = decoded.requestId,
                                                subscriptionId = activeSubId
                                            )
                                        }
                                    }
                                    val updatedConv = app.database.conversationDao().getConversationById(conversation.id)
                                    val becameReady = !wasReadyBefore && updatedConv?.handshakeStatus == "READY"
                                    val rekeyFinished = wasReadyBefore && isRekeyFlow && updatedConv?.activeRekeyRequestId == null
                                    if (becameReady || rekeyFinished) {
                                        withContext(Dispatchers.Main) {
                                            showManualHandshakeSheet = false
                                        }
                                    }
                                }
                            }
                        },
                        onDismiss = { showManualHandshakeSheet = false }
                    )
                }
            }
        }

        composable(
            route = Screen.ConversationDetails.route,
            arguments = listOf(navArgument("conversationId") { type = NavType.StringType })
        ) { backStackEntry ->
            val conversationId = backStackEntry.arguments?.getString("conversationId") ?: ""
            val convEntity = conversationEntities.find { it.id == conversationId }

            if (convEntity != null) {
                val conversation = remember(convEntity) { convEntity.toDomainModel() }
                var activeSubId by remember(conversationId) {
                    mutableStateOf(convEntity.defaultSubscriptionId ?: activeSims.firstOrNull()?.subscriptionId)
                }

                LaunchedEffect(conversationId, convEntity.defaultSubscriptionId, activeSims) {
                    activeSubId = app.simCardManager.resolveEffectiveSimForConversation(conversationId)
                }

                val ourIdentityKey = remember {
                    app.identityManager.getPublicIdentityKey()
                }

                ConversationDetailsScreen(
                    conversation = conversation,
                    availableSims = activeSims,
                    currentSubId = activeSubId,
                    ourIdentityKey = ourIdentityKey,
                    peerIdentityKeyBase64 = convEntity.peerIdentityKeyBase64,
                    onBackClick = { navController.popBackStack() },
                    onSelectSim = { newSubId ->
                        activeSubId = newSubId
                        scope.launch(Dispatchers.IO) {
                            app.simCardManager.setConversationSimPreference(conversationId, newSubId)
                        }
                    },
                    onChangeHandshakeMode = { newMode ->
                        scope.launch(Dispatchers.IO) {
                            val updated = app.database.conversationDao().updateHandshakeMode(conversationId, newMode.name)
                            withContext(Dispatchers.Main) {
                                if (updated == 1) {
                                    Toast.makeText(
                                        context,
                                        if (newMode == HandshakeMode.MANUAL) "تم التبديل إلى الوضع اليدوي" else "تم التبديل إلى الوضع التلقائي SMS",
                                        Toast.LENGTH_SHORT
                                    ).show()
                                } else {
                                    Toast.makeText(context, "تعذر تغيير الوضع أثناء وجود مصافحة نشطة", Toast.LENGTH_SHORT).show()
                                }
                            }
                        }
                    },
                    onStartRekey = {
                        scope.launch(Dispatchers.IO) {
                            val res = app.handshakeSessionCoordinator.startOutgoingHandshake(
                                conversationId = conversation.id,
                                targetPhone = conversation.phoneNumber,
                                subscriptionId = activeSubId
                            )
                            withContext(Dispatchers.Main) {
                                if (res.isSuccess) {
                                    Toast.makeText(context, "تم بدء إعادة تأسيس المفاتيح (S2)", Toast.LENGTH_SHORT).show()
                                    navController.popBackStack()
                                } else {
                                    Toast.makeText(
                                        context,
                                        res.exceptionOrNull()?.message ?: "تعذر بدء إعادة التأسيس",
                                        Toast.LENGTH_SHORT
                                    ).show()
                                }
                            }
                        }
                    },
                    onDeleteChat = {
                        deleteConversationLocally(app, context, scope, conversationId)
                        navController.popBackStack(Screen.ChatsList.route, inclusive = false)
                    }
                )
            }
        }

        composable(Screen.Settings.route) {
            SettingsScreen(
                isDarkTheme = isDarkTheme,
                warnHighSmsParts = warnHighSmsParts,
                hideNotificationContent = hideNotificationContent,
                defaultGlobalSubId = defaultGlobalSubId,
                availableSims = activeSims,
                allPermissionsGranted = allPermissionsGranted,
                onBackClick = { navController.popBackStack() },
                onDarkThemeChange = onDarkThemeChange,
                onWarnHighSmsPartsChange = { enabled ->
                    warnHighSmsParts = enabled
                    preferences.setWarnHighSmsPartsEnabled(enabled)
                },
                onHideNotificationContentChange = { enabled ->
                    hideNotificationContent = enabled
                    preferences.setHideNotificationContentEnabled(enabled)
                },
                onSelectGlobalSim = { subId ->
                    defaultGlobalSubId = subId
                    preferences.setDefaultGlobalSubId(subId)
                },
                onRequestPermissionsClick = {
                    if (!allPermissionsGranted) {
                        permissionLauncher.launch(permissionsToRequest)
                    } else {
                        openAppSettings(context)
                    }
                }
            )
        }
    }
}

private fun ConversationEntity.toDomainModel(latestMessage: MessageEntity? = null): Conversation {
    return Conversation(
        id = id,
        contactName = contactName,
        phoneNumber = phoneNumber,
        lastMessage = lastMessage,
        lastMessageTimestamp = lastMessageTimestamp,
        unreadCount = unreadCount,
        handshakeStatus = try {
            HandshakeStatus.valueOf(handshakeStatus)
        } catch (_: Exception) {
            HandshakeStatus.WAITING
        },
        defaultSubscriptionId = defaultSubscriptionId,
        rejectedAt = rejectedAt,
        currentRequestId = currentRequestId,
        sharedPacketConvId = sharedPacketConvId,
        handshakeMode = try {
            HandshakeMode.valueOf(handshakeMode)
        } catch (_: Exception) {
            HandshakeMode.MANUAL
        },
        pendingHandshakeType = pendingHandshakeType,
        pendingHandshakeSendAttemptId = pendingHandshakeSendAttemptId,
        pendingHandshakeTotalParts = pendingHandshakeTotalParts,
        pendingHandshakeSentIndices = pendingHandshakeSentIndices,
        pendingHandshakeSendStatus = pendingHandshakeSendStatus,
        pendingHandshakePayload = pendingHandshakePayload,
        pendingIncomingRekeyRequestId = pendingIncomingRekeyRequestId,
        activeRekeyRequestId = activeRekeyRequestId,
        activeRekeyStatus = activeRekeyStatus,
        pendingRekeySendType = pendingRekeySendType,
        pendingRekeySendAttemptId = pendingRekeySendAttemptId,
        pendingRekeyTotalParts = pendingRekeyTotalParts,
        pendingRekeySentIndices = pendingRekeySentIndices,
        pendingRekeySendStatus = pendingRekeySendStatus,
        pendingRekeyPayload = pendingRekeyPayload,
        previousRequestId = previousRequestId,
        previousSharedPacketConvId = previousSharedPacketConvId,
        previousSessionRetiredAt = previousSessionRetiredAt,
        lastMessageStatus = latestMessage?.status?.let {
            try { MessageStatus.valueOf(it) } catch (_: Exception) { null }
        },
        lastMessageDirection = latestMessage?.direction?.let {
            try { MessageDirection.valueOf(it) } catch (_: Exception) { null }
        }
    )
}

private fun resolveInitialSimId(defaultGlobalSubId: Int, activeSims: List<SimInfo>): Int? {
    if (defaultGlobalSubId != WaslPreferences.DEFAULT_GLOBAL_SUB_ID &&
        activeSims.any { it.subscriptionId == defaultGlobalSubId }
    ) {
        return defaultGlobalSubId
    }
    return activeSims.find { it.isDefaultSms }?.subscriptionId
        ?: activeSims.firstOrNull()?.subscriptionId
}

private fun deleteConversationLocally(
    app: WaslApplication,
    context: Context,
    scope: CoroutineScope,
    conversationId: String
) {
    scope.launch(Dispatchers.IO) {
        val packetConvId = conversationId.replace("-", "").take(16)
        app.database.withTransaction {
            val conv = app.database.conversationDao().getConversationById(conversationId)
            app.database.conversationDao().deleteById(conversationId)
            app.database.messageDao().deleteAllForConversation(conversationId)
            app.database.messageChunkDao().deleteChunksForConversation(conversationId, packetConvId)
            conv?.sharedPacketConvId?.let { app.database.messageChunkDao().deleteChunksForConversation(conversationId, it) }
            conv?.previousSharedPacketConvId?.let { app.database.messageChunkDao().deleteChunksForConversation(conversationId, it) }
            conv?.pendingRekeySharedPacketConvId?.let { app.database.messageChunkDao().deleteChunksForConversation(conversationId, it) }
            app.database.handshakeDao().deleteForConversation(conversationId)
        }
        NotificationHelper(context).cancelConversationNotification(conversationId)
    }
}

private fun openAppSettings(context: Context) {
    try {
        val intent = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
            data = Uri.fromParts("package", context.packageName, null)
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        context.startActivity(intent)
    } catch (_: Exception) {
        Toast.makeText(context, "تعذر فتح إعدادات التطبيق", Toast.LENGTH_SHORT).show()
    }
}

private fun checkRequiredPermissions(context: Context): Boolean {
    val hasSendSms = ContextCompat.checkSelfPermission(context, Manifest.permission.SEND_SMS) == PackageManager.PERMISSION_GRANTED
    val hasReceiveSms = ContextCompat.checkSelfPermission(context, Manifest.permission.RECEIVE_SMS) == PackageManager.PERMISSION_GRANTED
    return hasSendSms && hasReceiveSms
}

private fun checkAllAppPermissions(context: Context): Boolean {
    val hasPhone = ContextCompat.checkSelfPermission(context, Manifest.permission.READ_PHONE_STATE) == PackageManager.PERMISSION_GRANTED
    val hasContacts = ContextCompat.checkSelfPermission(context, Manifest.permission.READ_CONTACTS) == PackageManager.PERMISSION_GRANTED
    val hasNotif = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
        ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED
    } else {
        true
    }
    return checkRequiredPermissions(context) && hasPhone && hasContacts && hasNotif
}
