package com.wasl.secure

import android.Manifest
import android.app.Application
import android.content.Context
import android.telephony.SubscriptionManager
import android.util.Base64
import androidx.room.Room
import com.wasl.secure.core.preferences.WaslPreferences
import com.wasl.secure.data.local.WaslDatabase
import com.wasl.secure.data.local.entity.ConversationEntity
import com.wasl.secure.data.local.entity.MessageEntity
import com.wasl.secure.data.local.entity.OutboundAttemptEntity
import com.wasl.secure.domain.model.HandshakeMode
import com.wasl.secure.domain.model.MessageStatus
import com.wasl.secure.domain.usecase.RetrySendMessageUseCase
import com.wasl.secure.domain.usecase.SendMessageUseCase
import com.wasl.secure.domain.usecase.SimUnavailableFallbackException
import com.wasl.secure.presentation.conversation.FailedDraft
import com.wasl.secure.presentation.conversation.MessageInputDraftState
import com.wasl.secure.telephony.SimCardManager
import com.wasl.secure.telephony.WaslSmsSender
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows
import org.robolectric.annotation.Config
import org.robolectric.shadows.ShadowSubscriptionManager

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
class Phase3AutoScrollAndSimTest {

    private lateinit var context: Context
    private lateinit var database: WaslDatabase
    private lateinit var simCardManager: SimCardManager
    private lateinit var smsSender: WaslSmsSender
    private lateinit var sendMessageUseCase: SendMessageUseCase
    private lateinit var retrySendMessageUseCase: RetrySendMessageUseCase
    private lateinit var subscriptionManager: SubscriptionManager

    private val dummyKeyB64 = Base64.encodeToString(ByteArray(32) { 5 }, Base64.NO_WRAP)

    @Before
    fun setup() {
        context = RuntimeEnvironment.getApplication()
        Shadows.shadowOf(context as Application).grantPermissions(Manifest.permission.READ_PHONE_STATE)
        subscriptionManager = context.getSystemService(Context.TELEPHONY_SUBSCRIPTION_SERVICE) as SubscriptionManager

        database = Room.inMemoryDatabaseBuilder(context, WaslDatabase::class.java)
            .allowMainThreadQueries()
            .build()
        simCardManager = SimCardManager(context, database)
        smsSender = WaslSmsSender(context, database, simCardManager)
        sendMessageUseCase = SendMessageUseCase(smsSender, simCardManager, database)
        retrySendMessageUseCase = RetrySendMessageUseCase(smsSender, database)
    }

    @After
    fun tearDown() {
        database.close()
    }

    private fun setActiveSimIds(vararg subIds: Int) {
        val infos = subIds.mapIndexed { idx, subId ->
            ShadowSubscriptionManager.SubscriptionInfoBuilder.newBuilder()
                .setId(subId)
                .setSimSlotIndex(idx)
                .setDisplayName("SIM ${idx + 1}")
                .setCarrierName("Carrier ${idx + 1}")
                .buildSubscriptionInfo()
        }
        Shadows.shadowOf(subscriptionManager).setActiveSubscriptionInfoList(infos)
    }

    private suspend fun seedReadyConversation(convId: String, defaultSubId: Int? = 2) {
        database.conversationDao().insertOrUpdate(
            ConversationEntity(
                id = convId,
                contactName = "Test Peer",
                phoneNumber = "+967770000001",
                lastMessage = null,
                lastMessageTimestamp = 1000L,
                unreadCount = 0,
                handshakeStatus = "READY",
                defaultSubscriptionId = defaultSubId,
                rejectedAt = null,
                currentRequestId = "W1111222233334444",
                peerIdentityKeyBase64 = dummyKeyB64,
                sessionKeyBase64 = dummyKeyB64,
                inboundSessionKeyBase64 = dummyKeyB64,
                nextOutboundCounter = 1L,
                identityState = "PINNED_TOFU",
                sharedPacketConvId = "a1b2c3d4e5f60718",
                handshakeMode = HandshakeMode.MANUAL.name
            )
        )
    }

    @Test
    fun test_sendMessageUseCase_rejects_removed_sim_and_selects_fallback_without_auto_sending_or_touching_global_pref() = runBlocking {
        setActiveSimIds(1)
        seedReadyConversation("conv-sim-removed", defaultSubId = 2)
        val prefs = WaslPreferences(context)
        prefs.setDefaultGlobalSubId(99)

        val result = sendMessageUseCase(
            conversationId = "conv-sim-removed",
            plainText = "رسالة اختبار",
            targetPhone = "+967770000001",
            requestedSubId = 2
        )

        assertTrue(result.isFailure)
        val ex = result.exceptionOrNull()
        assertTrue(ex is SimUnavailableFallbackException)
        assertEquals(1, (ex as SimUnavailableFallbackException).fallbackSubId)

        // Message must NOT be auto-sent, counter must NOT increment, global SIM pref must remain untouched
        val msgs = database.messageDao().getMessagesForConversation("conv-sim-removed").first()
        assertTrue(msgs.isEmpty())
        assertEquals(1L, database.conversationDao().getNextOutboundCounter("conv-sim-removed"))
        assertEquals(99, prefs.getDefaultGlobalSubId())
    }

    @Test
    fun test_sendMessageUseCase_rejects_when_no_active_sims() = runBlocking {
        setActiveSimIds()
        seedReadyConversation("conv-no-sim", defaultSubId = 1)

        val result = sendMessageUseCase(
            conversationId = "conv-no-sim",
            plainText = "رسالة بدون شريحة",
            targetPhone = "+967770000001",
            requestedSubId = 1
        )

        assertTrue(result.isFailure)
        assertTrue(result.exceptionOrNull() is IllegalStateException)
        assertEquals(1L, database.conversationDao().getNextOutboundCounter("conv-no-sim"))
    }

    @Test
    fun test_waslSmsSender_direct_call_rejects_removed_or_invalid_sim_without_counter_or_default_fallback() = runBlocking {
        setActiveSimIds(1)
        seedReadyConversation("conv-direct-sim", defaultSubId = 1)

        val resRemoved = smsSender.sendEncryptedMessage("conv-direct-sim", "hello", "+967770000001", 2)
        assertTrue(resRemoved.isFailure)
        assertTrue(resRemoved.exceptionOrNull() is IllegalStateException)
        assertEquals(1L, database.conversationDao().getNextOutboundCounter("conv-direct-sim"))

        val resMinusOne = smsSender.sendEncryptedMessage("conv-direct-sim", "hello", "+967770000001", -1)
        assertTrue(resMinusOne.isFailure)
        assertTrue(resMinusOne.exceptionOrNull() is IllegalStateException)
        assertEquals(1L, database.conversationDao().getNextOutboundCounter("conv-direct-sim"))

        val resNull = smsSender.sendEncryptedMessage("conv-direct-sim", "hello", "+967770000001", null)
        assertTrue(resNull.isFailure)
        assertTrue(resNull.exceptionOrNull() is IllegalStateException)
        assertEquals(1L, database.conversationDao().getNextOutboundCounter("conv-direct-sim"))
    }

    @Test
    fun test_retrySendMessageUseCase_rejects_when_original_sim_removed_preserving_message_and_attempt() = runBlocking {
        setActiveSimIds(1)
        seedReadyConversation("conv-retry-sim", defaultSubId = 2)

        val msgId = "1122334455667788"
        database.messageDao().insert(
            MessageEntity(
                conversationId = "conv-retry-sim",
                id = msgId,
                direction = "OUTGOING",
                content = "failed msg",
                timestamp = 2000L,
                status = MessageStatus.FAILED.name,
                simSubscriptionId = 2,
                totalParts = 1,
                deliveredParts = 0,
                nonceBase64 = Base64.encodeToString(ByteArray(12) { 1 }, Base64.NO_WRAP),
                chunkSequence = 1,
                attemptCount = 1,
                currentAttemptId = "0001",
                ciphertextBase64 = Base64.encodeToString(ByteArray(24) { 2 }, Base64.NO_WRAP),
                sessionPacketConvId = "a1b2c3d4e5f60718",
                handshakeRequestId = "W1111222233334444"
            )
        )
        database.outboundAttemptDao().insert(
            OutboundAttemptEntity(
                conversationId = "conv-retry-sim",
                messageId = msgId,
                attemptId = "0001",
                totalChunks = 1,
                sentChunks = 0,
                deliveredChunks = 0,
                sentIndices = "",
                deliveredIndices = "",
                status = "FAILED",
                createdAt = 2000L,
                sessionPacketConvId = "a1b2c3d4e5f60718",
                handshakeRequestId = "W1111222233334444"
            )
        )

        val retryRes = retrySendMessageUseCase("conv-retry-sim", msgId, "+967770000001")
        assertTrue(retryRes.isFailure)
        assertTrue(retryRes.exceptionOrNull() is IllegalStateException)

        val storedMsg = database.messageDao().getMessageByConversationAndId("conv-retry-sim", msgId)!!
        assertEquals(MessageStatus.FAILED.name, storedMsg.status)
        assertEquals(2, storedMsg.simSubscriptionId)
        assertEquals(1, storedMsg.attemptCount)
        assertEquals("0001", storedMsg.currentAttemptId)
        assertNull(database.outboundAttemptDao().getAttempt("conv-retry-sim", msgId, "0002"))
    }

    @Test
    fun test_messageInputDraftState_edit_clear_and_startNewDraft_preserve_failed_drafts() {
        // 1. Send B -> fails -> bound as activeFailedDraft -> edit to "B معدّلة" -> clear -> type C
        var state = MessageInputDraftState().onInputChanged("B")
        val (s1, d1) = state.beginSend()
        state = s1
        assertEquals("B", d1!!.text)
        assertTrue(state.isSending)
        assertNull(state.beginSend().second)

        state = state.onSendResult(d1.requestId, d1.text, isSuccess = false)
        assertEquals(FailedDraft(d1.requestId, "B"), state.activeFailedDraft)

        // Editing updates activeFailedDraft deterministically
        state = state.onInputChanged("B معدّلة")
        assertEquals(FailedDraft(d1.requestId, "B معدّلة"), state.activeFailedDraft)

        // Clearing field moves latest edited version to failedDrafts and detaches from field
        state = state.onInputChanged("")
        assertNull(state.activeFailedDraft)
        assertEquals(listOf(FailedDraft(d1.requestId, "B معدّلة")), state.failedDrafts)

        state = state.onInputChanged("C")
        assertEquals("C", state.inputText)

        // 2. Direct replacement via explicit startNewDraft() preserves activeFailedDraft before setting new text
        val (s2, d2) = state.beginSend()
        state = s2.onSendResult(d2!!.requestId, d2.text, isSuccess = false)
        assertEquals(FailedDraft(d2.requestId, "C"), state.activeFailedDraft)

        state = state.startNewDraft("D")
        assertNull(state.activeFailedDraft)
        assertEquals("D", state.inputText)
        assertEquals(
            listOf(FailedDraft(d1.requestId, "B معدّلة"), FailedDraft(d2.requestId, "C")),
            state.failedDrafts
        )

        // Restoring keeps all failed drafts + current text D
        state = state.restoreFailedDrafts()
        assertEquals("B معدّلة\nC\nD", state.inputText)
        assertTrue(state.failedDrafts.isEmpty())
    }

    @Test
    fun test_messageInputDraftState_identical_independent_failed_sends_and_requestId_protection() {
        var state = MessageInputDraftState().onInputChanged("نفس النص")
        val (s1, d1) = state.beginSend()
        state = s1.onSendResult(d1!!.requestId, d1.text, isSuccess = false)
        state = state.startNewDraft("نفس النص")

        val (s2, d2) = state.beginSend()
        state = s2
        assertTrue(d2!!.requestId != d1.requestId)

        // Stale or mismatched requestId / sentText must be ignored
        val unchangedWrongId = state.onSendResult(d1.requestId, d2.text, isSuccess = true)
        assertEquals(state, unchangedWrongId)
        val unchangedWrongText = state.onSendResult(d2.requestId, "نص آخر", isSuccess = true)
        assertEquals(state, unchangedWrongText)

        // Fail second independent send with identical text while user started typing "جديد"
        state = state.onInputChanged("جديد")
        state = state.onSendResult(d2.requestId, d2.text, isSuccess = false)

        // Duplicate result for d2 must be ignored
        assertEquals(state, state.onSendResult(d2.requestId, d2.text, isSuccess = false))

        // Both identical independent failed messages remain distinct by requestId
        assertEquals(
            listOf(FailedDraft(d1.requestId, "نفس النص"), FailedDraft(d2.requestId, "نفس النص")),
            state.failedDrafts
        )
        assertEquals("جديد", state.inputText)

        // Subsequent successful send of "جديد" clears only "جديد" and keeps both failedDrafts intact
        val (s3, d3) = state.beginSend()
        state = s3.onSendResult(d3!!.requestId, d3.text, isSuccess = true)
        assertEquals("", state.inputText)
        assertEquals(2, state.failedDrafts.size)
    }

    @Test
    fun test_messageInputDraftState_retry_failed_draft_success_and_repeat_failure() {
        // Seed an independent detached draft with identical text first
        var base = MessageInputDraftState().onInputChanged("B معدّلة")
        val (s0, d0) = base.beginSend()
        base = s0.onSendResult(d0!!.requestId, d0.text, isSuccess = false).startNewDraft("B")

        // Fail B (id1), edit to "B معدّلة", retry (id2) -> success leaves no old copy of B while keeping d0
        val (s1, d1) = base.beginSend()
        var retrySuccessState = s1.onSendResult(d1!!.requestId, d1.text, isSuccess = false)
            .onInputChanged("B معدّلة")
        val (s2, d2) = retrySuccessState.beginSend()
        retrySuccessState = s2
        assertNull(retrySuccessState.activeFailedDraft)
        retrySuccessState = retrySuccessState.onSendResult(d2!!.requestId, d2.text, isSuccess = true)
        assertEquals("", retrySuccessState.inputText)
        assertNull(retrySuccessState.activeFailedDraft)
        assertEquals(listOf(FailedDraft(d0.requestId, "B معدّلة")), retrySuccessState.failedDrafts)

        // Fail B (id1), edit to "B معدّلة", retry (id2) -> fail again records id2 only without duplicating id1
        val (f1, fd1) = MessageInputDraftState().onInputChanged("B").beginSend()
        var retryFailState = f1.onSendResult(fd1!!.requestId, fd1.text, isSuccess = false)
            .onInputChanged("B معدّلة")
        val (f2, fd2) = retryFailState.beginSend()
        retryFailState = f2.onSendResult(fd2!!.requestId, fd2.text, isSuccess = false)
        assertEquals(FailedDraft(fd2.requestId, "B معدّلة"), retryFailState.activeFailedDraft)
        assertTrue(retryFailState.failedDrafts.isEmpty())
    }

    @Test
    fun test_waslSmsSender_handshake_methods_reject_invalid_or_removed_sim_without_default_fallback() = runBlocking {
        setActiveSimIds(1)
        seedReadyConversation("conv-hs-sim", defaultSubId = 1)

        val invalidSubIds = listOf<Int?>(null, -1, 2)
        for (subId in invalidSubIds) {
            val confirmFailure = runCatching {
                smsSender.sendConfirmPacket(
                    conversationId = "conv-hs-sim",
                    targetPhone = "+967770000001",
                    confirmPayload = "WASL1:CONF:test",
                    confirmMessageId = "confirm1234",
                    subscriptionId = subId
                )
            }
            assertTrue(confirmFailure.isFailure)
            assertTrue(confirmFailure.exceptionOrNull() is IllegalStateException)

            val handshakeFailure = runCatching {
                smsSender.sendHandshakePacket(
                    conversationId = "conv-hs-sim",
                    requestId = "W1111222233334444",
                    packetType = "INIT",
                    sendAttemptId = "0001",
                    payload = "WASL1:INIT:test",
                    targetPhone = "+967770000001",
                    subscriptionId = subId,
                    isRekey = false
                )
            }
            assertTrue(handshakeFailure.isFailure)
            assertTrue(handshakeFailure.exceptionOrNull() is IllegalStateException)
        }
    }

    @Test
    fun test_waslSmsSender_sendTextMessage_failure_marks_message_and_attempt_failed_atomically() = runBlocking {
        setActiveSimIds(1)
        seedReadyConversation("conv-send-fail", defaultSubId = 1)

        var dispatchInvoked = false
        val failingSender = WaslSmsSender(
            context = context,
            database = database,
            simCardManager = simCardManager,
            sendSmsPart = { _, _, _, _, _ ->
                dispatchInvoked = true
                throw RuntimeException("Simulated sendTextMessage failure")
            }
        )

        val result = failingSender.sendEncryptedMessage(
            conversationId = "conv-send-fail",
            plainText = "رسالة ستفشل عند الإرسال",
            targetPhone = "+967770000001",
            subscriptionId = 1
        )

        assertTrue(dispatchInvoked)
        assertTrue(result.isFailure)
        val messages = database.messageDao().getMessagesForConversation("conv-send-fail").first()
        assertEquals(1, messages.size)
        val msg = messages.first()
        assertEquals(MessageStatus.FAILED.name, msg.status)

        val attempt = database.outboundAttemptDao().getAttempt("conv-send-fail", msg.id, "0001")!!
        assertEquals(MessageStatus.FAILED.name, attempt.status)
    }
}
