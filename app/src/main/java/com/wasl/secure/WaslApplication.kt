package com.wasl.secure

import android.app.Application
import android.util.Log
import com.wasl.secure.core.crypto.IdentityManager
import com.wasl.secure.core.crypto.KeystoreManager
import com.wasl.secure.core.protocol.HandshakeManager
import com.wasl.secure.data.local.DatabaseSecurityManager
import com.wasl.secure.data.local.WaslDatabase
import com.wasl.secure.telephony.HandshakeSessionCoordinator
import com.wasl.secure.telephony.MessageChunkManager
import com.wasl.secure.telephony.SimCardManager
import com.wasl.secure.telephony.WaslSmsSender
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import net.sqlcipher.database.SQLiteDatabase

class WaslApplication : Application() {

    companion object {
        private const val TAG = "WaslApplication"
        private const val SEVEN_DAYS_MS = 7L * 24L * 60L * 60L * 1000L
    }

    lateinit var database: WaslDatabase
        private set

    lateinit var keystoreManager: KeystoreManager
        private set

    lateinit var identityManager: IdentityManager
        private set

    lateinit var databaseSecurityManager: DatabaseSecurityManager
        private set

    lateinit var handshakeManager: HandshakeManager
        private set

    lateinit var simCardManager: SimCardManager
        private set

    lateinit var smsSender: WaslSmsSender
        private set

    lateinit var handshakeSessionCoordinator: HandshakeSessionCoordinator
        private set

    var isSecurityLockdown: Boolean = false
        private set

    private lateinit var startupRecoveryJob: Job

    suspend fun awaitStartupRecovery() {
        if (::startupRecoveryJob.isInitialized) {
            startupRecoveryJob.join()
        }
    }

    override fun onCreate() {
        super.onCreate()

        // 1. Initialize SQLCipher native cryptographic binaries
        SQLiteDatabase.loadLibs(this)

        // 2. Initialize Android Keystore master envelope manager
        keystoreManager = KeystoreManager()

        // 3. Initialize identity manager and verify key integrity
        identityManager = IdentityManager(this, keystoreManager)
        if (!identityManager.isHealthy()) {
            isSecurityLockdown = true
        }

        handshakeManager = HandshakeManager(identityManager)

        // 4. Initialize secure database using Keystore-wrapped DEK (No hardcoded passphrases)
        databaseSecurityManager = DatabaseSecurityManager(this, keystoreManager)
        val dek = databaseSecurityManager.getOrResolveDatabaseKey()
        database = WaslDatabase.getInstance(this, dek, databaseSecurityManager)

        // 5. Initialize SIM, Telephony SMS, and Handshake Session Coordinator services
        simCardManager = SimCardManager(this, database)
        smsSender = WaslSmsSender(this, database, simCardManager)
        handshakeSessionCoordinator = HandshakeSessionCoordinator(
            context = this,
            database = database,
            handshakeManager = handshakeManager,
            simCardManager = simCardManager,
            smsSender = smsSender
        )

        // 6. Atomically fail orphaned SENDING attempts/messages and purge expired incomplete chunks on startup
        startupRecoveryJob = CoroutineScope(Dispatchers.IO).launch {
            try {
                database.messageDao().failOrphanedSendingAttemptsOnStartupAtomic(
                    database.outboundAttemptDao()
                )
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                Log.e(TAG, "Failed to fail orphaned SENDING attempts on startup", e)
            }
            try {
                database.messageChunkDao().purgeExpiredAttemptsAtomic(
                    System.currentTimeMillis() - MessageChunkManager.CHUNK_EXPIRY_MS
                )
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                Log.e(TAG, "Failed to purge expired incomplete message chunks on startup", e)
            }
            try {
                val cutoffMs = System.currentTimeMillis() - SEVEN_DAYS_MS
                val conversations = database.conversationDao().getAllConversations().first()
                for (conv in conversations) {
                    val prevPacketConvId = conv.previousSharedPacketConvId
                    val retiredAt = conv.previousSessionRetiredAt
                    if (!prevPacketConvId.isNullOrBlank() && retiredAt != null && retiredAt <= cutoffMs) {
                        try {
                            database.conversationDao().clearPreviousSessionIfEligibleAtomic(
                                handshakeDao = database.handshakeDao(),
                                conversationId = conv.id,
                                expectedPreviousPacketConvId = prevPacketConvId,
                                cutoffTimestampMs = cutoffMs
                            )
                        } catch (e: CancellationException) {
                            throw e
                        } catch (e: Exception) {
                            Log.e(TAG, "Failed to clear retired previous session for conversation ${conv.id}", e)
                        }
                    }
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                Log.e(TAG, "Failed to enumerate conversations for previous session cleanup", e)
            }
        }
    }
}
