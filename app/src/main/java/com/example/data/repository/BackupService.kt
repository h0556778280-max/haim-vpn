package com.example.data.repository

import com.example.data.backup.FirewallBackupCodec
import com.example.data.db.FirewallDao
import com.example.data.preferences.SettingsRepository
import kotlinx.coroutines.flow.first

/** Export / import of settings and rules as one JSON document (format owned by [FirewallBackupCodec]). */
internal class BackupService(
    private val dao: FirewallDao,
    private val settings: SettingsRepository,
    private val signatures: SignatureGuard
) {
    class Counts(val appRules: Int, val domainRules: Int)

    suspend fun export(): String = FirewallBackupCodec.encode(
        settings.settingsFlow.first(),
        dao.getAllAppRulesSync(),
        dao.getAllDomainRulesSync(),
        dao.getAllAppSignaturesSync()
    )

    /** Replaces the current settings and rules with the backup's; signatures are re-verified when protection is on. */
    suspend fun import(json: String): Counts {
        val payload = FirewallBackupCodec.decode(json)
        settings.applyImportedSettings(payload.settings)
        dao.replaceAllRules(payload.appRules, payload.domainRules, payload.appSignatures)
        if (payload.settings.advancedSignatureProtection) signatures.reconcileAll(recordMissing = true)
        return Counts(payload.appRules.size, payload.domainRules.size)
    }
}
