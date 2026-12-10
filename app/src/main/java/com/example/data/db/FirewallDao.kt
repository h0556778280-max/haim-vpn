package com.example.data.db

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import androidx.room.Transaction
import kotlinx.coroutines.flow.Flow

@Dao
interface FirewallDao {
    @Query("SELECT * FROM app_rules ORDER BY packageName ASC")
    fun observeAllAppRules(): Flow<List<AppRuleEntity>>

    @Query("SELECT * FROM app_rules ORDER BY packageName ASC")
    fun getAllAppRulesSync(): List<AppRuleEntity>

    @Query("SELECT * FROM app_rules WHERE packageName = :packageName LIMIT 1")
    fun observeAppRule(packageName: String): Flow<AppRuleEntity?>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertAppRule(rule: AppRuleEntity)

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertAppRules(rules: List<AppRuleEntity>)

    @Query("DELETE FROM app_rules WHERE packageName = :packageName")
    suspend fun deleteAppRule(packageName: String)

    @Query("DELETE FROM app_rules")
    suspend fun clearAppRules()

    @Query("SELECT * FROM domain_rules ORDER BY createdAt DESC")
    fun observeAllDomainRules(): Flow<List<DomainRuleEntity>>

    @Query("SELECT * FROM domain_rules ORDER BY createdAt DESC")
    fun getAllDomainRulesSync(): List<DomainRuleEntity>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertDomainRule(rule: DomainRuleEntity): Long

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertDomainRules(rules: List<DomainRuleEntity>)

    @Query("UPDATE domain_rules SET enabled = :enabled WHERE id = :id")
    suspend fun setDomainRuleEnabled(id: Long, enabled: Boolean)

    @Query("UPDATE domain_rules SET matchMode = :matchMode WHERE id = :id")
    suspend fun setDomainRuleMatchMode(id: Long, matchMode: com.example.data.model.DomainMatchMode)

    @Query("UPDATE domain_rules SET includeSubpaths = :includeSubpaths WHERE id = :id")
    suspend fun setDomainRuleIncludeSubpaths(id: Long, includeSubpaths: Boolean)

    @Query("DELETE FROM domain_rules WHERE id = :id")
    suspend fun deleteDomainRule(id: Long)

    @Query("DELETE FROM domain_rules WHERE pattern = :pattern AND listType = :listType AND ((packageName IS NULL AND :packageName IS NULL) OR packageName = :packageName)")
    suspend fun deleteDomainRuleByPattern(pattern: String, listType: com.example.data.model.DomainListType, packageName: String?)

    @Query("DELETE FROM domain_rules WHERE packageName = :packageName")
    suspend fun deleteDomainRulesForPackage(packageName: String)

    @Query("DELETE FROM domain_rules")
    suspend fun clearDomainRules()

    @Query("SELECT * FROM app_signatures ORDER BY packageName ASC")
    fun observeAllAppSignatures(): Flow<List<AppSignatureEntity>>

    @Query("SELECT * FROM app_signatures ORDER BY packageName ASC")
    fun getAllAppSignaturesSync(): List<AppSignatureEntity>

    @Query("SELECT COUNT(*) FROM app_signatures")
    fun countAppSignaturesSync(): Int

    @Query("SELECT * FROM app_signatures WHERE packageName = :packageName LIMIT 1")
    suspend fun getAppSignatureSync(packageName: String): AppSignatureEntity?

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertAppSignature(signature: AppSignatureEntity)

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertAppSignatures(signatures: List<AppSignatureEntity>)

    @Query("DELETE FROM app_signatures WHERE packageName = :packageName")
    suspend fun deleteAppSignature(packageName: String)

    @Query("DELETE FROM app_signatures")
    suspend fun clearAppSignatures()

    @Transaction
    suspend fun resetPackageRulesToDefault(packageName: String) {
        deleteAppRule(packageName)
        deleteDomainRulesForPackage(packageName)
        deleteAppSignature(packageName)
    }

    @Transaction
    suspend fun replaceAllRules(
        appRules: List<AppRuleEntity>,
        domainRules: List<DomainRuleEntity>,
        appSignatures: List<AppSignatureEntity> = emptyList()
    ) {
        clearAppRules()
        clearDomainRules()
        clearAppSignatures()
        if (appRules.isNotEmpty()) insertAppRules(appRules)
        if (domainRules.isNotEmpty()) insertDomainRules(domainRules)
        if (appSignatures.isNotEmpty()) insertAppSignatures(appSignatures)
    }

    @Query("SELECT * FROM connection_logs ORDER BY timestamp DESC LIMIT :limit")
    fun observeRecentLogs(limit: Int = 250): Flow<List<ConnectionLogEntity>>

    @Query("SELECT * FROM connection_logs ORDER BY timestamp DESC LIMIT :limit")
    fun getRecentLogsSync(limit: Int = 250): List<ConnectionLogEntity>

    @Insert(onConflict = OnConflictStrategy.IGNORE)
    suspend fun insertLogs(logs: List<ConnectionLogEntity>)

    @Query("DELETE FROM connection_logs")
    suspend fun clearLogs()

    @Query("DELETE FROM connection_logs WHERE id NOT IN (SELECT id FROM connection_logs ORDER BY timestamp DESC LIMIT :keepCount)")
    suspend fun pruneOldLogs(keepCount: Int = 500)
}
