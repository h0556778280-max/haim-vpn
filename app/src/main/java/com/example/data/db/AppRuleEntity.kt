package com.example.data.db

import androidx.room.Entity
import androidx.room.PrimaryKey
import com.example.data.model.AppRuleAction
import com.example.data.model.DomainFilterMode

@Entity(tableName = "app_rules")
data class AppRuleEntity(
    @PrimaryKey
    val packageName: String,
    val defaultAction: AppRuleAction = AppRuleAction.BLOCK,
    val wifiAction: AppRuleAction = AppRuleAction.INHERIT,
    val cellularAction: AppRuleAction = AppRuleAction.INHERIT,
    val netfreeAction: AppRuleAction = AppRuleAction.INHERIT,
    val etrogAction: AppRuleAction = AppRuleAction.INHERIT,
    val domainFilterMode: DomainFilterMode = DomainFilterMode.USE_GLOBAL,
    val updatedAt: Long = System.currentTimeMillis()
)
