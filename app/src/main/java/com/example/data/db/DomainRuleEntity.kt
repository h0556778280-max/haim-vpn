package com.example.data.db

import androidx.room.Entity
import androidx.room.Index
import androidx.room.PrimaryKey
import com.example.data.model.ConditionScope
import com.example.data.model.DomainListType
import com.example.data.model.DomainMatchMode

/** A domain (optionally with a path) rule. [packageName] null means it applies to every app. */
@Entity(tableName = "domain_rules", indices = [Index("packageName")])
data class DomainRuleEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0L,
    val pattern: String,
    val pathPattern: String? = null,
    val includeSubpaths: Boolean = true,
    val listType: DomainListType,
    val scope: ConditionScope = ConditionScope.ALWAYS,
    val matchMode: DomainMatchMode = DomainMatchMode.FLEXIBLE,
    val packageName: String? = null,
    val enabled: Boolean = true,
    val createdAt: Long = System.currentTimeMillis()
)
