package com.example.data.db

import androidx.room.TypeConverter
import com.example.data.model.AppRuleAction
import com.example.data.model.ConditionScope
import com.example.data.model.DomainFilterMode
import com.example.data.model.DomainListType
import com.example.data.model.DomainMatchMode
import com.example.data.model.FilterProvider
import com.example.data.model.NetworkTransport

class FirewallConverters {
    @TypeConverter
    fun fromAppRuleAction(value: AppRuleAction): String = value.name

    @TypeConverter
    fun toAppRuleAction(value: String): AppRuleAction =
        runCatching { AppRuleAction.valueOf(value) }.getOrDefault(AppRuleAction.ALLOW)

    @TypeConverter
    fun fromDomainFilterMode(value: DomainFilterMode): String = value.name

    @TypeConverter
    fun toDomainFilterMode(value: String): DomainFilterMode =
        runCatching { DomainFilterMode.valueOf(value) }.getOrDefault(DomainFilterMode.USE_GLOBAL)

    @TypeConverter
    fun fromConditionScope(value: ConditionScope): String = value.name

    @TypeConverter
    fun toConditionScope(value: String): ConditionScope =
        runCatching { ConditionScope.valueOf(value) }.getOrDefault(ConditionScope.ALWAYS)

    @TypeConverter
    fun fromDomainListType(value: DomainListType): String = value.name

    @TypeConverter
    fun toDomainListType(value: String): DomainListType =
        runCatching { DomainListType.valueOf(value) }.getOrDefault(DomainListType.BLACKLIST)

    @TypeConverter
    fun fromDomainMatchMode(value: DomainMatchMode): String = value.name

    @TypeConverter
    fun toDomainMatchMode(value: String): DomainMatchMode =
        runCatching { DomainMatchMode.valueOf(value) }.getOrDefault(DomainMatchMode.FLEXIBLE)

    @TypeConverter
    fun fromNetworkTransport(value: NetworkTransport): String = value.name

    @TypeConverter
    fun toNetworkTransport(value: String): NetworkTransport =
        runCatching { NetworkTransport.valueOf(value) }.getOrDefault(NetworkTransport.UNKNOWN)

    @TypeConverter
    fun fromFilterProvider(value: FilterProvider): String = value.name

    @TypeConverter
    fun toFilterProvider(value: String): FilterProvider =
        runCatching { FilterProvider.valueOf(value) }.getOrDefault(FilterProvider.UNKNOWN)
}
