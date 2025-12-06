package com.supp.repository

import com.supp.database.DatabaseFactory.dbQuery
import com.supp.database.tables.SecurityEvents
import com.supp.models.EventStatus
import com.supp.models.SecurityEvent
import com.supp.models.SecurityEventType
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonObject
import org.jetbrains.exposed.sql.*
import org.jetbrains.exposed.sql.SqlExpressionBuilder.eq
import org.jetbrains.exposed.sql.SqlExpressionBuilder.less
import org.slf4j.LoggerFactory
import java.time.Instant
import java.util.UUID

/**
 * Репозиторий для работы с событиями безопасности (аудит-лог).
 * Отвечает за логирование и запрос событий безопасности.
 */
class SecurityEventRepository {

    private val logger = LoggerFactory.getLogger(SecurityEventRepository::class.java)
    private val securityLogger = LoggerFactory.getLogger("com.supp.audit")

    /**
     * Создание записи о событии безопасности.
     *
     * @param event Данные события
     * @return Созданное событие
     */
    suspend fun create(event: SecurityEvent): SecurityEvent = dbQuery {
        val insertedId = SecurityEvents.insertAndGetId {
            it[userId] = event.userId
            it[eventType] = event.eventType.value
            it[eventStatus] = event.eventStatus.value
            it[ipAddress] = event.ipAddress
            it[userAgent] = event.userAgent
            it[deviceId] = event.deviceId
            it[location] = event.location
            it[details] = event.details?.let { details ->
                JsonObject(details.mapValues { (_, v) ->
                    kotlinx.serialization.json.JsonPrimitive(v?.toString() ?: "null")
                })
            }
            it[riskScore] = event.riskScore
            it[createdAt] = Instant.now()
        }

        // Логируем в файл аудита
        securityLogger.info(
            "EVENT: ${event.eventType.value} | STATUS: ${event.eventStatus.value} | " +
                    "USER: ${event.userId ?: "anonymous"} | IP: ${event.ipAddress ?: "unknown"} | " +
                    "RISK: ${event.riskScore}"
        )

        logger.debug("Создано событие безопасности: ${event.eventType.value} (ID: $insertedId)")

        event.copy(
            id = insertedId.value,
            createdAt = Instant.now()
        )
    }

    /**
     * Получение события по ID.
     */
    suspend fun findById(id: UUID): SecurityEvent? = dbQuery {
        SecurityEvents.selectAll()
            .where { SecurityEvents.id eq id }
            .map { toSecurityEvent(it) }
            .singleOrNull()
    }

    /**
     * Получение событий пользователя.
     *
     * @param userId ID пользователя
     * @param limit Максимальное количество записей
     * @param offset Смещение для пагинации
     * @return Список событий (от новых к старым)
     */
    suspend fun findByUserId(
        userId: UUID,
        limit: Int = 100,
        offset: Long = 0
    ): List<SecurityEvent> = dbQuery {
        SecurityEvents.selectAll()
            .where { SecurityEvents.userId eq userId }
            .orderBy(SecurityEvents.createdAt, SortOrder.DESC)
            .limit(limit, offset)
            .map { toSecurityEvent(it) }
    }

    /**
     * Получение событий по типу.
     *
     * @param eventType Тип события
     * @param since Начало периода
     * @param limit Максимальное количество записей
     */
    suspend fun findByEventType(
        eventType: SecurityEventType,
        since: Instant? = null,
        limit: Int = 100
    ): List<SecurityEvent> = dbQuery {
        var query = SecurityEvents.selectAll()
            .where { SecurityEvents.eventType eq eventType.value }

        since?.let { sinceTime ->
            query = query.andWhere { SecurityEvents.createdAt greaterEq sinceTime }
        }

        query
            .orderBy(SecurityEvents.createdAt, SortOrder.DESC)
            .limit(limit)
            .map { toSecurityEvent(it) }
    }

    /**
     * Получение событий по статусу.
     */
    suspend fun findByEventStatus(
        eventStatus: EventStatus,
        since: Instant? = null,
        limit: Int = 100
    ): List<SecurityEvent> = dbQuery {
        var query = SecurityEvents.selectAll()
            .where { SecurityEvents.eventStatus eq eventStatus.value }

        since?.let { sinceTime ->
            query = query.andWhere { SecurityEvents.createdAt greaterEq sinceTime }
        }

        query
            .orderBy(SecurityEvents.createdAt, SortOrder.DESC)
            .limit(limit)
            .map { toSecurityEvent(it) }
    }

    /**
     * Получение событий с фильтрацией и пагинацией.
     *
     * @param userId Фильтр по пользователю
     * @param eventTypes Фильтр по типам событий
     * @param eventStatuses Фильтр по статусам
     * @param startDate Начало периода
     * @param endDate Конец периода
     * @param ipAddress Фильтр по IP-адресу
     * @param minRiskScore Минимальный уровень риска
     * @param page Номер страницы
     * @param pageSize Размер страницы
     * @param sortBy Поле сортировки
     * @param sortOrder Порядок сортировки
     */
    suspend fun findWithFilters(
        userId: UUID? = null,
        eventTypes: List<SecurityEventType>? = null,
        eventStatuses: List<EventStatus>? = null,
        startDate: Instant? = null,
        endDate: Instant? = null,
        ipAddress: String? = null,
        minRiskScore: Int? = null,
        page: Int = 1,
        pageSize: Int = 50,
        sortBy: String = "createdAt",
        sortOrder: SortOrder = SortOrder.DESC
    ): Pair<List<SecurityEvent>, Long> = dbQuery {
        var query = SecurityEvents.selectAll()

        // Применяем фильтры
        userId?.let { uid ->
            query = query.andWhere { SecurityEvents.userId eq uid }
        }

        eventTypes?.takeIf { it.isNotEmpty() }?.let { types ->
            query = query.andWhere {
                SecurityEvents.eventType inList types.map { it.value }
            }
        }

        eventStatuses?.takeIf { it.isNotEmpty() }?.let { statuses ->
            query = query.andWhere {
                SecurityEvents.eventStatus inList statuses.map { it.value }
            }
        }

        startDate?.let { start ->
            query = query.andWhere { SecurityEvents.createdAt greaterEq start }
        }

        endDate?.let { end ->
            query = query.andWhere { SecurityEvents.createdAt lessEq end }
        }

        ipAddress?.let { ip ->
            query = query.andWhere { SecurityEvents.ipAddress eq ip }
        }

        minRiskScore?.let { minScore ->
            query = query.andWhere { SecurityEvents.riskScore greaterEq minScore }
        }

        // Подсчёт общего количества
        val totalCount = query.count()

        // Определяем колонку для сортировки
        val sortColumn = when (sortBy.lowercase()) {
            "createdat" -> SecurityEvents.createdAt
            "eventtype" -> SecurityEvents.eventType
            "eventstatus" -> SecurityEvents.eventStatus
            "riskscore" -> SecurityEvents.riskScore
            else -> SecurityEvents.createdAt
        }

        // Применяем сортировку и пагинацию
        val events = query
            .orderBy(sortColumn, sortOrder)
            .limit(pageSize, ((page - 1) * pageSize).toLong())
            .map { toSecurityEvent(it) }

        Pair(events, totalCount)
    }

    /**
     * Получение событий по IP-адресу.
     */
    suspend fun findByIpAddress(
        ipAddress: String,
        since: Instant? = null,
        limit: Int = 100
    ): List<SecurityEvent> = dbQuery {
        var query = SecurityEvents.selectAll()
            .where { SecurityEvents.ipAddress eq ipAddress }

        since?.let { sinceTime ->
            query = query.andWhere { SecurityEvents.createdAt greaterEq sinceTime }
        }

        query
            .orderBy(SecurityEvents.createdAt, SortOrder.DESC)
            .limit(limit)
            .map { toSecurityEvent(it) }
    }

    /**
     * Получение событий с высоким уровнем риска.
     *
     * @param minRiskScore Минимальный уровень риска (0-100)
     * @param since Начало периода
     * @param limit Максимальное количество записей
     */
    suspend fun findHighRiskEvents(
        minRiskScore: Int = 50,
        since: Instant? = null,
        limit: Int = 100
    ): List<SecurityEvent> = dbQuery {
        var query = SecurityEvents.selectAll()
            .where { SecurityEvents.riskScore greaterEq minRiskScore }

        since?.let { sinceTime ->
            query = query.andWhere { SecurityEvents.createdAt greaterEq sinceTime }
        }

        query
            .orderBy(SecurityEvents.riskScore, SortOrder.DESC)
            .orderBy(SecurityEvents.createdAt, SortOrder.DESC)
            .limit(limit)
            .map { toSecurityEvent(it) }
    }

    /**
     * Подсчёт неудачных попыток входа пользователя за период.
     */
    suspend fun countFailedLoginAttempts(
        userId: UUID,
        since: Instant
    ): Long = dbQuery {
        SecurityEvents.selectAll()
            .where {
                (SecurityEvents.userId eq userId) and
                        (SecurityEvents.eventType eq SecurityEventType.LOGIN_FAILED.value) and
                        (SecurityEvents.createdAt greaterEq since)
            }
            .count()
    }

    /**
     * Подсчёт неудачных попыток входа с IP-адреса за период.
     */
    suspend fun countFailedLoginAttemptsFromIp(
        ipAddress: String,
        since: Instant
    ): Long = dbQuery {
        SecurityEvents.selectAll()
            .where {
                (SecurityEvents.ipAddress eq ipAddress) and
                        (SecurityEvents.eventType eq SecurityEventType.LOGIN_FAILED.value) and
                        (SecurityEvents.createdAt greaterEq since)
            }
            .count()
    }

    /**
     * Получение последнего успешного входа пользователя.
     */
    suspend fun getLastSuccessfulLogin(userId: UUID): SecurityEvent? = dbQuery {
        SecurityEvents.selectAll()
            .where {
                (SecurityEvents.userId eq userId) and
                        (SecurityEvents.eventType eq SecurityEventType.LOGIN.value) and
                        (SecurityEvents.eventStatus eq EventStatus.SUCCESS.value)
            }
            .orderBy(SecurityEvents.createdAt, SortOrder.DESC)
            .limit(1)
            .map { toSecurityEvent(it) }
            .singleOrNull()
    }

    // ==================== Статистика ====================

    /**
     * Получение статистики событий за период.
     */
    suspend fun getStatistics(since: Instant): SecurityEventStatistics = dbQuery {
        val events = SecurityEvents.selectAll()
            .where { SecurityEvents.createdAt greaterEq since }

        val totalEvents = events.count().toInt()

        val successfulLogins = SecurityEvents.selectAll()
            .where {
                (SecurityEvents.createdAt greaterEq since) and
                        (SecurityEvents.eventType eq SecurityEventType.LOGIN.value) and
                        (SecurityEvents.eventStatus eq EventStatus.SUCCESS.value)
            }
            .count().toInt()

        val failedLogins = SecurityEvents.selectAll()
            .where {
                (SecurityEvents.createdAt greaterEq since) and
                        (SecurityEvents.eventType eq SecurityEventType.LOGIN_FAILED.value)
            }
            .count().toInt()

        val passwordChanges = SecurityEvents.selectAll()
            .where {
                (SecurityEvents.createdAt greaterEq since) and
                        (SecurityEvents.eventType eq SecurityEventType.PASSWORD_CHANGE.value)
            }
            .count().toInt()

        val suspiciousActivities = SecurityEvents.selectAll()
            .where {
                (SecurityEvents.createdAt greaterEq since) and
                        (SecurityEvents.eventStatus eq EventStatus.SUSPICIOUS.value)
            }
            .count().toInt()

        val accountLocks = SecurityEvents.selectAll()
            .where {
                (SecurityEvents.createdAt greaterEq since) and
                        (SecurityEvents.eventType eq SecurityEventType.ACCOUNT_LOCKED.value)
            }
            .count().toInt()

        // Средний уровень риска
        val riskScores = SecurityEvents.selectAll()
            .where { SecurityEvents.createdAt greaterEq since }
            .map { it[SecurityEvents.riskScore] }

        val averageRiskScore = if (riskScores.isNotEmpty()) {
            riskScores.average()
        } else {
            0.0
        }

        SecurityEventStatistics(
            totalEvents = totalEvents,
            successfulLogins = successfulLogins,
            failedLogins = failedLogins,
            passwordChanges = passwordChanges,
            suspiciousActivities = suspiciousActivities,
            accountLocks = accountLocks,
            averageRiskScore = averageRiskScore
        )
    }

    /**
     * Получение уникальных IP-адресов за период.
     */
    suspend fun getUniqueIpAddresses(since: Instant): List<String> = dbQuery {
        SecurityEvents.selectAll()
            .where { SecurityEvents.createdAt greaterEq since }
            .mapNotNull { it[SecurityEvents.ipAddress] }
            .distinct()
    }

    /**
     * Получение пользователей с наибольшим количеством подозрительных событий.
     */
    suspend fun getTopRiskUsers(
        since: Instant,
        limit: Int = 10
    ): List<UserRiskSummary> = dbQuery {
        SecurityEvents.selectAll()
            .where {
                (SecurityEvents.createdAt greaterEq since) and
                        (SecurityEvents.userId.isNotNull())
            }
            .groupBy { it[SecurityEvents.userId]!! }
            .map { (userId, events) ->
                val failedAttempts = events.count {
                    it[SecurityEvents.eventStatus] == EventStatus.FAILED.value
                }
                val avgRiskScore = events.map { it[SecurityEvents.riskScore] }.average()

                UserRiskSummary(
                    userId = userId.value,
                    totalEvents = events.size,
                    failedAttempts = failedAttempts,
                    averageRiskScore = avgRiskScore
                )
            }
            .sortedByDescending { it.averageRiskScore }
            .take(limit)
    }

    // ==================== Очистка ====================

    /**
     * Удаление старых событий.
     *
     * @param olderThan Удалить события старше этой даты
     * @return Количество удалённых записей
     */
    suspend fun deleteOldEvents(olderThan: Instant): Int = dbQuery {
        val deletedCount = SecurityEvents.deleteWhere {
            createdAt less olderThan
        }

        if (deletedCount > 0) {
            logger.info("Удалено $deletedCount старых событий безопасности")
        }

        deletedCount
    }

    /**
     * Удаление событий пользователя (для GDPR compliance).
     */
    suspend fun deleteByUserId(userId: UUID): Int = dbQuery {
        val deletedCount = SecurityEvents.deleteWhere {
            SecurityEvents.userId eq userId
        }

        if (deletedCount > 0) {
            logger.info("Удалено $deletedCount событий пользователя: $userId")
        }

        deletedCount
    }

    // ==================== Вспомогательные методы ====================

    /**
     * Быстрое создание события (упрощённый метод).
     */
    suspend fun logEvent(
        eventType: SecurityEventType,
        eventStatus: EventStatus,
        userId: UUID? = null,
        ipAddress: String? = null,
        userAgent: String? = null,
        deviceId: String? = null,
        details: Map<String, Any?>? = null,
        riskScore: Int = 0
    ): SecurityEvent {
        val event = SecurityEvent(
            id = UUID.randomUUID(),
            userId = userId,
            eventType = eventType,
            eventStatus = eventStatus,
            ipAddress = ipAddress,
            userAgent = userAgent,
            deviceId = deviceId,
            details = details,
            riskScore = riskScore
        )
        return create(event)
    }

    /**
     * Преобразование строки результата в модель SecurityEvent.
     */
    private fun toSecurityEvent(row: ResultRow): SecurityEvent {
        val detailsJson = row[SecurityEvents.details]

        @Suppress("UNCHECKED_CAST")
        val detailsMap: Map<String, Any?>? = detailsJson?.let { json ->
            json.entries.associate { (key, value) ->
                key to value.toString().removeSurrounding("\"")
            }
        }

        return SecurityEvent(
            id = row[SecurityEvents.id].value,
            userId = row[SecurityEvents.userId]?.value,
            eventType = SecurityEventType.fromString(row[SecurityEvents.eventType])
                ?: SecurityEventType.SUSPICIOUS_ACTIVITY,
            eventStatus = EventStatus.fromString(row[SecurityEvents.eventStatus])
                ?: EventStatus.FAILED,
            ipAddress = row[SecurityEvents.ipAddress],
            userAgent = row[SecurityEvents.userAgent],
            deviceId = row[SecurityEvents.deviceId],
            location = row[SecurityEvents.location],
            details = detailsMap,
            riskScore = row[SecurityEvents.riskScore],
            createdAt = row[SecurityEvents.createdAt]
        )
    }
}

/**
 * Статистика событий безопасности.
 */
data class SecurityEventStatistics(
    val totalEvents: Int,
    val successfulLogins: Int,
    val failedLogins: Int,
    val passwordChanges: Int,
    val suspiciousActivities: Int,
    val accountLocks: Int,
    val averageRiskScore: Double
)

/**
 * Сводка по рискам пользователя.
 */
data class UserRiskSummary(
    val userId: UUID,
    val totalEvents: Int,
    val failedAttempts: Int,
    val averageRiskScore: Double
)
