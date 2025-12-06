package com.supp.repository

import com.supp.database.DatabaseFactory.dbQuery
import com.supp.database.tables.UserSessions
import com.supp.models.DeviceType
import com.supp.models.UserSession
import org.jetbrains.exposed.sql.*
import org.jetbrains.exposed.sql.SqlExpressionBuilder.eq
import org.jetbrains.exposed.sql.SqlExpressionBuilder.isNotNull
import org.jetbrains.exposed.sql.SqlExpressionBuilder.less
import org.slf4j.LoggerFactory
import java.time.Instant
import java.util.UUID

/**
 * Репозиторий для работы с сессиями пользователей.
 * Управляет активными сессиями, токенами и отслеживанием устройств.
 */
class SessionRepository {

    private val logger = LoggerFactory.getLogger(SessionRepository::class.java)

    /**
     * Создание новой сессии.
     *
     * @param session Данные сессии
     * @return Созданная сессия
     */
    suspend fun create(session: UserSession): UserSession = dbQuery {
        val insertedId = UserSessions.insertAndGetId {
            it[userId] = session.userId
            it[deviceId] = session.deviceId
            it[deviceType] = session.deviceType?.value
            it[accessToken] = session.accessToken
            it[refreshToken] = session.refreshToken
            it[ipAddress] = session.ipAddress
            it[userAgent] = session.userAgent
            it[location] = session.location
            it[isActive] = session.isActive
            it[createdAt] = Instant.now()
            it[expiresAt] = session.expiresAt
            it[lastActivity] = Instant.now()
        }

        logger.info("Создана сессия для пользователя: ${session.userId} (ID: $insertedId)")

        session.copy(
            id = insertedId.value,
            createdAt = Instant.now(),
            lastActivity = Instant.now()
        )
    }

    /**
     * Получение сессии по ID.
     */
    suspend fun findById(id: UUID): UserSession? = dbQuery {
        UserSessions.selectAll()
            .where { UserSessions.id eq id }
            .map { toUserSession(it) }
            .singleOrNull()
    }

    /**
     * Получение сессии по refresh токену.
     */
    suspend fun findByRefreshToken(refreshToken: String): UserSession? = dbQuery {
        UserSessions.selectAll()
            .where { UserSessions.refreshToken eq refreshToken }
            .map { toUserSession(it) }
            .singleOrNull()
    }

    /**
     * Получение сессии по access токену.
     */
    suspend fun findByAccessToken(accessToken: String): UserSession? = dbQuery {
        UserSessions.selectAll()
            .where { UserSessions.accessToken eq accessToken }
            .map { toUserSession(it) }
            .singleOrNull()
    }

    /**
     * Получение всех активных сессий пользователя.
     */
    suspend fun findActiveByUserId(userId: UUID): List<UserSession> = dbQuery {
        UserSessions.selectAll()
            .where {
                (UserSessions.userId eq userId) and
                        (UserSessions.isActive eq true)
            }
            .orderBy(UserSessions.lastActivity, SortOrder.DESC)
            .map { toUserSession(it) }
    }

    /**
     * Получение всех сессий пользователя (включая неактивные).
     */
    suspend fun findAllByUserId(userId: UUID): List<UserSession> = dbQuery {
        UserSessions.selectAll()
            .where { UserSessions.userId eq userId }
            .orderBy(UserSessions.createdAt, SortOrder.DESC)
            .map { toUserSession(it) }
    }

    /**
     * Получение сессии пользователя на устройстве.
     */
    suspend fun findByUserIdAndDeviceId(userId: UUID, deviceId: String): UserSession? = dbQuery {
        UserSessions.selectAll()
            .where {
                (UserSessions.userId eq userId) and
                        (UserSessions.deviceId eq deviceId) and
                        (UserSessions.isActive eq true)
            }
            .map { toUserSession(it) }
            .singleOrNull()
    }

    /**
     * Подсчёт активных сессий пользователя.
     */
    suspend fun countActiveByUserId(userId: UUID): Long = dbQuery {
        UserSessions.selectAll()
            .where {
                (UserSessions.userId eq userId) and
                        (UserSessions.isActive eq true)
            }
            .count()
    }

    /**
     * Обновление токенов сессии.
     *
     * @param sessionId ID сессии
     * @param accessToken Новый access токен
     * @param refreshToken Новый refresh токен
     * @param expiresAt Время истечения refresh токена
     * @return true если обновление успешно
     */
    suspend fun updateTokens(
        sessionId: UUID,
        accessToken: String,
        refreshToken: String,
        expiresAt: Instant
    ): Boolean = dbQuery {
        val updatedCount = UserSessions.update({ UserSessions.id eq sessionId }) {
            it[UserSessions.accessToken] = accessToken
            it[UserSessions.refreshToken] = refreshToken
            it[UserSessions.expiresAt] = expiresAt
            it[lastActivity] = Instant.now()
        }

        if (updatedCount > 0) {
            logger.debug("Обновлены токены сессии: $sessionId")
        }

        updatedCount > 0
    }

    /**
     * Обновление времени последней активности.
     */
    suspend fun updateLastActivity(sessionId: UUID): Boolean = dbQuery {
        val updatedCount = UserSessions.update({ UserSessions.id eq sessionId }) {
            it[lastActivity] = Instant.now()
        }
        updatedCount > 0
    }

    /**
     * Обновление IP-адреса сессии.
     */
    suspend fun updateIpAddress(sessionId: UUID, ipAddress: String): Boolean = dbQuery {
        val updatedCount = UserSessions.update({ UserSessions.id eq sessionId }) {
            it[UserSessions.ipAddress] = ipAddress
            it[lastActivity] = Instant.now()
        }
        updatedCount > 0
    }

    /**
     * Деактивация сессии (logout).
     */
    suspend fun deactivate(sessionId: UUID): Boolean = dbQuery {
        val updatedCount = UserSessions.update({ UserSessions.id eq sessionId }) {
            it[isActive] = false
            it[accessToken] = null
            it[refreshToken] = null
        }

        if (updatedCount > 0) {
            logger.info("Деактивирована сессия: $sessionId")
        }

        updatedCount > 0
    }

    /**
     * Деактивация всех сессий пользователя (logout со всех устройств).
     *
     * @param userId ID пользователя
     * @param exceptSessionId ID сессии, которую не нужно деактивировать (опционально)
     * @return Количество деактивированных сессий
     */
    suspend fun deactivateAllByUserId(userId: UUID, exceptSessionId: UUID? = null): Int = dbQuery {
        val updatedCount = UserSessions.update({
            if (exceptSessionId != null) {
                (UserSessions.userId eq userId) and
                        (UserSessions.isActive eq true) and
                        (UserSessions.id neq exceptSessionId)
            } else {
                (UserSessions.userId eq userId) and (UserSessions.isActive eq true)
            }
        }) {
            it[isActive] = false
            it[accessToken] = null
            it[refreshToken] = null
        }

        if (updatedCount > 0) {
            logger.info("Деактивировано $updatedCount сессий пользователя: $userId")
        }

        updatedCount
    }

    /**
     * Деактивация сессии на устройстве.
     */
    suspend fun deactivateByDeviceId(userId: UUID, deviceId: String): Boolean = dbQuery {
        val updatedCount = UserSessions.update({
            (UserSessions.userId eq userId) and
                    (UserSessions.deviceId eq deviceId) and
                    (UserSessions.isActive eq true)
        }) {
            it[isActive] = false
            it[accessToken] = null
            it[refreshToken] = null
        }

        if (updatedCount > 0) {
            logger.info("Деактивирована сессия на устройстве $deviceId пользователя: $userId")
        }

        updatedCount > 0
    }

    /**
     * Удаление сессии.
     */
    suspend fun delete(sessionId: UUID): Boolean = dbQuery {
        val deletedCount = UserSessions.deleteWhere { id eq sessionId }

        if (deletedCount > 0) {
            logger.info("Удалена сессия: $sessionId")
        }

        deletedCount > 0
    }

    /**
     * Удаление всех неактивных сессий пользователя.
     */
    suspend fun deleteInactiveByUserId(userId: UUID): Int = dbQuery {
        val deletedCount = UserSessions.deleteWhere {
            (UserSessions.userId eq userId) and (isActive eq false)
        }

        if (deletedCount > 0) {
            logger.debug("Удалено $deletedCount неактивных сессий пользователя: $userId")
        }

        deletedCount
    }

    /**
     * Удаление истёкших сессий (очистка).
     */
    suspend fun deleteExpiredSessions(): Int = dbQuery {
        val now = Instant.now()
        val deletedCount = UserSessions.deleteWhere {
            (expiresAt.isNotNull()) and (expiresAt less now)
        }

        if (deletedCount > 0) {
            logger.info("Удалено $deletedCount истёкших сессий")
        }

        deletedCount
    }

    /**
     * Удаление неактивных сессий старше указанного времени.
     *
     * @param olderThan Минимальный возраст сессии для удаления
     */
    suspend fun deleteInactiveSessions(olderThan: Instant): Int = dbQuery {
        val deletedCount = UserSessions.deleteWhere {
            (isActive eq false) and (lastActivity less olderThan)
        }

        if (deletedCount > 0) {
            logger.info("Удалено $deletedCount старых неактивных сессий")
        }

        deletedCount
    }

    /**
     * Проверка, активна ли сессия.
     */
    suspend fun isSessionActive(sessionId: UUID): Boolean = dbQuery {
        UserSessions.selectAll()
            .where {
                (UserSessions.id eq sessionId) and
                        (UserSessions.isActive eq true)
            }
            .count() > 0
    }

    /**
     * Проверка, не истекла ли сессия.
     */
    suspend fun isSessionValid(sessionId: UUID): Boolean = dbQuery {
        val now = Instant.now()
        UserSessions.selectAll()
            .where {
                (UserSessions.id eq sessionId) and
                        (UserSessions.isActive eq true) and
                        ((UserSessions.expiresAt.isNull()) or (UserSessions.expiresAt greater now))
            }
            .count() > 0
    }

    // ==================== Статистика ====================

    /**
     * Получение количества активных сессий.
     */
    suspend fun countActiveSessions(): Long = dbQuery {
        UserSessions.selectAll()
            .where { UserSessions.isActive eq true }
            .count()
    }

    /**
     * Получение количества сессий, созданных за период.
     */
    suspend fun countSessionsCreatedSince(since: Instant): Long = dbQuery {
        UserSessions.selectAll()
            .where { UserSessions.createdAt greaterEq since }
            .count()
    }

    /**
     * Получение уникальных IP-адресов активных сессий.
     */
    suspend fun getUniqueActiveIpAddresses(): List<String> = dbQuery {
        UserSessions.selectAll()
            .where { UserSessions.isActive eq true }
            .mapNotNull { it[UserSessions.ipAddress] }
            .distinct()
    }

    /**
     * Получение статистики по типам устройств.
     */
    suspend fun getDeviceTypeStats(): Map<String, Long> = dbQuery {
        UserSessions.selectAll()
            .where { UserSessions.isActive eq true }
            .groupBy { it[UserSessions.deviceType] ?: "unknown" }
            .mapValues { it.value.size.toLong() }
    }

    /**
     * Получение последней активности пользователя.
     */
    suspend fun getLastActivityByUserId(userId: UUID): Instant? = dbQuery {
        UserSessions.selectAll()
            .where { UserSessions.userId eq userId }
            .orderBy(UserSessions.lastActivity, SortOrder.DESC)
            .limit(1)
            .map { it[UserSessions.lastActivity] }
            .singleOrNull()
    }

    /**
     * Получение последнего IP-адреса входа пользователя.
     */
    suspend fun getLastLoginIpByUserId(userId: UUID): String? = dbQuery {
        UserSessions.selectAll()
            .where { UserSessions.userId eq userId }
            .orderBy(UserSessions.createdAt, SortOrder.DESC)
            .limit(1)
            .map { it[UserSessions.ipAddress] }
            .singleOrNull()
    }

    // ==================== Вспомогательные методы ====================

    /**
     * Преобразование строки результата в модель UserSession.
     */
    private fun toUserSession(row: ResultRow): UserSession {
        return UserSession(
            id = row[UserSessions.id].value,
            userId = row[UserSessions.userId].value,
            deviceId = row[UserSessions.deviceId],
            deviceType = row[UserSessions.deviceType]?.let { DeviceType.fromString(it) },
            accessToken = row[UserSessions.accessToken],
            refreshToken = row[UserSessions.refreshToken],
            ipAddress = row[UserSessions.ipAddress],
            userAgent = row[UserSessions.userAgent],
            location = row[UserSessions.location],
            isActive = row[UserSessions.isActive],
            createdAt = row[UserSessions.createdAt],
            expiresAt = row[UserSessions.expiresAt],
            lastActivity = row[UserSessions.lastActivity]
        )
    }
}
