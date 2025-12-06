package com.supp.repository

import com.supp.database.DatabaseFactory.dbQuery
import com.supp.database.tables.PasswordHistory
import com.supp.database.tables.UserPasswords
import com.supp.models.PasswordHistoryEntry
import com.supp.models.UserPassword
import org.jetbrains.exposed.sql.*
import org.jetbrains.exposed.sql.SqlExpressionBuilder.eq
import org.jetbrains.exposed.sql.SqlExpressionBuilder.notInList
import org.slf4j.LoggerFactory
import java.time.Instant
import java.util.UUID

/**
 * Репозиторий для работы с паролями пользователей.
 * Управляет текущими паролями и историей паролей.
 */
class PasswordRepository {

    private val logger = LoggerFactory.getLogger(PasswordRepository::class.java)

    // ==================== Текущий пароль ====================

    /**
     * Создание записи о пароле пользователя.
     *
     * @param userPassword Данные пароля
     * @return Созданная запись
     */
    suspend fun createPassword(userPassword: UserPassword): UserPassword = dbQuery {
        val insertedId = UserPasswords.insertAndGetId {
            it[userId] = userPassword.userId
            it[passwordHash] = userPassword.passwordHash
            it[salt] = userPassword.salt
            it[createdAt] = Instant.now()
            it[expiresAt] = userPassword.expiresAt
            it[isCompromised] = userPassword.isCompromised
        }

        logger.info("Создан пароль для пользователя: ${userPassword.userId}")

        userPassword.copy(
            id = insertedId.value,
            createdAt = Instant.now()
        )
    }

    /**
     * Получение текущего пароля пользователя.
     *
     * @param userId ID пользователя
     * @return Текущий пароль или null
     */
    suspend fun findCurrentPassword(userId: UUID): UserPassword? = dbQuery {
        UserPasswords.selectAll()
            .where { UserPasswords.userId eq userId }
            .orderBy(UserPasswords.createdAt, SortOrder.DESC)
            .limit(1)
            .map { toUserPassword(it) }
            .singleOrNull()
    }

    /**
     * Получение пароля по ID.
     */
    suspend fun findPasswordById(id: UUID): UserPassword? = dbQuery {
        UserPasswords.selectAll()
            .where { UserPasswords.id eq id }
            .map { toUserPassword(it) }
            .singleOrNull()
    }

    /**
     * Обновление хеша пароля.
     *
     * @param userId ID пользователя
     * @param newPasswordHash Новый хеш пароля
     * @param expiresAt Время истечения пароля
     * @return true если обновление успешно
     */
    suspend fun updatePassword(
        userId: UUID,
        newPasswordHash: String,
        expiresAt: Instant?
    ): Boolean = dbQuery {
        // Сначала сохраняем текущий пароль в историю
        val currentPassword = findCurrentPasswordInternal(userId)
        if (currentPassword != null) {
            addToHistoryInternal(userId, currentPassword.passwordHash)
        }

        // Обновляем текущий пароль
        val updatedCount = UserPasswords.update({ UserPasswords.userId eq userId }) {
            it[passwordHash] = newPasswordHash
            it[UserPasswords.expiresAt] = expiresAt
            it[createdAt] = Instant.now()
            it[isCompromised] = false
        }

        if (updatedCount > 0) {
            logger.info("Обновлён пароль пользователя: $userId")
            true
        } else {
            // Если записи нет, создаём новую
            UserPasswords.insert {
                it[UserPasswords.userId] = userId
                it[passwordHash] = newPasswordHash
                it[UserPasswords.expiresAt] = expiresAt
                it[createdAt] = Instant.now()
                it[isCompromised] = false
            }
            logger.info("Создан пароль для пользователя: $userId")
            true
        }
    }

    /**
     * Пометка пароля как скомпрометированного.
     */
    suspend fun markAsCompromised(userId: UUID): Boolean = dbQuery {
        val updatedCount = UserPasswords.update({ UserPasswords.userId eq userId }) {
            it[isCompromised] = true
        }

        if (updatedCount > 0) {
            logger.warn("Пароль пользователя $userId помечен как скомпрометированный")
        }

        updatedCount > 0
    }

    /**
     * Проверка, истёк ли пароль пользователя.
     */
    suspend fun isPasswordExpired(userId: UUID): Boolean = dbQuery {
        val password = findCurrentPasswordInternal(userId) ?: return@dbQuery true
        password.expiresAt?.let { Instant.now().isAfter(it) } ?: false
    }

    /**
     * Получение даты истечения пароля.
     */
    suspend fun getPasswordExpirationDate(userId: UUID): Instant? = dbQuery {
        UserPasswords.selectAll()
            .where { UserPasswords.userId eq userId }
            .orderBy(UserPasswords.createdAt, SortOrder.DESC)
            .limit(1)
            .map { it[UserPasswords.expiresAt] }
            .singleOrNull()
    }

    /**
     * Удаление пароля пользователя.
     */
    suspend fun deletePassword(userId: UUID): Boolean = dbQuery {
        val deletedCount = UserPasswords.deleteWhere { UserPasswords.userId eq userId }

        if (deletedCount > 0) {
            logger.info("Удалён пароль пользователя: $userId")
        }

        deletedCount > 0
    }

    // ==================== История паролей ====================

    /**
     * Добавление пароля в историю.
     *
     * @param userId ID пользователя
     * @param passwordHash Хеш пароля
     * @return Созданная запись истории
     */
    suspend fun addToHistory(userId: UUID, passwordHash: String): PasswordHistoryEntry = dbQuery {
        addToHistoryInternal(userId, passwordHash)
    }

    /**
     * Внутренний метод добавления в историю (без dbQuery обёртки).
     */
    private fun addToHistoryInternal(userId: UUID, passwordHash: String): PasswordHistoryEntry {
        val insertedId = PasswordHistory.insertAndGetId {
            it[PasswordHistory.userId] = userId
            it[PasswordHistory.passwordHash] = passwordHash
            it[createdAt] = Instant.now()
            it[changedAt] = Instant.now()
        }

        logger.debug("Добавлен пароль в историю для пользователя: $userId")

        return PasswordHistoryEntry(
            id = insertedId.value,
            userId = userId,
            passwordHash = passwordHash,
            createdAt = Instant.now(),
            changedAt = Instant.now()
        )
    }

    /**
     * Получение истории паролей пользователя.
     *
     * @param userId ID пользователя
     * @param limit Максимальное количество записей
     * @return Список записей истории (от новых к старым)
     */
    suspend fun getPasswordHistory(userId: UUID, limit: Int = 10): List<PasswordHistoryEntry> = dbQuery {
        PasswordHistory.selectAll()
            .where { PasswordHistory.userId eq userId }
            .orderBy(PasswordHistory.changedAt, SortOrder.DESC)
            .limit(limit)
            .map { toPasswordHistoryEntry(it) }
    }

    /**
     * Получение хешей паролей из истории.
     *
     * @param userId ID пользователя
     * @param limit Количество последних паролей
     * @return Список хешей
     */
    suspend fun getPasswordHistoryHashes(userId: UUID, limit: Int): List<String> = dbQuery {
        PasswordHistory.selectAll()
            .where { PasswordHistory.userId eq userId }
            .orderBy(PasswordHistory.changedAt, SortOrder.DESC)
            .limit(limit)
            .map { it[PasswordHistory.passwordHash] }
    }

    /**
     * Проверка, использовался ли пароль ранее.
     *
     * @param userId ID пользователя
     * @param passwordHash Хеш пароля для проверки
     * @param historySize Глубина проверки истории
     * @return true если пароль найден в истории
     */
    suspend fun isPasswordInHistory(userId: UUID, passwordHash: String, historySize: Int): Boolean = dbQuery {
        PasswordHistory.selectAll()
            .where { PasswordHistory.userId eq userId }
            .orderBy(PasswordHistory.changedAt, SortOrder.DESC)
            .limit(historySize)
            .any { it[PasswordHistory.passwordHash] == passwordHash }
    }

    /**
     * Очистка старых записей истории паролей.
     * Оставляет только указанное количество последних записей.
     *
     * @param userId ID пользователя
     * @param keepCount Количество записей для сохранения
     * @return Количество удалённых записей
     */
    suspend fun cleanupPasswordHistory(userId: UUID, keepCount: Int): Int = dbQuery {
        // Получаем ID записей для удаления
        val recordsToKeep = PasswordHistory.selectAll()
            .where { PasswordHistory.userId eq userId }
            .orderBy(PasswordHistory.changedAt, SortOrder.DESC)
            .limit(keepCount)
            .map { it[PasswordHistory.id].value }

        if (recordsToKeep.isEmpty()) return@dbQuery 0

        val deletedCount = PasswordHistory.deleteWhere {
            (PasswordHistory.userId eq userId) and
                    (PasswordHistory.id notInList recordsToKeep)
        }

        if (deletedCount > 0) {
            logger.debug("Удалено $deletedCount старых записей из истории паролей пользователя: $userId")
        }

        deletedCount
    }

    /**
     * Удаление всей истории паролей пользователя.
     */
    suspend fun deletePasswordHistory(userId: UUID): Int = dbQuery {
        val deletedCount = PasswordHistory.deleteWhere { PasswordHistory.userId eq userId }

        if (deletedCount > 0) {
            logger.info("Удалена история паролей пользователя: $userId ($deletedCount записей)")
        }

        deletedCount
    }

    /**
     * Подсчёт записей в истории паролей.
     */
    suspend fun countPasswordHistory(userId: UUID): Long = dbQuery {
        PasswordHistory.selectAll()
            .where { PasswordHistory.userId eq userId }
            .count()
    }

    // ==================== Статистика ====================

    /**
     * Получение количества смен паролей за период.
     *
     * @param since Начало периода
     * @return Количество смен паролей
     */
    suspend fun countPasswordChanges(since: Instant): Long = dbQuery {
        PasswordHistory.selectAll()
            .where { PasswordHistory.changedAt greaterEq since }
            .count()
    }

    /**
     * Получение пользователей с истёкшими паролями.
     */
    suspend fun getUsersWithExpiredPasswords(): List<UUID> = dbQuery {
        val now = Instant.now()
        UserPasswords.selectAll()
            .where {
                (UserPasswords.expiresAt.isNotNull()) and
                        (UserPasswords.expiresAt less now)
            }
            .map { it[UserPasswords.userId].value }
    }

    /**
     * Получение пользователей со скомпрометированными паролями.
     */
    suspend fun getUsersWithCompromisedPasswords(): List<UUID> = dbQuery {
        UserPasswords.selectAll()
            .where { UserPasswords.isCompromised eq true }
            .map { it[UserPasswords.userId].value }
    }

    /**
     * Получение среднего возраста паролей в днях.
     */
    suspend fun getAveragePasswordAge(): Double = dbQuery {
        val passwords = UserPasswords.selectAll()
            .map { it[UserPasswords.createdAt] }

        if (passwords.isEmpty()) return@dbQuery 0.0

        val now = Instant.now()
        val totalAgeSeconds = passwords.sumOf { created ->
            now.epochSecond - created.epochSecond
        }

        val averageAgeSeconds = totalAgeSeconds.toDouble() / passwords.size
        averageAgeSeconds / (24 * 60 * 60) // Конвертация в дни
    }

    // ==================== Вспомогательные методы ====================

    /**
     * Внутренний метод получения текущего пароля (без dbQuery обёртки).
     */
    private fun findCurrentPasswordInternal(userId: UUID): UserPassword? {
        return UserPasswords.selectAll()
            .where { UserPasswords.userId eq userId }
            .orderBy(UserPasswords.createdAt, SortOrder.DESC)
            .limit(1)
            .map { toUserPassword(it) }
            .singleOrNull()
    }

    /**
     * Преобразование строки результата в модель UserPassword.
     */
    private fun toUserPassword(row: ResultRow): UserPassword {
        return UserPassword(
            id = row[UserPasswords.id].value,
            userId = row[UserPasswords.userId].value,
            passwordHash = row[UserPasswords.passwordHash],
            salt = row[UserPasswords.salt],
            createdAt = row[UserPasswords.createdAt],
            expiresAt = row[UserPasswords.expiresAt],
            isCompromised = row[UserPasswords.isCompromised]
        )
    }

    /**
     * Преобразование строки результата в модель PasswordHistoryEntry.
     */
    private fun toPasswordHistoryEntry(row: ResultRow): PasswordHistoryEntry {
        return PasswordHistoryEntry(
            id = row[PasswordHistory.id].value,
            userId = row[PasswordHistory.userId].value,
            passwordHash = row[PasswordHistory.passwordHash],
            createdAt = row[PasswordHistory.createdAt],
            changedAt = row[PasswordHistory.changedAt]
        )
    }
}
