package com.supp.repository

import com.supp.database.DatabaseFactory.dbQuery
import com.supp.database.tables.Departments
import com.supp.database.tables.PasswordPolicies
import com.supp.database.tables.Users
import com.supp.models.PasswordPolicy
import org.jetbrains.exposed.sql.*
import org.jetbrains.exposed.sql.SqlExpressionBuilder.eq
import org.slf4j.LoggerFactory
import java.time.Instant
import java.util.UUID

/**
 * Репозиторий для работы с парольными политиками.
 * Управляет политиками для отделов и глобальной политикой организации.
 */
class PasswordPolicyRepository {

    private val logger = LoggerFactory.getLogger(PasswordPolicyRepository::class.java)

    /**
     * Создание новой парольной политики.
     *
     * @param policy Данные политики
     * @return Созданная политика
     */
    suspend fun create(policy: PasswordPolicy): PasswordPolicy = dbQuery {
        val insertedId = PasswordPolicies.insertAndGetId {
            it[name] = policy.name
            it[departmentId] = policy.departmentId
            it[minLength] = policy.minLength
            it[requireUppercase] = policy.requireUppercase
            it[requireLowercase] = policy.requireLowercase
            it[requireNumbers] = policy.requireNumbers
            it[requireSpecialChars] = policy.requireSpecialChars
            it[maxAgeDays] = policy.maxAgeDays
            it[historySize] = policy.historySize
            it[preventCommonPasswords] = policy.preventCommonPasswords
            it[createdAt] = Instant.now()
        }

        logger.info("Создана парольная политика: ${policy.name} (ID: $insertedId, отдел: ${policy.departmentId})")

        policy.copy(
            id = insertedId.value,
            createdAt = Instant.now()
        )
    }

    /**
     * Получение политики по ID.
     */
    suspend fun findById(id: UUID): PasswordPolicy? = dbQuery {
        PasswordPolicies.selectAll()
            .where { PasswordPolicies.id eq id }
            .map { toPasswordPolicy(it) }
            .singleOrNull()
    }

    /**
     * Получение политики для отдела.
     *
     * @param departmentId ID отдела
     * @return Политика отдела или null
     */
    suspend fun findByDepartmentId(departmentId: UUID): PasswordPolicy? = dbQuery {
        PasswordPolicies.selectAll()
            .where { PasswordPolicies.departmentId eq departmentId }
            .map { toPasswordPolicy(it) }
            .singleOrNull()
    }

    /**
     * Получение глобальной политики (без привязки к отделу).
     */
    suspend fun findGlobalPolicy(): PasswordPolicy? = dbQuery {
        PasswordPolicies.selectAll()
            .where { PasswordPolicies.departmentId.isNull() }
            .orderBy(PasswordPolicies.createdAt, SortOrder.DESC)
            .limit(1)
            .map { toPasswordPolicy(it) }
            .singleOrNull()
    }

    /**
     * Получение применимой политики для пользователя.
     * Сначала ищет политику отдела, затем глобальную.
     *
     * @param departmentId ID отдела пользователя (может быть null)
     * @return Применимая политика или null
     */
    suspend fun findApplicablePolicy(departmentId: UUID?): PasswordPolicy? = dbQuery {
        // Сначала пробуем найти политику для отдела
        departmentId?.let { deptId ->
            val departmentPolicy = PasswordPolicies.selectAll()
                .where { PasswordPolicies.departmentId eq deptId }
                .map { toPasswordPolicy(it) }
                .singleOrNull()

            if (departmentPolicy != null) {
                return@dbQuery departmentPolicy
            }

            // Если не найдена, ищем политику родительского отдела
            var currentDeptId: UUID? = deptId
            while (currentDeptId != null) {
                val parentDeptId = Departments.selectAll()
                    .where { Departments.id eq currentDeptId }
                    .map { it[Departments.parentDepartmentId]?.value }
                    .singleOrNull()

                if (parentDeptId != null) {
                    val parentPolicy = PasswordPolicies.selectAll()
                        .where { PasswordPolicies.departmentId eq parentDeptId }
                        .map { toPasswordPolicy(it) }
                        .singleOrNull()

                    if (parentPolicy != null) {
                        return@dbQuery parentPolicy
                    }
                }

                currentDeptId = parentDeptId
            }
        }

        // Возвращаем глобальную политику
        PasswordPolicies.selectAll()
            .where { PasswordPolicies.departmentId.isNull() }
            .orderBy(PasswordPolicies.createdAt, SortOrder.DESC)
            .limit(1)
            .map { toPasswordPolicy(it) }
            .singleOrNull()
    }

    /**
     * Получение всех политик.
     */
    suspend fun findAll(): List<PasswordPolicy> = dbQuery {
        PasswordPolicies.selectAll()
            .orderBy(PasswordPolicies.name, SortOrder.ASC)
            .map { toPasswordPolicy(it) }
    }

    /**
     * Получение всех политик отделов (не глобальных).
     */
    suspend fun findDepartmentPolicies(): List<PasswordPolicy> = dbQuery {
        PasswordPolicies.selectAll()
            .where { PasswordPolicies.departmentId.isNotNull() }
            .orderBy(PasswordPolicies.name, SortOrder.ASC)
            .map { toPasswordPolicy(it) }
    }

    /**
     * Обновление политики.
     */
    suspend fun update(policy: PasswordPolicy): Boolean = dbQuery {
        val updatedCount = PasswordPolicies.update({ PasswordPolicies.id eq policy.id }) {
            it[name] = policy.name
            it[minLength] = policy.minLength
            it[requireUppercase] = policy.requireUppercase
            it[requireLowercase] = policy.requireLowercase
            it[requireNumbers] = policy.requireNumbers
            it[requireSpecialChars] = policy.requireSpecialChars
            it[maxAgeDays] = policy.maxAgeDays
            it[historySize] = policy.historySize
            it[preventCommonPasswords] = policy.preventCommonPasswords
        }

        if (updatedCount > 0) {
            logger.info("Обновлена парольная политика: ${policy.name} (ID: ${policy.id})")
        }

        updatedCount > 0
    }

    /**
     * Частичное обновление политики.
     */
    suspend fun partialUpdate(
        policyId: UUID,
        name: String? = null,
        minLength: Int? = null,
        requireUppercase: Boolean? = null,
        requireLowercase: Boolean? = null,
        requireNumbers: Boolean? = null,
        requireSpecialChars: Boolean? = null,
        maxAgeDays: Int? = null,
        historySize: Int? = null,
        preventCommonPasswords: Boolean? = null
    ): Boolean = dbQuery {
        val updatedCount = PasswordPolicies.update({ PasswordPolicies.id eq policyId }) {
            name?.let { n -> it[PasswordPolicies.name] = n }
            minLength?.let { ml -> it[PasswordPolicies.minLength] = ml }
            requireUppercase?.let { ru -> it[PasswordPolicies.requireUppercase] = ru }
            requireLowercase?.let { rl -> it[PasswordPolicies.requireLowercase] = rl }
            requireNumbers?.let { rn -> it[PasswordPolicies.requireNumbers] = rn }
            requireSpecialChars?.let { rs -> it[PasswordPolicies.requireSpecialChars] = rs }
            maxAgeDays?.let { mad -> it[PasswordPolicies.maxAgeDays] = mad }
            historySize?.let { hs -> it[PasswordPolicies.historySize] = hs }
            preventCommonPasswords?.let { pcp -> it[PasswordPolicies.preventCommonPasswords] = pcp }
        }

        if (updatedCount > 0) {
            logger.info("Частично обновлена парольная политика: $policyId")
        }

        updatedCount > 0
    }

    /**
     * Удаление политики.
     */
    suspend fun delete(policyId: UUID): Boolean = dbQuery {
        val deletedCount = PasswordPolicies.deleteWhere { id eq policyId }

        if (deletedCount > 0) {
            logger.warn("Удалена парольная политика: $policyId")
        }

        deletedCount > 0
    }

    /**
     * Удаление политики отдела.
     */
    suspend fun deleteByDepartmentId(departmentId: UUID): Boolean = dbQuery {
        val deletedCount = PasswordPolicies.deleteWhere { PasswordPolicies.departmentId eq departmentId }

        if (deletedCount > 0) {
            logger.warn("Удалена парольная политика отдела: $departmentId")
        }

        deletedCount > 0
    }

    /**
     * Проверка существования политики для отдела.
     */
    suspend fun existsForDepartment(departmentId: UUID): Boolean = dbQuery {
        PasswordPolicies.selectAll()
            .where { PasswordPolicies.departmentId eq departmentId }
            .count() > 0
    }

    /**
     * Проверка существования глобальной политики.
     */
    suspend fun existsGlobalPolicy(): Boolean = dbQuery {
        PasswordPolicies.selectAll()
            .where { PasswordPolicies.departmentId.isNull() }
            .count() > 0
    }

    /**
     * Подсчёт пользователей, затронутых политикой.
     *
     * @param policyId ID политики
     * @return Количество пользователей
     */
    suspend fun countAffectedUsers(policyId: UUID): Long = dbQuery {
        val policy = PasswordPolicies.selectAll()
            .where { PasswordPolicies.id eq policyId }
            .map { toPasswordPolicy(it) }
            .singleOrNull()

        if (policy == null) return@dbQuery 0L

        if (policy.departmentId == null) {
            // Глобальная политика - считаем пользователей без политики отдела
            val departmentsWithPolicies = PasswordPolicies.selectAll()
                .where { PasswordPolicies.departmentId.isNotNull() }
                .mapNotNull { it[PasswordPolicies.departmentId]?.value }

            if (departmentsWithPolicies.isEmpty()) {
                Users.selectAll().count()
            } else {
                Users.selectAll()
                    .where { Users.departmentId.isNull() or (Users.departmentId notInList departmentsWithPolicies) }
                    .count()
            }
        } else {
            // Политика отдела
            Users.selectAll()
                .where { Users.departmentId eq policy.departmentId }
                .count()
        }
    }

    /**
     * Создание или обновление глобальной политики (upsert).
     */
    suspend fun upsertGlobalPolicy(policy: PasswordPolicy): PasswordPolicy = dbQuery {
        val existing = PasswordPolicies.selectAll()
            .where { PasswordPolicies.departmentId.isNull() }
            .map { toPasswordPolicy(it) }
            .singleOrNull()

        if (existing != null) {
            PasswordPolicies.update({ PasswordPolicies.id eq existing.id }) {
                it[name] = policy.name
                it[minLength] = policy.minLength
                it[requireUppercase] = policy.requireUppercase
                it[requireLowercase] = policy.requireLowercase
                it[requireNumbers] = policy.requireNumbers
                it[requireSpecialChars] = policy.requireSpecialChars
                it[maxAgeDays] = policy.maxAgeDays
                it[historySize] = policy.historySize
                it[preventCommonPasswords] = policy.preventCommonPasswords
            }

            logger.info("Обновлена глобальная парольная политика")

            policy.copy(id = existing.id, createdAt = existing.createdAt)
        } else {
            val insertedId = PasswordPolicies.insertAndGetId {
                it[name] = policy.name
                it[departmentId] = null
                it[minLength] = policy.minLength
                it[requireUppercase] = policy.requireUppercase
                it[requireLowercase] = policy.requireLowercase
                it[requireNumbers] = policy.requireNumbers
                it[requireSpecialChars] = policy.requireSpecialChars
                it[maxAgeDays] = policy.maxAgeDays
                it[historySize] = policy.historySize
                it[preventCommonPasswords] = policy.preventCommonPasswords
                it[createdAt] = Instant.now()
            }

            logger.info("Создана глобальная парольная политика (ID: $insertedId)")

            policy.copy(id = insertedId.value, departmentId = null, createdAt = Instant.now())
        }
    }

    /**
     * Создание или обновление политики отдела (upsert).
     */
    suspend fun upsertDepartmentPolicy(departmentId: UUID, policy: PasswordPolicy): PasswordPolicy = dbQuery {
        val existing = PasswordPolicies.selectAll()
            .where { PasswordPolicies.departmentId eq departmentId }
            .map { toPasswordPolicy(it) }
            .singleOrNull()

        if (existing != null) {
            PasswordPolicies.update({ PasswordPolicies.id eq existing.id }) {
                it[name] = policy.name
                it[minLength] = policy.minLength
                it[requireUppercase] = policy.requireUppercase
                it[requireLowercase] = policy.requireLowercase
                it[requireNumbers] = policy.requireNumbers
                it[requireSpecialChars] = policy.requireSpecialChars
                it[maxAgeDays] = policy.maxAgeDays
                it[historySize] = policy.historySize
                it[preventCommonPasswords] = policy.preventCommonPasswords
            }

            logger.info("Обновлена парольная политика отдела: $departmentId")

            policy.copy(id = existing.id, departmentId = departmentId, createdAt = existing.createdAt)
        } else {
            val insertedId = PasswordPolicies.insertAndGetId {
                it[name] = policy.name
                it[PasswordPolicies.departmentId] = departmentId
                it[minLength] = policy.minLength
                it[requireUppercase] = policy.requireUppercase
                it[requireLowercase] = policy.requireLowercase
                it[requireNumbers] = policy.requireNumbers
                it[requireSpecialChars] = policy.requireSpecialChars
                it[maxAgeDays] = policy.maxAgeDays
                it[historySize] = policy.historySize
                it[preventCommonPasswords] = policy.preventCommonPasswords
                it[createdAt] = Instant.now()
            }

            logger.info("Создана парольная политика отдела: $departmentId (ID: $insertedId)")

            policy.copy(id = insertedId.value, departmentId = departmentId, createdAt = Instant.now())
        }
    }

    // ==================== Статистика ====================

    /**
     * Получение общего количества политик.
     */
    suspend fun count(): Long = dbQuery {
        PasswordPolicies.selectAll().count()
    }

    /**
     * Получение количества политик отделов.
     */
    suspend fun countDepartmentPolicies(): Long = dbQuery {
        PasswordPolicies.selectAll()
            .where { PasswordPolicies.departmentId.isNotNull() }
            .count()
    }

    /**
     * Получение статистики по политикам.
     */
    suspend fun getStatistics(): PasswordPolicyStatistics = dbQuery {
        val total = PasswordPolicies.selectAll().count().toInt()
        val departmentPolicies = PasswordPolicies.selectAll()
            .where { PasswordPolicies.departmentId.isNotNull() }
            .count().toInt()
        val hasGlobalPolicy = PasswordPolicies.selectAll()
            .where { PasswordPolicies.departmentId.isNull() }
            .count() > 0

        // Средняя минимальная длина пароля
        val avgMinLength = PasswordPolicies.selectAll()
            .map { it[PasswordPolicies.minLength] }
            .average()

        // Средний срок действия пароля
        val avgMaxAgeDays = PasswordPolicies.selectAll()
            .map { it[PasswordPolicies.maxAgeDays] }
            .average()

        PasswordPolicyStatistics(
            totalPolicies = total,
            departmentPolicies = departmentPolicies,
            hasGlobalPolicy = hasGlobalPolicy,
            averageMinLength = avgMinLength,
            averageMaxAgeDays = avgMaxAgeDays
        )
    }

    // ==================== Вспомогательные методы ====================

    /**
     * Преобразование строки результата в модель PasswordPolicy.
     */
    private fun toPasswordPolicy(row: ResultRow): PasswordPolicy {
        return PasswordPolicy(
            id = row[PasswordPolicies.id].value,
            name = row[PasswordPolicies.name],
            departmentId = row[PasswordPolicies.departmentId]?.value,
            minLength = row[PasswordPolicies.minLength],
            requireUppercase = row[PasswordPolicies.requireUppercase],
            requireLowercase = row[PasswordPolicies.requireLowercase],
            requireNumbers = row[PasswordPolicies.requireNumbers],
            requireSpecialChars = row[PasswordPolicies.requireSpecialChars],
            maxAgeDays = row[PasswordPolicies.maxAgeDays],
            historySize = row[PasswordPolicies.historySize],
            preventCommonPasswords = row[PasswordPolicies.preventCommonPasswords],
            createdAt = row[PasswordPolicies.createdAt]
        )
    }
}

/**
 * Статистика по парольным политикам.
 */
data class PasswordPolicyStatistics(
    val totalPolicies: Int,
    val departmentPolicies: Int,
    val hasGlobalPolicy: Boolean,
    val averageMinLength: Double,
    val averageMaxAgeDays: Double
)
