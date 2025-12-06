package com.supp.repository

import com.supp.database.DatabaseFactory.dbQuery
import com.supp.database.tables.*
import com.supp.models.*
import org.jetbrains.exposed.sql.*
import org.jetbrains.exposed.sql.SqlExpressionBuilder.eq
import org.slf4j.LoggerFactory
import java.time.Instant
import java.util.UUID

/**
 * Репозиторий для работы с пользователями.
 * Предоставляет CRUD операции и специализированные запросы.
 */
class UserRepository {

    private val logger = LoggerFactory.getLogger(UserRepository::class.java)

    /**
     * Создание нового пользователя.
     *
     * @param user Данные пользователя
     * @return Созданный пользователь с присвоенным ID
     */
    suspend fun create(user: User): User = dbQuery {
        val insertedId = Users.insertAndGetId {
            it[employeeId] = user.employeeId
            it[email] = user.email.lowercase()
            it[firstName] = user.firstName
            it[lastName] = user.lastName
            it[departmentId] = user.departmentId
            it[position] = user.position
            it[isActive] = user.isActive
            it[createdAt] = Instant.now()
            it[updatedAt] = Instant.now()
        }

        logger.info("Создан пользователь: ${user.email} (ID: $insertedId)")

        user.copy(
            id = insertedId.value,
            createdAt = Instant.now(),
            updatedAt = Instant.now()
        )
    }

    /**
     * Получение пользователя по ID.
     */
    suspend fun findById(id: UUID): User? = dbQuery {
        Users.selectAll()
            .where { Users.id eq id }
            .map { toUser(it) }
            .singleOrNull()
    }

    /**
     * Получение пользователя по email.
     */
    suspend fun findByEmail(email: String): User? = dbQuery {
        Users.selectAll()
            .where { Users.email eq email.lowercase() }
            .map { toUser(it) }
            .singleOrNull()
    }

    /**
     * Получение пользователя по табельному номеру.
     */
    suspend fun findByEmployeeId(employeeId: String): User? = dbQuery {
        Users.selectAll()
            .where { Users.employeeId eq employeeId }
            .map { toUser(it) }
            .singleOrNull()
    }

    /**
     * Проверка существования пользователя по email.
     */
    suspend fun existsByEmail(email: String): Boolean = dbQuery {
        Users.selectAll()
            .where { Users.email eq email.lowercase() }
            .count() > 0
    }

    /**
     * Проверка существования пользователя по табельному номеру.
     */
    suspend fun existsByEmployeeId(employeeId: String): Boolean = dbQuery {
        Users.selectAll()
            .where { Users.employeeId eq employeeId }
            .count() > 0
    }

    /**
     * Обновление данных пользователя.
     */
    suspend fun update(user: User): Boolean = dbQuery {
        val updatedCount = Users.update({ Users.id eq user.id }) {
            it[firstName] = user.firstName
            it[lastName] = user.lastName
            it[departmentId] = user.departmentId
            it[position] = user.position
            it[isActive] = user.isActive
            it[updatedAt] = Instant.now()
        }

        if (updatedCount > 0) {
            logger.info("Обновлён пользователь: ${user.email}")
        }

        updatedCount > 0
    }

    /**
     * Обновление email пользователя.
     */
    suspend fun updateEmail(userId: UUID, newEmail: String): Boolean = dbQuery {
        val updatedCount = Users.update({ Users.id eq userId }) {
            it[email] = newEmail.lowercase()
            it[updatedAt] = Instant.now()
        }
        updatedCount > 0
    }

    /**
     * Деактивация пользователя.
     */
    suspend fun deactivate(userId: UUID): Boolean = dbQuery {
        val updatedCount = Users.update({ Users.id eq userId }) {
            it[isActive] = false
            it[updatedAt] = Instant.now()
        }

        if (updatedCount > 0) {
            logger.info("Деактивирован пользователь: $userId")
        }

        updatedCount > 0
    }

    /**
     * Активация пользователя.
     */
    suspend fun activate(userId: UUID): Boolean = dbQuery {
        val updatedCount = Users.update({ Users.id eq userId }) {
            it[isActive] = true
            it[updatedAt] = Instant.now()
        }

        if (updatedCount > 0) {
            logger.info("Активирован пользователь: $userId")
        }

        updatedCount > 0
    }

    /**
     * Удаление пользователя (жёсткое удаление).
     * Внимание: обычно лучше использовать деактивацию!
     */
    suspend fun delete(userId: UUID): Boolean = dbQuery {
        val deletedCount = Users.deleteWhere { id eq userId }

        if (deletedCount > 0) {
            logger.warn("Удалён пользователь: $userId")
        }

        deletedCount > 0
    }

    /**
     * Получение списка всех активных пользователей.
     */
    suspend fun findAllActive(): List<User> = dbQuery {
        Users.selectAll()
            .where { Users.isActive eq true }
            .orderBy(Users.lastName, SortOrder.ASC)
            .map { toUser(it) }
    }

    /**
     * Получение пользователей с пагинацией.
     *
     * @param page Номер страницы (начиная с 1)
     * @param pageSize Размер страницы
     * @param searchQuery Поисковый запрос (по имени, email, табельному номеру)
     * @param departmentId Фильтр по отделу
     * @param isActive Фильтр по статусу активности
     * @param sortBy Поле для сортировки
     * @param sortOrder Порядок сортировки
     */
    suspend fun findWithPagination(
        page: Int,
        pageSize: Int,
        searchQuery: String? = null,
        departmentId: UUID? = null,
        isActive: Boolean? = null,
        sortBy: String = "lastName",
        sortOrder: SortOrder = SortOrder.ASC
    ): Pair<List<User>, Long> = dbQuery {
        var query = Users.selectAll()

        // Применяем фильтры
        searchQuery?.takeIf { it.isNotBlank() }?.let { search ->
            val searchLower = "%${search.lowercase()}%"
            query = query.andWhere {
                (Users.firstName.lowerCase() like searchLower) or
                        (Users.lastName.lowerCase() like searchLower) or
                        (Users.email like searchLower) or
                        (Users.employeeId like searchLower)
            }
        }

        departmentId?.let { deptId ->
            query = query.andWhere { Users.departmentId eq deptId }
        }

        isActive?.let { active ->
            query = query.andWhere { Users.isActive eq active }
        }

        // Подсчёт общего количества
        val totalCount = query.count()

        // Определяем колонку для сортировки
        val sortColumn = when (sortBy.lowercase()) {
            "firstname" -> Users.firstName
            "lastname" -> Users.lastName
            "email" -> Users.email
            "employeeid" -> Users.employeeId
            "createdat" -> Users.createdAt
            else -> Users.lastName
        }

        // Применяем сортировку и пагинацию
        val users = query
            .orderBy(sortColumn, sortOrder)
            .limit(pageSize, ((page - 1) * pageSize).toLong())
            .map { toUser(it) }

        Pair(users, totalCount)
    }

    /**
     * Получение пользователей отдела.
     */
    suspend fun findByDepartmentId(departmentId: UUID): List<User> = dbQuery {
        Users.selectAll()
            .where { Users.departmentId eq departmentId }
            .orderBy(Users.lastName, SortOrder.ASC)
            .map { toUser(it) }
    }

    /**
     * Подсчёт пользователей в отделе.
     */
    suspend fun countByDepartmentId(departmentId: UUID): Long = dbQuery {
        Users.selectAll()
            .where { Users.departmentId eq departmentId }
            .count()
    }

    /**
     * Получение пользователей с истёкшими паролями.
     */
    suspend fun findUsersWithExpiredPasswords(): List<User> = dbQuery {
        val now = Instant.now()

        Users.innerJoin(UserPasswords)
            .selectAll()
            .where {
                (Users.isActive eq true) and
                        (UserPasswords.expiresAt.isNotNull()) and
                        (UserPasswords.expiresAt less now)
            }
            .map { toUser(it) }
    }

    /**
     * Получение пользователей, у которых скоро истечёт пароль.
     *
     * @param daysUntilExpiration Количество дней до истечения
     */
    suspend fun findUsersWithExpiringPasswords(daysUntilExpiration: Int): List<User> = dbQuery {
        val now = Instant.now()
        val expirationThreshold = now.plusSeconds(daysUntilExpiration.toLong() * 24 * 60 * 60)

        Users.innerJoin(UserPasswords)
            .selectAll()
            .where {
                (Users.isActive eq true) and
                        (UserPasswords.expiresAt.isNotNull()) and
                        (UserPasswords.expiresAt greater now) and
                        (UserPasswords.expiresAt less expirationThreshold)
            }
            .map { toUser(it) }
    }

    /**
     * Получение статистики по пользователям.
     */
    suspend fun getStatistics(): UserStatistics = dbQuery {
        val totalUsers = Users.selectAll().count()
        val activeUsers = Users.selectAll().where { Users.isActive eq true }.count()
        val inactiveUsers = totalUsers - activeUsers

        // Заблокированные пользователи
        val lockedUsers = LockedAccounts.selectAll()
            .where {
                (LockedAccounts.lockedUntil.isNull()) or
                        (LockedAccounts.lockedUntil greater Instant.now())
            }
            .map { it[LockedAccounts.userId].value }
            .distinct()
            .count()

        UserStatistics(
            totalUsers = totalUsers.toInt(),
            activeUsers = activeUsers.toInt(),
            inactiveUsers = inactiveUsers.toInt(),
            lockedUsers = lockedUsers
        )
    }

    /**
     * Преобразование строки результата в модель User.
     */
    private fun toUser(row: ResultRow): User {
        return User(
            id = row[Users.id].value,
            employeeId = row[Users.employeeId],
            email = row[Users.email],
            firstName = row[Users.firstName],
            lastName = row[Users.lastName],
            departmentId = row[Users.departmentId]?.value,
            position = row[Users.position],
            isActive = row[Users.isActive],
            createdAt = row[Users.createdAt],
            updatedAt = row[Users.updatedAt]
        )
    }
}

/**
 * Статистика по пользователям.
 */
data class UserStatistics(
    val totalUsers: Int,
    val activeUsers: Int,
    val inactiveUsers: Int,
    val lockedUsers: Int
)
