package com.supp.repository

import com.supp.database.DatabaseFactory.dbQuery
import com.supp.database.tables.Departments
import com.supp.database.tables.Users
import com.supp.models.Department
import org.jetbrains.exposed.sql.*
import org.jetbrains.exposed.sql.SqlExpressionBuilder.eq
import org.slf4j.LoggerFactory
import java.time.Instant
import java.util.UUID

/**
 * Репозиторий для работы с отделами/департаментами.
 * Поддерживает иерархическую структуру организации.
 */
class DepartmentRepository {

    private val logger = LoggerFactory.getLogger(DepartmentRepository::class.java)

    /**
     * Создание нового отдела.
     *
     * @param department Данные отдела
     * @return Созданный отдел
     */
    suspend fun create(department: Department): Department = dbQuery {
        val insertedId = Departments.insertAndGetId {
            it[name] = department.name
            it[code] = department.code
            it[parentDepartmentId] = department.parentDepartmentId
            it[createdAt] = Instant.now()
        }

        logger.info("Создан отдел: ${department.name} (код: ${department.code}, ID: $insertedId)")

        department.copy(
            id = insertedId.value,
            createdAt = Instant.now()
        )
    }

    /**
     * Получение отдела по ID.
     */
    suspend fun findById(id: UUID): Department? = dbQuery {
        Departments.selectAll()
            .where { Departments.id eq id }
            .map { toDepartment(it) }
            .singleOrNull()
    }

    /**
     * Получение отдела по коду.
     */
    suspend fun findByCode(code: String): Department? = dbQuery {
        Departments.selectAll()
            .where { Departments.code eq code }
            .map { toDepartment(it) }
            .singleOrNull()
    }

    /**
     * Проверка существования отдела по коду.
     */
    suspend fun existsByCode(code: String): Boolean = dbQuery {
        Departments.selectAll()
            .where { Departments.code eq code }
            .count() > 0
    }

    /**
     * Получение всех отделов.
     */
    suspend fun findAll(): List<Department> = dbQuery {
        Departments.selectAll()
            .orderBy(Departments.name, SortOrder.ASC)
            .map { toDepartment(it) }
    }

    /**
     * Получение корневых отделов (без родителя).
     */
    suspend fun findRootDepartments(): List<Department> = dbQuery {
        Departments.selectAll()
            .where { Departments.parentDepartmentId.isNull() }
            .orderBy(Departments.name, SortOrder.ASC)
            .map { toDepartment(it) }
    }

    /**
     * Получение дочерних отделов.
     *
     * @param parentId ID родительского отдела
     */
    suspend fun findChildren(parentId: UUID): List<Department> = dbQuery {
        Departments.selectAll()
            .where { Departments.parentDepartmentId eq parentId }
            .orderBy(Departments.name, SortOrder.ASC)
            .map { toDepartment(it) }
    }

    /**
     * Получение всех потомков отдела (рекурсивно).
     *
     * @param departmentId ID отдела
     * @return Список всех дочерних отделов на всех уровнях
     */
    suspend fun findAllDescendants(departmentId: UUID): List<Department> = dbQuery {
        val result = mutableListOf<Department>()
        val queue = mutableListOf(departmentId)

        while (queue.isNotEmpty()) {
            val currentId = queue.removeAt(0)
            val children = Departments.selectAll()
                .where { Departments.parentDepartmentId eq currentId }
                .map { toDepartment(it) }

            result.addAll(children)
            queue.addAll(children.map { it.id })
        }

        result
    }

    /**
     * Получение иерархического пути до отдела (от корня).
     *
     * @param departmentId ID отдела
     * @return Список отделов от корня до указанного
     */
    suspend fun getHierarchyPath(departmentId: UUID): List<Department> = dbQuery {
        val path = mutableListOf<Department>()
        var currentId: UUID? = departmentId

        while (currentId != null) {
            val department = Departments.selectAll()
                .where { Departments.id eq currentId }
                .map { toDepartment(it) }
                .singleOrNull()

            if (department != null) {
                path.add(0, department)
                currentId = department.parentDepartmentId
            } else {
                break
            }
        }

        path
    }

    /**
     * Обновление отдела.
     */
    suspend fun update(department: Department): Boolean = dbQuery {
        val updatedCount = Departments.update({ Departments.id eq department.id }) {
            it[name] = department.name
            it[code] = department.code
            it[parentDepartmentId] = department.parentDepartmentId
        }

        if (updatedCount > 0) {
            logger.info("Обновлён отдел: ${department.name} (ID: ${department.id})")
        }

        updatedCount > 0
    }

    /**
     * Обновление родительского отдела.
     */
    suspend fun updateParent(departmentId: UUID, newParentId: UUID?): Boolean = dbQuery {
        // Проверяем, что не создаём циклическую зависимость
        if (newParentId != null) {
            val descendants = findAllDescendantsInternal(departmentId)
            if (descendants.any { it.id == newParentId }) {
                logger.warn("Попытка создать циклическую зависимость: $departmentId -> $newParentId")
                return@dbQuery false
            }
        }

        val updatedCount = Departments.update({ Departments.id eq departmentId }) {
            it[parentDepartmentId] = newParentId
        }

        if (updatedCount > 0) {
            logger.info("Обновлён родитель отдела $departmentId: $newParentId")
        }

        updatedCount > 0
    }

    /**
     * Удаление отдела.
     * Внимание: все дочерние отделы станут корневыми!
     */
    suspend fun delete(departmentId: UUID): Boolean = dbQuery {
        // Сначала отвязываем дочерние отделы
        Departments.update({ Departments.parentDepartmentId eq departmentId }) {
            it[parentDepartmentId] = null
        }

        val deletedCount = Departments.deleteWhere { id eq departmentId }

        if (deletedCount > 0) {
            logger.warn("Удалён отдел: $departmentId")
        }

        deletedCount > 0
    }

    /**
     * Подсчёт пользователей в отделе.
     */
    suspend fun countUsers(departmentId: UUID): Long = dbQuery {
        Users.selectAll()
            .where { Users.departmentId eq departmentId }
            .count()
    }

    /**
     * Подсчёт пользователей в отделе и всех его подотделах.
     */
    suspend fun countUsersWithDescendants(departmentId: UUID): Long = dbQuery {
        val allDepartmentIds = mutableListOf(departmentId)
        allDepartmentIds.addAll(findAllDescendantsInternal(departmentId).map { it.id })

        Users.selectAll()
            .where { Users.departmentId inList allDepartmentIds }
            .count()
    }

    /**
     * Подсчёт дочерних отделов.
     */
    suspend fun countChildren(departmentId: UUID): Long = dbQuery {
        Departments.selectAll()
            .where { Departments.parentDepartmentId eq departmentId }
            .count()
    }

    /**
     * Получение отделов с пагинацией.
     *
     * @param page Номер страницы
     * @param pageSize Размер страницы
     * @param searchQuery Поисковый запрос
     * @param parentId Фильтр по родителю (null = все)
     */
    suspend fun findWithPagination(
        page: Int,
        pageSize: Int,
        searchQuery: String? = null,
        parentId: UUID? = null
    ): Pair<List<Department>, Long> = dbQuery {
        var query = Departments.selectAll()

        // Применяем фильтры
        searchQuery?.takeIf { it.isNotBlank() }?.let { search ->
            val searchLower = "%${search.lowercase()}%"
            query = query.andWhere {
                (Departments.name.lowerCase() like searchLower) or
                        (Departments.code.lowerCase() like searchLower)
            }
        }

        parentId?.let { pid ->
            query = query.andWhere { Departments.parentDepartmentId eq pid }
        }

        val totalCount = query.count()

        val departments = query
            .orderBy(Departments.name, SortOrder.ASC)
            .limit(pageSize, ((page - 1) * pageSize).toLong())
            .map { toDepartment(it) }

        Pair(departments, totalCount)
    }

    /**
     * Поиск отделов по названию или коду.
     */
    suspend fun search(query: String, limit: Int = 10): List<Department> = dbQuery {
        val searchLower = "%${query.lowercase()}%"

        Departments.selectAll()
            .where {
                (Departments.name.lowerCase() like searchLower) or
                        (Departments.code.lowerCase() like searchLower)
            }
            .orderBy(Departments.name, SortOrder.ASC)
            .limit(limit)
            .map { toDepartment(it) }
    }

    // ==================== Статистика ====================

    /**
     * Получение общего количества отделов.
     */
    suspend fun count(): Long = dbQuery {
        Departments.selectAll().count()
    }

    /**
     * Получение количества корневых отделов.
     */
    suspend fun countRootDepartments(): Long = dbQuery {
        Departments.selectAll()
            .where { Departments.parentDepartmentId.isNull() }
            .count()
    }

    /**
     * Получение статистики по отделам.
     */
    suspend fun getStatistics(): DepartmentStatistics = dbQuery {
        val total = Departments.selectAll().count().toInt()
        val rootCount = Departments.selectAll()
            .where { Departments.parentDepartmentId.isNull() }
            .count().toInt()

        // Считаем максимальную глубину иерархии
        var maxDepth = 0
        val rootDepartments = Departments.selectAll()
            .where { Departments.parentDepartmentId.isNull() }
            .map { toDepartment(it) }

        for (root in rootDepartments) {
            val depth = calculateDepthInternal(root.id)
            if (depth > maxDepth) maxDepth = depth
        }

        DepartmentStatistics(
            totalDepartments = total,
            rootDepartments = rootCount,
            maxHierarchyDepth = maxDepth + 1
        )
    }

    // ==================== Вспомогательные методы ====================

    /**
     * Внутренний метод получения всех потомков (без dbQuery).
     */
    private fun findAllDescendantsInternal(departmentId: UUID): List<Department> {
        val result = mutableListOf<Department>()
        val queue = mutableListOf(departmentId)

        while (queue.isNotEmpty()) {
            val currentId = queue.removeAt(0)
            val children = Departments.selectAll()
                .where { Departments.parentDepartmentId eq currentId }
                .map { toDepartment(it) }

            result.addAll(children)
            queue.addAll(children.map { it.id })
        }

        return result
    }

    /**
     * Внутренний метод расчёта глубины иерархии.
     */
    private fun calculateDepthInternal(departmentId: UUID): Int {
        val children = Departments.selectAll()
            .where { Departments.parentDepartmentId eq departmentId }
            .map { toDepartment(it) }

        if (children.isEmpty()) return 0

        return 1 + children.maxOf { calculateDepthInternal(it.id) }
    }

    /**
     * Преобразование строки результата в модель Department.
     */
    private fun toDepartment(row: ResultRow): Department {
        return Department(
            id = row[Departments.id].value,
            name = row[Departments.name],
            code = row[Departments.code],
            parentDepartmentId = row[Departments.parentDepartmentId]?.value,
            createdAt = row[Departments.createdAt]
        )
    }
}

/**
 * Статистика по отделам.
 */
data class DepartmentStatistics(
    val totalDepartments: Int,
    val rootDepartments: Int,
    val maxHierarchyDepth: Int
)
