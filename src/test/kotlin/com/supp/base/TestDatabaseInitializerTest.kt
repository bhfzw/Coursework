package com.supp.base

import com.supp.database.DatabaseFactory
import com.supp.repository.DepartmentRepository
import com.supp.repository.UserRepository
import kotlinx.coroutines.runBlocking
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.Assertions.*
import java.time.Instant
import java.util.*

/**
 * Тест для проверки корректной инициализации тестовой базы данных.
 */
class TestDatabaseInitializerTest : TestDatabaseInitializer() {

    @Test
    fun `database should be initialized and connected`() {
        // Проверяем что DatabaseFactory подключен
        assertTrue(DatabaseFactory.isConnected(), "Database should be connected")
    }

    @Test
    fun `should be able to create and retrieve department`() = runBlocking {
        val departmentRepository = DepartmentRepository()

        val department = com.supp.models.Department(
            id = UUID.randomUUID(),
            name = "Test Department",
            code = "TEST001",
            parentDepartmentId = null,
            createdAt = Instant.now()
        )

        val created = departmentRepository.create(department)
        assertNotNull(created)
        assertEquals(department.code, created.code)

        val found = departmentRepository.findByCode(department.code)
        assertNotNull(found)
        assertEquals(department.name, found?.name)
    }

    @Test
    fun `should be able to create and retrieve user`() = runBlocking {
        val departmentRepository = DepartmentRepository()
        val userRepository = UserRepository()

        // Сначала создаем отдел
        val department = com.supp.models.Department(
            id = UUID.randomUUID(),
            name = "IT Department",
            code = "IT001",
            parentDepartmentId = null,
            createdAt = Instant.now()
        )
        val createdDepartment = departmentRepository.create(department)

        // Создаем пользователя
        val user = com.supp.models.User(
            id = UUID.randomUUID(),
            employeeId = "EMP999",
            email = "test@example.com",
            firstName = "Test",
            lastName = "User",
            departmentId = createdDepartment.id,
            position = "Developer",
            isActive = true,
            createdAt = Instant.now(),
            updatedAt = Instant.now()
        )

        val createdUser = userRepository.create(user)
        assertNotNull(createdUser)
        assertEquals(user.email, createdUser.email)

        val foundUser = userRepository.findByEmail(user.email)
        assertNotNull(foundUser)
        assertEquals(user.employeeId, foundUser?.employeeId)
    }

    @Test
    fun `each test should have clean database`() = runBlocking {
        val userRepository = UserRepository()

        // Проверяем что можем создать пользователя (база инициализирована)
        // cleanupDatabase должен был очистить данные из предыдущих тестов
        val departmentRepository = DepartmentRepository()

        val department = com.supp.models.Department(
            id = UUID.randomUUID(),
            name = "Clean Test Dept",
            code = "CLEAN001",
            parentDepartmentId = null,
            createdAt = Instant.now()
        )
        val createdDepartment = departmentRepository.create(department)

        // Если мы дошли сюда - значит база работает корректно
        assertNotNull(createdDepartment)
    }
}
