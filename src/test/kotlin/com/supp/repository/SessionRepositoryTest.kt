package com.supp.repository

import com.supp.base.TestDatabaseInitializer
import com.supp.models.DeviceType
import com.supp.models.UserSession
import kotlinx.coroutines.runBlocking
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.Assertions.*
import java.time.Instant
import java.util.*

class SessionRepositoryTest : TestDatabaseInitializer() {

    private lateinit var sessionRepository: SessionRepository
    private lateinit var userRepository: UserRepository
    private lateinit var departmentRepository: DepartmentRepository
    private lateinit var testUserId: UUID

    @BeforeEach
    fun setupRepository() = runBlocking {
        sessionRepository = SessionRepository()
        userRepository = UserRepository()
        departmentRepository = DepartmentRepository()

        // Создаем тестовый отдел
        val department = com.supp.models.Department(
            id = UUID.randomUUID(),
            name = "Test Department",
            code = "TEST001",
            parentDepartmentId = null,
            createdAt = Instant.now()
        )
        val createdDepartment = departmentRepository.create(department)

        // Создаем тестового пользователя
        val user = com.supp.models.User(
            id = UUID.randomUUID(),
            employeeId = "EMP001",
            email = "test@example.com",
            firstName = "Test",
            lastName = "User",
            departmentId = createdDepartment.id,
            position = null,
            isActive = true,
            createdAt = Instant.now(),
            updatedAt = Instant.now()
        )
        val createdUser = userRepository.create(user)
        testUserId = createdUser.id
    }

    @Test
    fun `create should create new session`() = runBlocking {
        val session = UserSession(
            id = UUID.randomUUID(),
            userId = testUserId,
            deviceId = "device_001",
            deviceType = DeviceType.WEB,
            accessToken = "access_token_123",
            refreshToken = "refresh_token_123",
            ipAddress = "127.0.0.1",
            userAgent = "Irina Yatsenko",
            location = null,
            isActive = true,
            createdAt = Instant.now(),
            expiresAt = Instant.now().plusSeconds(3600),
            lastActivity = Instant.now()
        )

        val created = sessionRepository.create(session)

        assertNotNull(created)
        assertEquals(session.userId, created.userId)
        assertEquals(session.deviceId, created.deviceId)
        assertEquals(session.refreshToken, created.refreshToken)
    }

    @Test
    fun `findById should return session when exists`() = runBlocking {
        val session = UserSession(
            id = UUID.randomUUID(),
            userId = testUserId,
            deviceId = "device_002",
            deviceType = DeviceType.MOBILE,
            refreshToken = "refresh_token_456",
            isActive = true,
            createdAt = Instant.now(),
            expiresAt = Instant.now().plusSeconds(3600),
            lastActivity = Instant.now()
        )
        val created = sessionRepository.create(session)

        val found = sessionRepository.findById(created.id)

        assertNotNull(found)
        assertEquals(created.id, found?.id)
    }

    @Test
    fun `findById should return null when session does not exist`() = runBlocking {
        val nonExistentId = UUID.randomUUID()

        val found = sessionRepository.findById(nonExistentId)

        assertNull(found)
    }

    @Test
    fun `findByRefreshToken should return session`() = runBlocking {
        val refreshToken = "unique_refresh_token_789"
        val session = UserSession(
            id = UUID.randomUUID(),
            userId = testUserId,
            deviceId = "device_003",
            deviceType = DeviceType.WEB,
            refreshToken = refreshToken,
            isActive = true,
            createdAt = Instant.now(),
            expiresAt = Instant.now().plusSeconds(3600),
            lastActivity = Instant.now()
        )
        sessionRepository.create(session)

        val found = sessionRepository.findByRefreshToken(refreshToken)

        assertNotNull(found)
        assertEquals(refreshToken, found?.refreshToken)
    }

    @Test
    fun `findByAccessToken should return session`() = runBlocking {
        val accessToken = "unique_access_token_abc"
        val session = UserSession(
            id = UUID.randomUUID(),
            userId = testUserId,
            deviceId = "device_004",
            deviceType = DeviceType.WEB,
            accessToken = accessToken,
            refreshToken = "refresh_xyz",
            isActive = true,
            createdAt = Instant.now(),
            expiresAt = Instant.now().plusSeconds(3600),
            lastActivity = Instant.now()
        )
        sessionRepository.create(session)

        val found = sessionRepository.findByAccessToken(accessToken)

        assertNotNull(found)
        assertEquals(accessToken, found?.accessToken)
    }

    @Test
    fun `findActiveByUserId should return only active sessions`() = runBlocking {
        // Создаем активную сессию
        val activeSession = UserSession(
            id = UUID.randomUUID(),
            userId = testUserId,
            deviceId = "device_005",
            deviceType = DeviceType.WEB,
            refreshToken = "refresh_active",
            isActive = true,
            createdAt = Instant.now(),
            expiresAt = Instant.now().plusSeconds(3600),
            lastActivity = Instant.now()
        )
        sessionRepository.create(activeSession)

        // Создаем неактивную сессию
        val inactiveSession = UserSession(
            id = UUID.randomUUID(),
            userId = testUserId,
            deviceId = "device_006",
            deviceType = DeviceType.WEB,
            refreshToken = "refresh_inactive",
            isActive = false,
            createdAt = Instant.now(),
            expiresAt = Instant.now().plusSeconds(3600),
            lastActivity = Instant.now()
        )
        sessionRepository.create(inactiveSession)

        val activeSessions = sessionRepository.findActiveByUserId(testUserId)

        assertEquals(1, activeSessions.size)
        assertTrue(activeSessions.all { it.isActive })
    }

    @Test
    fun `countActiveByUserId should count only active sessions`() = runBlocking {
        // Создаем 3 активные сессии
        repeat(3) { index ->
            val session = UserSession(
                id = UUID.randomUUID(),
                userId = testUserId,
                deviceId = "device_$index",
                deviceType = DeviceType.WEB,
                refreshToken = "refresh_$index",
                isActive = true,
                createdAt = Instant.now(),
                expiresAt = Instant.now().plusSeconds(3600),
                lastActivity = Instant.now()
            )
            sessionRepository.create(session)
        }

        // Создаем неактивную сессию
        val inactiveSession = UserSession(
            id = UUID.randomUUID(),
            userId = testUserId,
            deviceId = "device_inactive",
            deviceType = DeviceType.WEB,
            refreshToken = "refresh_inactive",
            isActive = false,
            createdAt = Instant.now(),
            expiresAt = Instant.now().plusSeconds(3600),
            lastActivity = Instant.now()
        )
        sessionRepository.create(inactiveSession)

        val count = sessionRepository.countActiveByUserId(testUserId)

        assertEquals(3, count)
    }

    @Test
    fun `updateTokens should update session tokens`() = runBlocking {
        val session = UserSession(
            id = UUID.randomUUID(),
            userId = testUserId,
            deviceId = "device_007",
            deviceType = DeviceType.WEB,
            accessToken = "old_access",
            refreshToken = "old_refresh",
            isActive = true,
            createdAt = Instant.now(),
            expiresAt = Instant.now().plusSeconds(3600),
            lastActivity = Instant.now()
        )
        val created = sessionRepository.create(session)

        val newAccessToken = "new_access"
        val newRefreshToken = "new_refresh"
        val newExpiresAt = Instant.now().plusSeconds(7200)

        val updated = sessionRepository.updateTokens(
            created.id,
            newAccessToken,
            newRefreshToken,
            newExpiresAt
        )

        assertTrue(updated)
        val found = sessionRepository.findById(created.id)
        assertEquals(newAccessToken, found?.accessToken)
        assertEquals(newRefreshToken, found?.refreshToken)
    }

    @Test
    fun `deactivate should mark session as inactive`() = runBlocking {
        val session = UserSession(
            id = UUID.randomUUID(),
            userId = testUserId,
            deviceId = "device_008",
            deviceType = DeviceType.WEB,
            refreshToken = "refresh_to_deactivate",
            isActive = true,
            createdAt = Instant.now(),
            expiresAt = Instant.now().plusSeconds(3600),
            lastActivity = Instant.now()
        )
        val created = sessionRepository.create(session)

        val result = sessionRepository.deactivate(created.id)

        assertTrue(result)
        val found = sessionRepository.findById(created.id)
        assertFalse(found?.isActive ?: true)
    }

    @Test
    fun `deactivateAllByUserId should deactivate all user sessions`() = runBlocking {
        // Создаем несколько активных сессий
        repeat(3) { index ->
            val session = UserSession(
                id = UUID.randomUUID(),
                userId = testUserId,
                deviceId = "device_deactivate_$index",
                deviceType = DeviceType.WEB,
                refreshToken = "refresh_deactivate_$index",
                isActive = true,
                createdAt = Instant.now(),
                expiresAt = Instant.now().plusSeconds(3600),
                lastActivity = Instant.now()
            )
            sessionRepository.create(session)
        }

        val count = sessionRepository.deactivateAllByUserId(testUserId)

        assertEquals(3, count)
        val activeSessions = sessionRepository.findActiveByUserId(testUserId)
        assertEquals(0, activeSessions.size)
    }

    @Test
    fun `delete should remove session`() = runBlocking {
        val session = UserSession(
            id = UUID.randomUUID(),
            userId = testUserId,
            deviceId = "device_009",
            deviceType = DeviceType.WEB,
            refreshToken = "refresh_to_delete",
            isActive = true,
            createdAt = Instant.now(),
            expiresAt = Instant.now().plusSeconds(3600),
            lastActivity = Instant.now()
        )
        val created = sessionRepository.create(session)

        val result = sessionRepository.delete(created.id)

        assertTrue(result)
        val found = sessionRepository.findById(created.id)
        assertNull(found)
    }

    @Test
    fun `findByUserIdAndDeviceId should return session for specific device`() = runBlocking {
        val deviceId = "unique_device_010"
        val session = UserSession(
            id = UUID.randomUUID(),
            userId = testUserId,
            deviceId = deviceId,
            deviceType = DeviceType.MOBILE,
            refreshToken = "refresh_device_specific",
            isActive = true,
            createdAt = Instant.now(),
            expiresAt = Instant.now().plusSeconds(3600),
            lastActivity = Instant.now()
        )
        sessionRepository.create(session)

        val found = sessionRepository.findByUserIdAndDeviceId(testUserId, deviceId)

        assertNotNull(found)
        assertEquals(deviceId, found?.deviceId)
    }

    @Test
    fun `create should handle different device types`() = runBlocking {
        val deviceTypes = listOf(DeviceType.WEB, DeviceType.MOBILE, DeviceType.DESKTOP, DeviceType.ANDROID, DeviceType.IOS)

        deviceTypes.forEachIndexed { index, type ->
            val session = UserSession(
                id = UUID.randomUUID(),
                userId = testUserId,
                deviceId = "device_type_$index",
                deviceType = type,
                refreshToken = "refresh_type_$index",
                isActive = true,
                createdAt = Instant.now(),
                expiresAt = Instant.now().plusSeconds(3600),
                lastActivity = Instant.now()
            )
            val created = sessionRepository.create(session)
            assertEquals(type, created.deviceType)
        }
    }
}
