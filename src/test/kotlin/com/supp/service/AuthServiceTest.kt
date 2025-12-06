package com.supp.service

import com.supp.base.TestDatabaseInitializer
import com.supp.config.*
import com.supp.dto.LoginRequest
import com.supp.dto.RegisterRequest
import com.supp.models.RequestContext
import com.supp.repository.*
import com.supp.security.*
import kotlinx.coroutines.runBlocking
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.Assertions.*
import java.time.Instant
import java.util.*

class AuthServiceTest : TestDatabaseInitializer() {
    private lateinit var authService: AuthService
    private lateinit var config: AppConfig
    private lateinit var userRepository: UserRepository
    private lateinit var passwordRepository: PasswordRepository
    private lateinit var sessionRepository: SessionRepository
    private lateinit var securityEventRepository: SecurityEventRepository
    private lateinit var departmentRepository: DepartmentRepository
    private lateinit var passwordPolicyRepository: PasswordPolicyRepository
    private lateinit var passwordHasher: PasswordHasher
    private lateinit var jwtManager: JwtManager
    private lateinit var passwordValidator: PasswordValidator
    private lateinit var testDepartmentCode: String
    @BeforeEach
    fun setupService() = runBlocking {
        userRepository = UserRepository()
        passwordRepository = PasswordRepository()
        sessionRepository = SessionRepository()
        securityEventRepository = SecurityEventRepository()
        departmentRepository = DepartmentRepository()
        passwordPolicyRepository = PasswordPolicyRepository()
        passwordHasher = PasswordHasher(cost = 10)

        config = AppConfig(
            database = DatabaseConfig(
                driver = "org.h2.Driver",
                url = "jdbc:h2:mem:test_db;DB_CLOSE_DELAY=-1;MODE=PostgreSQL",
                user = "sa",
                password = "",
                pool = PoolConfig(
                    maxPoolSize = 5,
                    minIdle = 1,
                    idleTimeout = 600000,
                    connectionTimeout = 30000,
                    maxLifetime = 1800000
                )
            ),
            jwt = JwtConfig(
                secret = "test-secret-key-minimum-32-chars-long",
                issuer = "test-issuer",
                audience = "test-audience",
                realm = "test-realm",
                accessTokenExpiration = 15,
                refreshTokenExpiration = 10080
            ),
            security = SecurityConfig(
                bcryptCost = 10,
                maxLoginAttempts = 3,
                accountLockDuration = 1,
                rateLimit = RateLimitConfig(
                    requests = 1000,
                    period = 60
                )
            ),
            defaultPasswordPolicy = PasswordPolicyConfig(
                minLength = 8,
                maxLength = 128,
                requireUppercase = true,
                requireLowercase = true,
                requireNumbers = true,
                requireSpecialChars = true,
                maxAgeDays = 90,
                historySize = 5,
                preventCommonPasswords = true
            ),
            hibp = HibpConfig(
                enabled = false,
                apiUrl = "http://localhost:9999/",
                timeout = 5,
                userAgent = "Test"
            )
        )

        jwtManager = JwtManager(config.jwt)
        passwordValidator = PasswordValidator(config.defaultPasswordPolicy)

        authService = AuthService(
            config = config,
            userRepository = userRepository,
            passwordRepository = passwordRepository,
            sessionRepository = sessionRepository,
            securityEventRepository = securityEventRepository,
            departmentRepository = departmentRepository,
            passwordHasher = passwordHasher,
            jwtManager = jwtManager,
            passwordValidator = passwordValidator
        )

        // Создаем тестовый отдел
        val department = com.supp.models.Department(
            id = UUID.randomUUID(),
            name = "Test Department",
            code = "TEST001",
            parentDepartmentId = null,
            createdAt = Instant.now()
        )
        departmentRepository.create(department)
        testDepartmentCode = department.code
    }

    @Test
    fun `register should create new user successfully`() = runBlocking {
        val request = RegisterRequest(
            employeeId = "EMP001",
            email = "newuser@example.com",
            firstName = "New",
            lastName = "User",
            password = "StrongPass123!",
            departmentCode = testDepartmentCode,
            position = null,
            deviceId = null,
            deviceType = null,
            deviceName = null
        )
        val requestContext = RequestContext(
            ipAddress = "127.0.0.1",
            userAgent = "Irina Yatsenko"
        )

        val result = authService.register(request, requestContext)

        assertTrue(result.isSuccess)
        val response = result.getOrNull()
        assertNotNull(response)
        assertNotNull(response?.tokens?.accessToken)
        assertNotNull(response?.tokens?.refreshToken)
    }

    @Test
    fun `register should fail for duplicate email`() = runBlocking {
        val email = "duplicate@example.com"
        // Создаем первого пользователя
        val firstRequest = RegisterRequest(
            employeeId = "EMP002",
            email = email,
            firstName = "First",
            lastName = "User",
            password = "StrongPass123!",
            departmentCode = testDepartmentCode,
            position = null,
            deviceId = null,
            deviceType = null,
            deviceName = null
        )
        val requestContext = RequestContext(
            ipAddress = "127.0.0.1",
            userAgent = "Irina Yatsenko"
        )
        authService.register(firstRequest, requestContext)
        // Пытаемся создать второго с тем же email
        val secondRequest = RegisterRequest(
            employeeId = "EMP003",
            email = email,
            firstName = "Second",
            lastName = "User",
            password = "StrongPass456!",
            departmentCode = testDepartmentCode,
            position = null,
            deviceId = null,
            deviceType = null,
            deviceName = null
        )
        val result = authService.register(secondRequest, requestContext)
        assertTrue(result.isFailure)
    }

    @Test
    fun `register should fail for weak password`() = runBlocking {
        val request = RegisterRequest(
            employeeId = "EMP004",
            email = "weakpass@example.com",
            firstName = "Weak",
            lastName = "Pass",
            password = "weak",
            departmentCode = testDepartmentCode,
            position = null,
            deviceId = null,
            deviceType = null,
            deviceName = null
        )
        val requestContext = RequestContext(
            ipAddress = "127.0.0.1",
            userAgent = "Irina Yatsenko"
        )

        val result = authService.register(request, requestContext)

        assertTrue(result.isFailure)
    }

    @Test
    fun `login should succeed with correct credentials`() = runBlocking {
        // Регистрируем пользователя
        val registerRequest = RegisterRequest(
            employeeId = "EMP005",
            email = "logintest@example.com",
            firstName = "Log",
            lastName = "Test",
            password = "LPass123!",
            departmentCode = testDepartmentCode,
            position = null,
            deviceId = null,
            deviceType = null,
            deviceName = null
        )
        val requestContext = RequestContext(
            ipAddress = "127.0.0.1",
            userAgent = "Irina Yatsenko"
        )
        val registerResult = authService.register(registerRequest, requestContext)
        // Проверяем успешность регистрации
        assertTrue(registerResult.isSuccess, "Registration should succeed: ${registerResult.exceptionOrNull()?.message}")
        // Пытаемся войти
        val loginRequest = LoginRequest(
            email = "logintest@example.com",
            password = "LPass123!",
            deviceId = null,
            deviceType = null,
            deviceName = null,
            rememberMe = false
        )
        val result = authService.login(loginRequest, requestContext)
        assertTrue(result.isSuccess, "Login should succeed but failed: ${result.exceptionOrNull()?.message}")
        val response = result.getOrNull()
        assertNotNull(response)
        assertNotNull(response?.tokens?.accessToken)
    }

    @Test
    fun `login should fail with wrong password`() = runBlocking {
        // Регистрируем пользователя
        val registerRequest = RegisterRequest(
            employeeId = "EMP006",
            email = "wrongpass@example.com",
            firstName = "Wrong",
            lastName = "Pass",
            password = "CorrectPass123!",
            departmentCode = testDepartmentCode,
            position = null,
            deviceId = null,
            deviceType = null,
            deviceName = null
        )
        val requestContext = RequestContext(
            ipAddress = "127.0.0.1",
            userAgent = "Irina Yatsenko"
        )
        authService.register(registerRequest, requestContext)

        // Пытаемся войти с неверным паролем
        val loginRequest = LoginRequest(
            email = "wrongpass@example.com",
            password = "WrongPass456!",
            deviceId = null,
            deviceType = null,
            deviceName = null,
            rememberMe = false
        )
        val result = authService.login(loginRequest, requestContext)
        assertTrue(result.isFailure)
    }

    @Test
    fun `login should fail for non-existent user`() = runBlocking {
        val loginRequest = LoginRequest(
            email = "nonexistent@example.com",
            password = "SomePass123!",
            deviceId = null,
            deviceType = null,
            deviceName = null,
            rememberMe = false
        )
        val requestContext = RequestContext(
            ipAddress = "127.0.0.1",
            userAgent = "Irina Yatsenko"
        )

        val result = authService.login(loginRequest, requestContext)

        assertTrue(result.isFailure)
    }
}
