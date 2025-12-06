package com.supp.plugins

import com.supp.config.AppConfig
import com.supp.dto.ComponentStatus
import com.supp.dto.HealthCheckResponse
import com.supp.repository.*
import com.supp.routes.authRoutes
import com.supp.routes.passwordRoutes
import com.supp.routes.profileRoutes
import com.supp.security.HibpClient
import com.supp.security.JwtManager
import com.supp.security.PasswordHasher
import com.supp.security.PasswordValidator
import com.supp.service.AuthService
import com.supp.service.PasswordService
import com.supp.database.DatabaseFactory
import io.ktor.http.*
import io.ktor.server.application.*
import io.ktor.server.response.*
import io.ktor.server.routing.*
import java.time.Instant

/**
 * Время запуска приложения для расчёта uptime.
 */
private val startTime = Instant.now()

/**
 * Версия приложения.
 */
private const val APP_VERSION = "1.0.0"

/**
 * Настройка маршрутизации приложения.
 * Регистрирует все API эндпоинты.
 */
fun Application.configureRouting(
    config: AppConfig,
    userRepository: UserRepository,
    passwordRepository: PasswordRepository,
    sessionRepository: SessionRepository,
    securityEventRepository: SecurityEventRepository,
    departmentRepository: DepartmentRepository,
    passwordPolicyRepository: PasswordPolicyRepository,
    passwordHasher: PasswordHasher,
    jwtManager: JwtManager,
    passwordValidator: PasswordValidator,
    hibpClient: HibpClient
) {
    // Создаём сервисы
    val authService = AuthService(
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

    val passwordService = PasswordService(
        config = config,
        userRepository = userRepository,
        passwordRepository = passwordRepository,
        sessionRepository = sessionRepository,
        securityEventRepository = securityEventRepository,
        passwordPolicyRepository = passwordPolicyRepository,
        passwordHasher = passwordHasher,
        passwordValidator = passwordValidator,
        hibpClient = hibpClient
    )

    routing {
        // Корневой эндпоинт
        get("/") {
            call.respondText("СУPP Backend API v$APP_VERSION")
        }

        // Health Check эндпоинт
        get("/health") {
            val now = Instant.now()
            val uptime = now.epochSecond - startTime.epochSecond

            // Проверяем состояние базы данных
            val dbStartTime = System.currentTimeMillis()
            val dbConnected = try {
                DatabaseFactory.isConnected()
            } catch (e: Exception) {
                false
            }
            val dbLatency = System.currentTimeMillis() - dbStartTime

            val dbStatus = if (dbConnected) {
                ComponentStatus(
                    status = "up",
                    latencyMs = dbLatency,
                    details = "PostgreSQL connected"
                )
            } else {
                ComponentStatus(
                    status = "down",
                    latencyMs = dbLatency,
                    details = "Database connection failed"
                )
            }

            val overallStatus = if (dbConnected) "healthy" else "unhealthy"

            val response = HealthCheckResponse(
                status = overallStatus,
                version = APP_VERSION,
                timestamp = now.toString(),
                database = dbStatus,
                uptime = uptime
            )

            val statusCode = if (dbConnected) HttpStatusCode.OK else HttpStatusCode.ServiceUnavailable
            call.respond(statusCode, response)
        }

        // Readiness probe (для Kubernetes)
        get("/ready") {
            if (DatabaseFactory.isConnected()) {
                call.respondText("OK", status = HttpStatusCode.OK)
            } else {
                call.respondText("NOT READY", status = HttpStatusCode.ServiceUnavailable)
            }
        }

        // Liveness probe (для Kubernetes)
        get("/live") {
            call.respondText("OK", status = HttpStatusCode.OK)
        }

        // API версии 1
        route("/api/v1") {
            // Маршруты аутентификации
            authRoutes(authService)

            // Маршруты управления паролями
            passwordRoutes(passwordService)

            // Маршруты профиля пользователя
            profileRoutes(
                userRepository = userRepository,
                sessionRepository = sessionRepository,
                passwordRepository = passwordRepository,
                securityEventRepository = securityEventRepository,
                departmentRepository = departmentRepository,
                passwordHasher = passwordHasher
            )

            // TODO: Административные маршруты
            // adminRoutes(...)
        }

        // Информация о API
        get("/api") {
            call.respond(
                mapOf(
                    "name" to "СУPP Backend API",
                    "version" to APP_VERSION,
                    "description" to "Корпоративная система управления парольной политикой",
                    "endpoints" to mapOf(
                        "auth" to "/api/v1/auth",
                        "password" to "/api/v1/password",
                        "profile" to "/api/v1/profile",
                        "admin" to "/api/v1/admin",
                        "health" to "/health"
                    ),
                    "documentation" to "/api/docs"
                )
            )
        }
    }
}
