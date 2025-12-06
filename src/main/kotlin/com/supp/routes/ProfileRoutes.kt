package com.supp.routes

import com.supp.dto.*
import com.supp.repository.*
import com.supp.security.PasswordHasher
import io.ktor.http.*
import io.ktor.server.application.*
import io.ktor.server.auth.*
import io.ktor.server.auth.jwt.*
import io.ktor.server.request.*
import io.ktor.server.response.*
import io.ktor.server.routing.*
import org.slf4j.LoggerFactory
import java.time.Instant
import java.util.UUID

/**
 * Маршруты профиля пользователя.
 * Обрабатывает получение и обновление профиля, управление сессиями и устройствами.
 */
fun Route.profileRoutes(
    userRepository: UserRepository,
    sessionRepository: SessionRepository,
    passwordRepository: PasswordRepository,
    securityEventRepository: SecurityEventRepository,
    departmentRepository: DepartmentRepository,
    passwordHasher: PasswordHasher
) {
    val logger = LoggerFactory.getLogger("ProfileRoutes")

    // Все маршруты профиля требуют аутентификации
    authenticate("jwt-auth") {
        route("/profile") {
            get {
                try {
                    val userId = call.getUserId()
                        ?: return@get call.respond(
                            HttpStatusCode.Unauthorized,
                            ErrorResponse(
                                error = ErrorDetail(
                                    code = "UNAUTHORIZED",
                                    message = "Недействительный токен",
                                    timestamp = Instant.now().toString()
                                )
                            )
                        )
                    val sessionId = call.getSessionId()
                    logger.debug("Запрос профиля пользователя: $userId")
                    val user = userRepository.findById(userId)
                        ?: return@get call.respond(
                            HttpStatusCode.NotFound,
                            ErrorResponse(
                                error = ErrorDetail(
                                    code = "USER_NOT_FOUND",
                                    message = "Пользователь не найден",
                                    timestamp = Instant.now().toString()
                                )
                            )
                        )
                    // Получаем отдел
                    val department = user.departmentId?.let { departmentRepository.findById(it) }
                    // Получаем информацию о пароле
                    val userPassword = passwordRepository.findCurrentPassword(userId)
                    val now = Instant.now()
                    val isPasswordExpired = userPassword?.expiresAt?.let { now.isAfter(it) } ?: false
                    val daysUntilExpiration = userPassword?.expiresAt?.let { expiresAt ->
                        ((expiresAt.epochSecond - now.epochSecond) / (24 * 60 * 60)).toInt()
                    }
                    val isExpiringSoon = daysUntilExpiration?.let { it in 0..14 } ?: false
                    // Получаем информацию о сессиях
                    val activeSessions = sessionRepository.countActiveByUserId(userId)
                    val lastActivity = sessionRepository.getLastActivityByUserId(userId)
                    val lastLoginIp = sessionRepository.getLastLoginIpByUserId(userId)
                    // Получаем последний успешный вход
                    val lastLogin = securityEventRepository.getLastSuccessfulLogin(userId)

                    val response = ProfileResponse(
                        user = UserResponse(
                            id = user.id.toString(),
                            employeeId = user.employeeId,
                            email = user.email,
                            firstName = user.firstName,
                            lastName = user.lastName,
                            fullName = user.fullName,
                            departmentId = user.departmentId?.toString(),
                            departmentName = department?.name,
                            position = user.position,
                            isActive = user.isActive,
                            createdAt = user.createdAt.toString(),
                            updatedAt = user.updatedAt.toString()
                        ),
                        department = department?.let {
                            DepartmentResponse(
                                id = it.id.toString(),
                                name = it.name,
                                code = it.code,
                                parentDepartmentId = it.parentDepartmentId?.toString(),
                                parentDepartmentName = it.parentDepartmentId?.let { parentId ->
                                    departmentRepository.findById(parentId)?.name
                                }
                            )
                        },
                        security = SecuritySettingsResponse(
                            trustedDevicesCount = 0, // TODO: получить из DeviceRepository
                            lastPasswordChange = userPassword?.createdAt?.toString(),
                            lastLogin = lastLogin?.createdAt?.toString(),
                            lastLoginIp = lastLogin?.ipAddress,
                            lastLoginLocation = lastLogin?.location
                        ),
                        passwordStatus = PasswordStatusSummary(
                            isExpired = isPasswordExpired,
                            isExpiringSoon = isExpiringSoon,
                            daysUntilExpiration = daysUntilExpiration,
                            lastChangedAt = userPassword?.createdAt?.toString(),
                            requiresChange = isPasswordExpired || (userPassword?.isCompromised ?: false)
                        ),
                        devices = DevicesSummary(
                            totalCount = 0, // TODO: получить из DeviceRepository
                            trustedCount = 0,
                            currentDeviceId = call.request.header("X-Device-ID")
                        ),
                        sessions = SessionsSummary(
                            activeCount = activeSessions.toInt(),
                            currentSessionId = sessionId?.toString() ?: ""
                        )
                    )

                    call.respond(HttpStatusCode.OK, response)

                } catch (e: Exception) {
                    logger.error("Ошибка получения профиля: ${e.message}", e)
                    call.respond(
                        HttpStatusCode.InternalServerError,
                        ErrorResponse(
                            error = ErrorDetail(
                                code = "INTERNAL_ERROR",
                                message = "Ошибка получения профиля",
                                timestamp = Instant.now().toString()
                            )
                        )
                    )
                }
            }

            /**
             * PUT /profile
             * Обновление профиля текущего пользователя
             */
            put {
                try {
                    val userId = call.getUserId()
                        ?: return@put call.respond(
                            HttpStatusCode.Unauthorized,
                            ErrorResponse(
                                error = ErrorDetail(
                                    code = "UNAUTHORIZED",
                                    message = "Недействительный токен",
                                    timestamp = Instant.now().toString()
                                )
                            )
                        )
                    val request = call.receive<UpdateProfileRequest>()
                    logger.info("Запрос на обновление профиля: $userId")
                    val user = userRepository.findById(userId)
                        ?: return@put call.respond(
                            HttpStatusCode.NotFound,
                            ErrorResponse(
                                error = ErrorDetail(
                                    code = "USER_NOT_FOUND",
                                    message = "Пользователь не найден",
                                    timestamp = Instant.now().toString()
                                )
                            )
                        )
                    // Обновляем только разрешённые поля
                    val updatedUser = user.copy(
                        firstName = request.firstName ?: user.firstName,
                        lastName = request.lastName ?: user.lastName,
                        position = request.position ?: user.position,
                        updatedAt = Instant.now()
                    )
                    val success = userRepository.update(updatedUser)
                    if (success) {
                        val department = updatedUser.departmentId?.let { departmentRepository.findById(it) }
                        call.respond(
                            HttpStatusCode.OK,
                            UpdateProfileResponse(
                                success = true,
                                user = UserResponse(
                                    id = updatedUser.id.toString(),
                                    employeeId = updatedUser.employeeId,
                                    email = updatedUser.email,
                                    firstName = updatedUser.firstName,
                                    lastName = updatedUser.lastName,
                                    fullName = updatedUser.fullName,
                                    departmentId = updatedUser.departmentId?.toString(),
                                    departmentName = department?.name,
                                    position = updatedUser.position,
                                    isActive = updatedUser.isActive,
                                    createdAt = updatedUser.createdAt.toString(),
                                    updatedAt = updatedUser.updatedAt.toString()
                                ),
                                message = "Профиль успешно обновлён"
                            )
                        )
                    } else {
                        call.respond(
                            HttpStatusCode.InternalServerError,
                            ErrorResponse(
                                error = ErrorDetail(
                                    code = "UPDATE_FAILED",
                                    message = "Не удалось обновить профиль",
                                    timestamp = Instant.now().toString()
                                )
                            )
                        )
                    }

                } catch (e: Exception) {
                    logger.error("Ошибка обновления профиля: ${e.message}", e)
                    call.respond(
                        HttpStatusCode.BadRequest,
                        ErrorResponse(
                            error = ErrorDetail(
                                code = "INVALID_REQUEST",
                                message = "Некорректный запрос: ${e.message}",
                                timestamp = Instant.now().toString()
                            )
                        )
                    )
                }
            }

            /**
             * GET /profile/sessions
             * Получение списка активных сессий пользователя
             */
            get("/sessions") {
                try {
                    val userId = call.getUserId()
                        ?: return@get call.respond(
                            HttpStatusCode.Unauthorized,
                            ErrorResponse(
                                error = ErrorDetail(
                                    code = "UNAUTHORIZED",
                                    message = "Недействительный токен",
                                    timestamp = Instant.now().toString()
                                )
                            )
                        )

                    val currentSessionId = call.getSessionId()
                    logger.debug("Запрос списка сессий для пользователя: $userId")
                    val sessions = sessionRepository.findActiveByUserId(userId)
                    val response = SessionsListResponse(
                        sessions = sessions.map { session ->
                            SessionResponse(
                                id = session.id.toString(),
                                deviceId = session.deviceId,
                                deviceType = session.deviceType?.value,
                                deviceName = null, // TODO: получить из DeviceRepository
                                ipAddress = session.ipAddress,
                                location = session.location,
                                isActive = session.isActive,
                                isCurrent = session.id == currentSessionId,
                                createdAt = session.createdAt.toString(),
                                lastActivity = session.lastActivity.toString()
                            )
                        },
                        totalCount = sessions.size,
                        currentSessionId = currentSessionId?.toString() ?: ""
                    )
                    call.respond(HttpStatusCode.OK, response)
                } catch (e: Exception) {
                    logger.error("Ошибка получения сессий: ${e.message}", e)
                    call.respond(
                        HttpStatusCode.InternalServerError,
                        ErrorResponse(
                            error = ErrorDetail(
                                code = "INTERNAL_ERROR",
                                message = "Ошибка получения списка сессий",
                                timestamp = Instant.now().toString()
                            )
                        )
                    )
                }
            }

            /**
             * DELETE /profile/sessions/{id}
             * Завершение конкретной сессии
             */
            delete("/sessions/{id}") {
                try {
                    val userId = call.getUserId()
                        ?: return@delete call.respond(
                            HttpStatusCode.Unauthorized,
                            ErrorResponse(
                                error = ErrorDetail(
                                    code = "UNAUTHORIZED",
                                    message = "Недействительный токен",
                                    timestamp = Instant.now().toString()
                                )
                            )
                        )
                    val sessionIdStr = call.parameters["id"]
                        ?: return@delete call.respond(
                            HttpStatusCode.BadRequest,
                            ErrorResponse(
                                error = ErrorDetail(
                                    code = "MISSING_SESSION_ID",
                                    message = "ID сессии не указан",
                                    timestamp = Instant.now().toString()
                                )
                            )
                        )
                    val targetSessionId = try {
                        UUID.fromString(sessionIdStr)
                    } catch (e: Exception) {
                        return@delete call.respond(
                            HttpStatusCode.BadRequest,
                            ErrorResponse(
                                error = ErrorDetail(
                                    code = "INVALID_SESSION_ID",
                                    message = "Некорректный формат ID сессии",
                                    timestamp = Instant.now().toString()
                                )
                            )
                        )
                    }
                    logger.info("Запрос на завершение сессии $targetSessionId пользователем $userId")
                    // Проверяем, что сессия принадлежит пользователю
                    val session = sessionRepository.findById(targetSessionId)
                    if (session == null || session.userId != userId) {
                        return@delete call.respond(
                            HttpStatusCode.NotFound,
                            ErrorResponse(
                                error = ErrorDetail(
                                    code = "SESSION_NOT_FOUND",
                                    message = "Сессия не найдена",
                                    timestamp = Instant.now().toString()
                                )
                            )
                        )
                    }

                    val success = sessionRepository.deactivate(targetSessionId)

                    if (success) {
                        val requestContext = call.extractRequestContext()
                        securityEventRepository.logEvent(
                            eventType = com.supp.models.SecurityEventType.SESSION_TERMINATED,
                            eventStatus = com.supp.models.EventStatus.SUCCESS,
                            userId = userId,
                            ipAddress = requestContext.ipAddress,
                            userAgent = requestContext.userAgent,
                            details = mapOf("terminated_session_id" to targetSessionId.toString())
                        )

                        call.respond(
                            HttpStatusCode.OK,
                            SuccessResponse(
                                success = true,
                                message = "Сессия успешно завершена"
                            )
                        )
                    } else {
                        call.respond(
                            HttpStatusCode.InternalServerError,
                            ErrorResponse(
                                error = ErrorDetail(
                                    code = "TERMINATE_FAILED",
                                    message = "Не удалось завершить сессию",
                                    timestamp = Instant.now().toString()
                                )
                            )
                        )
                    }

                } catch (e: Exception) {
                    logger.error("Ошибка завершения сессии: ${e.message}", e)
                    call.respond(
                        HttpStatusCode.InternalServerError,
                        ErrorResponse(
                            error = ErrorDetail(
                                code = "INTERNAL_ERROR",
                                message = "Ошибка завершения сессии",
                                timestamp = Instant.now().toString()
                            )
                        )
                    )
                }
            }
        }
    }
}
