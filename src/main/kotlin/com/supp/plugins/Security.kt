package com.supp.plugins

import com.auth0.jwt.JWT
import com.auth0.jwt.algorithms.Algorithm
import com.supp.config.JwtConfig
import com.supp.dto.ErrorDetail
import com.supp.dto.ErrorResponse
import io.ktor.http.*
import io.ktor.server.application.*
import io.ktor.server.auth.*
import io.ktor.server.auth.jwt.*
import io.ktor.server.response.*
import java.time.Instant

/**
 * Настройка аутентификации и авторизации.
 * Использует JWT токены для защиты эндпоинтов.
 */
fun Application.configureSecurity(jwtConfig: JwtConfig) {

    val jwtRealm = jwtConfig.realm
    val jwtAudience = jwtConfig.audience
    val jwtIssuer = jwtConfig.issuer
    val jwtSecret = jwtConfig.secret

    install(Authentication) {
        jwt("jwt-auth") {
            realm = jwtRealm

            verifier(
                JWT
                    .require(Algorithm.HMAC256(jwtSecret))
                    .withAudience(jwtAudience)
                    .withIssuer(jwtIssuer)
                    .withClaim("tokenType", "access")
                    .build()
            )

            validate { credential ->
                // Проверяем наличие обязательных claims
                val userId = credential.payload.getClaim("userId")?.asString()
                val email = credential.payload.getClaim("email")?.asString()
                val sessionId = credential.payload.getClaim("sessionId")?.asString()

                if (userId != null && email != null && sessionId != null) {
                    JWTPrincipal(credential.payload)
                } else {
                    null
                }
            }

            challenge { defaultScheme, realm ->
                call.respond(
                    HttpStatusCode.Unauthorized,
                    ErrorResponse(
                        error = ErrorDetail(
                            code = "UNAUTHORIZED",
                            message = "Токен недействителен или истёк",
                            timestamp = Instant.now().toString()
                        )
                    )
                )
            }
        }

        // Опциональная аутентификация (для эндпоинтов, которые работают и без токена)
        jwt("jwt-auth-optional") {
            realm = jwtRealm

            verifier(
                JWT
                    .require(Algorithm.HMAC256(jwtSecret))
                    .withAudience(jwtAudience)
                    .withIssuer(jwtIssuer)
                    .withClaim("tokenType", "access")
                    .build()
            )

            validate { credential ->
                val userId = credential.payload.getClaim("userId")?.asString()
                val email = credential.payload.getClaim("email")?.asString()
                val sessionId = credential.payload.getClaim("sessionId")?.asString()

                if (userId != null && email != null && sessionId != null) {
                    JWTPrincipal(credential.payload)
                } else {
                    null
                }
            }

            // Не вызываем challenge - просто пропускаем без аутентификации
            skipWhen { call ->
                call.request.headers["Authorization"] == null
            }
        }

        // Аутентификация для административных эндпоинтов
        jwt("jwt-auth-admin") {
            realm = jwtRealm

            verifier(
                JWT
                    .require(Algorithm.HMAC256(jwtSecret))
                    .withAudience(jwtAudience)
                    .withIssuer(jwtIssuer)
                    .withClaim("tokenType", "access")
                    .build()
            )

            validate { credential ->
                val userId = credential.payload.getClaim("userId")?.asString()
                val email = credential.payload.getClaim("email")?.asString()
                val sessionId = credential.payload.getClaim("sessionId")?.asString()
                // TODO: Проверить роль пользователя (admin)
                // val role = credential.payload.getClaim("role")?.asString()

                if (userId != null && email != null && sessionId != null) {
                    JWTPrincipal(credential.payload)
                } else {
                    null
                }
            }

            challenge { defaultScheme, realm ->
                call.respond(
                    HttpStatusCode.Forbidden,
                    ErrorResponse(
                        error = ErrorDetail(
                            code = "FORBIDDEN",
                            message = "Доступ запрещён. Требуются права администратора.",
                            timestamp = Instant.now().toString()
                        )
                    )
                )
            }
        }
    }
}
