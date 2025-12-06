package com.supp.config

import io.ktor.server.config.*

/**
 * Главный класс конфигурации приложения.
 * Загружает настройки из application.conf
 */
data class AppConfig(
    val database: DatabaseConfig,
    val jwt: JwtConfig,
    val security: SecurityConfig,
    val defaultPasswordPolicy: PasswordPolicyConfig,
    val hibp: HibpConfig
) {
    companion object {
        /**
         * Загрузка конфигурации из ApplicationConfig
         */
        fun load(config: ApplicationConfig): AppConfig {
            return AppConfig(
                database = DatabaseConfig.load(config.config("database")),
                jwt = JwtConfig.load(config.config("jwt")),
                security = SecurityConfig.load(config.config("security")),
                defaultPasswordPolicy = PasswordPolicyConfig.load(config.config("defaultPasswordPolicy")),
                hibp = HibpConfig.load(config.config("hibp"))
            )
        }
    }
}

/**
 * Конфигурация подключения к базе данных PostgreSQL
 */
data class DatabaseConfig(
    val driver: String,
    val url: String,
    val user: String,
    val password: String,
    val pool: PoolConfig
) {
    companion object {
        fun load(config: ApplicationConfig): DatabaseConfig {
            return DatabaseConfig(
                driver = config.property("driver").getString(),
                url = config.property("url").getString(),
                user = config.property("user").getString(),
                password = config.property("password").getString(),
                pool = PoolConfig.load(config.config("pool"))
            )
        }
    }
}

/**
 * Конфигурация пула соединений HikariCP
 */
data class PoolConfig(
    val maxPoolSize: Int,
    val minIdle: Int,
    val idleTimeout: Long,
    val connectionTimeout: Long,
    val maxLifetime: Long
) {
    companion object {
        fun load(config: ApplicationConfig): PoolConfig {
            return PoolConfig(
                maxPoolSize = config.property("maxPoolSize").getString().toInt(),
                minIdle = config.property("minIdle").getString().toInt(),
                idleTimeout = config.property("idleTimeout").getString().toLong(),
                connectionTimeout = config.property("connectionTimeout").getString().toLong(),
                maxLifetime = config.property("maxLifetime").getString().toLong()
            )
        }
    }
}

/**
 * Конфигурация JWT токенов
 */
data class JwtConfig(
    val secret: String,
    val issuer: String,
    val audience: String,
    val realm: String,
    val accessTokenExpiration: Long,  // в минутах
    val refreshTokenExpiration: Long  // в минутах
) {
    companion object {
        fun load(config: ApplicationConfig): JwtConfig {
            return JwtConfig(
                secret = config.property("secret").getString(),
                issuer = config.property("issuer").getString(),
                audience = config.property("audience").getString(),
                realm = config.property("realm").getString(),
                accessTokenExpiration = config.property("accessTokenExpiration").getString().toLong(),
                refreshTokenExpiration = config.property("refreshTokenExpiration").getString().toLong()
            )
        }
    }
}

/**
 * Конфигурация безопасности
 */
data class SecurityConfig(
    val bcryptCost: Int,
    val maxLoginAttempts: Int,
    val accountLockDuration: Long,  // в минутах
    val rateLimit: RateLimitConfig
) {
    companion object {
        fun load(config: ApplicationConfig): SecurityConfig {
            return SecurityConfig(
                bcryptCost = config.property("bcryptCost").getString().toInt(),
                maxLoginAttempts = config.property("maxLoginAttempts").getString().toInt(),
                accountLockDuration = config.property("accountLockDuration").getString().toLong(),
                rateLimit = RateLimitConfig.load(config.config("rateLimit"))
            )
        }
    }
}

/**
 * Конфигурация rate limiting
 */
data class RateLimitConfig(
    val requests: Int,
    val period: Long  // в секундах
) {
    companion object {
        fun load(config: ApplicationConfig): RateLimitConfig {
            return RateLimitConfig(
                requests = config.property("requests").getString().toInt(),
                period = config.property("period").getString().toLong()
            )
        }
    }
}

/**
 * Конфигурация парольной политики по умолчанию
 */
data class PasswordPolicyConfig(
    val minLength: Int,
    val maxLength: Int,
    val requireUppercase: Boolean,
    val requireLowercase: Boolean,
    val requireNumbers: Boolean,
    val requireSpecialChars: Boolean,
    val maxAgeDays: Int,
    val historySize: Int,
    val preventCommonPasswords: Boolean
) {
    companion object {
        fun load(config: ApplicationConfig): PasswordPolicyConfig {
            return PasswordPolicyConfig(
                minLength = config.property("minLength").getString().toInt(),
                maxLength = config.property("maxLength").getString().toInt(),
                requireUppercase = config.property("requireUppercase").getString().toBoolean(),
                requireLowercase = config.property("requireLowercase").getString().toBoolean(),
                requireNumbers = config.property("requireNumbers").getString().toBoolean(),
                requireSpecialChars = config.property("requireSpecialChars").getString().toBoolean(),
                maxAgeDays = config.property("maxAgeDays").getString().toInt(),
                historySize = config.property("historySize").getString().toInt(),
                preventCommonPasswords = config.property("preventCommonPasswords").getString().toBoolean()
            )
        }
    }
}

/**
 * Конфигурация Have I Been Pwned интеграции
 */
data class HibpConfig(
    val enabled: Boolean,
    val apiUrl: String,
    val timeout: Long,  // в секундах
    val userAgent: String
) {
    companion object {
        fun load(config: ApplicationConfig): HibpConfig {
            return HibpConfig(
                enabled = config.property("enabled").getString().toBoolean(),
                apiUrl = config.property("apiUrl").getString(),
                timeout = config.property("timeout").getString().toLong(),
                userAgent = config.property("userAgent").getString()
            )
        }
    }
}
