package com.supp

import com.supp.config.AppConfig
import com.supp.database.DatabaseFactory
import com.supp.plugins.configureHTTP
import com.supp.plugins.configureRouting
import com.supp.plugins.configureSecurity
import com.supp.repository.*
import com.supp.security.HibpClient
import com.supp.security.JwtManager
import com.supp.security.PasswordHasher
import com.supp.security.PasswordValidator
import io.ktor.server.application.*
import io.ktor.server.engine.*
import io.ktor.server.netty.*
import org.slf4j.LoggerFactory

private val logger = LoggerFactory.getLogger("Application")

/**
 * Точка входа приложения.
 * Использует EngineMain для автоматической загрузки конфигурации из application.conf
 */
fun main(args: Array<String>): Unit = io.ktor.server.netty.EngineMain.main(args)

/**
 * Главный модуль приложения.
 * Инициализирует все компоненты и настраивает плагины.
 */
fun Application.module() {
    logger.info("==============================================")
    logger.info("  СУPP Backend - Запуск приложения")
    logger.info("  Система Управления Парольной Политикой")
    logger.info("==============================================")

    // Загружаем конфигурацию
    logger.info("Загрузка конфигурации...")
    val config = try {
        AppConfig.load(environment.config)
    } catch (e: Exception) {
        logger.error("Ошибка загрузки конфигурации: ${e.message}", e)
        throw e
    }
    logger.info("Конфигурация загружена успешно")

    // Инициализируем базу данных
    logger.info("Инициализация базы данных...")
    try {
        DatabaseFactory.init(config.database)
    } catch (e: Exception) {
        logger.error("Ошибка инициализации базы данных: ${e.message}", e)
        throw e
    }
    logger.info("База данных инициализирована")

    // Создаём компоненты безопасности
    logger.info("Инициализация компонентов безопасности...")
    val passwordHasher = PasswordHasher(config.security.bcryptCost)
    val jwtManager = JwtManager(config.jwt)
    val passwordValidator = PasswordValidator(config.defaultPasswordPolicy)
    val hibpClient = HibpClient(
        apiBaseUrl = config.hibp.apiUrl,
        timeoutSeconds = config.hibp.timeout,
        userAgent = config.hibp.userAgent,
        enabled = config.hibp.enabled
    )
    logger.info("Компоненты безопасности инициализированы (HIBP: ${if (config.hibp.enabled) "включён" else "отключён"})")

    // Создаём репозитории
    logger.info("Инициализация репозиториев...")
    val userRepository = UserRepository()
    val passwordRepository = PasswordRepository()
    val sessionRepository = SessionRepository()
    val securityEventRepository = SecurityEventRepository()
    val departmentRepository = DepartmentRepository()
    val passwordPolicyRepository = PasswordPolicyRepository()
    logger.info("Репозитории инициализированы")

    // Настраиваем HTTP плагины
    logger.info("Настройка HTTP...")
    configureHTTP()

    // Настраиваем безопасность (JWT)
    logger.info("Настройка безопасности...")
    configureSecurity(config.jwt)

    // Настраиваем маршрутизацию
    logger.info("Настройка маршрутизации...")
    configureRouting(
        config = config,
        userRepository = userRepository,
        passwordRepository = passwordRepository,
        sessionRepository = sessionRepository,
        securityEventRepository = securityEventRepository,
        departmentRepository = departmentRepository,
        passwordPolicyRepository = passwordPolicyRepository,
        passwordHasher = passwordHasher,
        jwtManager = jwtManager,
        passwordValidator = passwordValidator,
        hibpClient = hibpClient
    )

    // Регистрируем обработчик завершения
    environment.monitor.subscribe(ApplicationStopping) {
        logger.info("Приложение останавливается...")
        DatabaseFactory.close()
        logger.info("Ресурсы освобождены")
    }

    logger.info("==============================================")
    logger.info("  СУPP Backend запущен успешно!")
    logger.info("  Порт: 8080")
    logger.info("  API: http://localhost:8080/api/v1")
    logger.info("  Health: http://localhost:8080/health")
    logger.info("==============================================")
}
