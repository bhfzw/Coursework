package com.supp.base

import com.supp.config.AppConfig
import com.supp.config.DatabaseConfig
import com.supp.config.PoolConfig
import com.supp.database.DatabaseFactory
import com.supp.database.tables.*
import org.jetbrains.exposed.sql.SchemaUtils
import org.jetbrains.exposed.sql.transactions.transaction
import org.junit.jupiter.api.BeforeAll
import org.junit.jupiter.api.BeforeEach
import org.slf4j.LoggerFactory

/**
 * Базовый класс для тестов, требующих подключения к базе данных.
 * Инициализирует H2 in-memory базу данных через DatabaseFactory.
 */
abstract class TestDatabaseInitializer {

    companion object {
        private val logger = LoggerFactory.getLogger(TestDatabaseInitializer::class.java)
        private var isInitialized = false

        /**
         * Инициализация тестовой базы данных.
         * Выполняется один раз перед всеми тестами в классе.
         */
        @BeforeAll
        @JvmStatic
        fun initTestDatabase() {
            if (!isInitialized) {
                logger.info("Инициализация тестовой базы данных H2...")

                // Создаем конфигурацию для H2 in-memory базы
                val testDbConfig = DatabaseConfig(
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
                )

                // Инициализируем базу данных через DatabaseFactory
                // Это гарантирует, что репозитории будут использовать правильное подключение
                DatabaseFactory.init(testDbConfig)

                isInitialized = true
                logger.info("Тестовая база данных инициализирована через DatabaseFactory")
            }
        }
    }

    /**
     * Очистка данных в таблицах перед каждым тестом.
     * Гарантирует изолированность тестов друг от друга.
     */
    @BeforeEach
    fun cleanupDatabase() {
        transaction {
            // Удаляем данные в обратном порядке зависимостей
            SchemaUtils.drop(
                LoginAttempts,
                UserDevices,
                LockedAccounts,
                SecurityEvents,
                UserSessions,
                PasswordHistory,
                UserPasswords,
                PasswordPolicies,
                Users,
                Departments
            )

            // Пересоздаем таблицы
            SchemaUtils.create(
                Departments,
                Users,
                PasswordPolicies,
                UserPasswords,
                PasswordHistory,
                UserSessions,
                SecurityEvents,
                LockedAccounts,
                UserDevices,
                LoginAttempts
            )
        }
    }
}
