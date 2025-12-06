package com.supp.database

import com.supp.config.DatabaseConfig
import com.supp.database.tables.*
import com.zaxxer.hikari.HikariConfig
import com.zaxxer.hikari.HikariDataSource
import kotlinx.coroutines.Dispatchers
import org.jetbrains.exposed.sql.Database
import org.jetbrains.exposed.sql.SchemaUtils
import org.jetbrains.exposed.sql.transactions.experimental.newSuspendedTransaction
import org.jetbrains.exposed.sql.transactions.transaction
import org.slf4j.LoggerFactory

/**
 * Фабрика для создания и управления подключениями к базе данных.
 * Использует HikariCP для пула соединений.
 */
object DatabaseFactory {
    private val logger = LoggerFactory.getLogger(DatabaseFactory::class.java)
    private lateinit var dataSource: HikariDataSource

    /**
     * Инициализация подключения к базе данных.
     * Создаёт пул соединений HikariCP и инициализирует таблицы.
     *
     * @param config Конфигурация базы данных
     */
    fun init(config: DatabaseConfig) {
        logger.info("Инициализация подключения к базе данных...")

        val hikariConfig = HikariConfig().apply {
            driverClassName = config.driver
            jdbcUrl = config.url
            username = config.user
            password = config.password

            // Настройки пула соединений
            maximumPoolSize = config.pool.maxPoolSize
            minimumIdle = config.pool.minIdle
            idleTimeout = config.pool.idleTimeout
            connectionTimeout = config.pool.connectionTimeout
            maxLifetime = config.pool.maxLifetime

            // Дополнительные оптимизации для PostgreSQL
            addDataSourceProperty("cachePrepStmts", "true")
            addDataSourceProperty("prepStmtCacheSize", "250")
            addDataSourceProperty("prepStmtCacheSqlLimit", "2048")
            addDataSourceProperty("useServerPrepStmts", "true")

            // Имя пула для мониторинга
            poolName = "SUPP-HikariPool"

            // Включаем проверку соединений
            isAutoCommit = false
            transactionIsolation = "TRANSACTION_REPEATABLE_READ"
        }

        dataSource = HikariDataSource(hikariConfig)
        Database.connect(dataSource)

        logger.info("Подключение к базе данных установлено. Пул: ${config.pool.maxPoolSize} соединений")

        // Создание таблиц при первом запуске
        createTables()
    }

    /**
     * Создание таблиц в базе данных.
     * Использует SchemaUtils для автоматического создания таблиц,
     * если они не существуют.
     */
    private fun createTables() {
        transaction {
            logger.info("Проверка и создание таблиц базы данных...")

            SchemaUtils.create(
                // Сначала создаём таблицы без зависимостей
                Departments,

                // Затем таблицы с зависимостями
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

            logger.info("Таблицы базы данных готовы")
        }
    }

    /**
     * Выполнение транзакции в контексте корутины.
     * Используется для асинхронных операций с базой данных.
     *
     * @param block Блок кода для выполнения в транзакции
     * @return Результат выполнения блока
     */
    suspend fun <T> dbQuery(block: suspend () -> T): T =
        newSuspendedTransaction(Dispatchers.IO) { block() }

    /**
     * Получение статуса подключения к базе данных.
     * Полезно для health-check эндпоинтов.
     *
     * @return true если подключение активно
     */
    fun isConnected(): Boolean {
        return try {
            !dataSource.isClosed && dataSource.connection.isValid(5)
        } catch (e: Exception) {
            logger.error("Ошибка проверки подключения к БД: ${e.message}")
            false
        }
    }

    /**
     * Получение статистики пула соединений.
     * Возвращает информацию о текущем состоянии пула.
     */
    fun getPoolStats(): PoolStats {
        return PoolStats(
            activeConnections = dataSource.hikariPoolMXBean?.activeConnections ?: 0,
            idleConnections = dataSource.hikariPoolMXBean?.idleConnections ?: 0,
            totalConnections = dataSource.hikariPoolMXBean?.totalConnections ?: 0,
            threadsAwaitingConnection = dataSource.hikariPoolMXBean?.threadsAwaitingConnection ?: 0
        )
    }

    /**
     * Закрытие пула соединений.
     * Вызывается при завершении работы приложения.
     */
    fun close() {
        logger.info("Закрытие пула соединений...")
        if (::dataSource.isInitialized && !dataSource.isClosed) {
            dataSource.close()
            logger.info("Пул соединений закрыт")
        }
    }
}

/**
 * Статистика пула соединений
 */
data class PoolStats(
    val activeConnections: Int,
    val idleConnections: Int,
    val totalConnections: Int,
    val threadsAwaitingConnection: Int
)
