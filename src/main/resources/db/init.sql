-- ============================================
-- СУPP (Система Управления Парольной Политикой)
-- Скрипт инициализации базы данных PostgreSQL
-- ============================================

-- Включаем расширение для генерации UUID
CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- ============================================
-- ТАБЛИЦА: departments (Отделы/Департаменты)
-- ============================================
CREATE TABLE IF NOT EXISTS departments (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name VARCHAR(200) NOT NULL,
    code VARCHAR(50) UNIQUE NOT NULL,
    parent_department_id UUID REFERENCES departments(id) ON DELETE SET NULL,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

COMMENT ON TABLE departments IS 'Отделы и департаменты организации';
COMMENT ON COLUMN departments.code IS 'Уникальный код отдела';
COMMENT ON COLUMN departments.parent_department_id IS 'Ссылка на родительский отдел для иерархии';

-- ============================================
-- ТАБЛИЦА: users (Пользователи/Сотрудники)
-- ============================================
CREATE TABLE IF NOT EXISTS users (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    employee_id VARCHAR(50) UNIQUE NOT NULL,
    email VARCHAR(255) UNIQUE NOT NULL,
    first_name VARCHAR(100) NOT NULL,
    last_name VARCHAR(100) NOT NULL,
    department_id UUID REFERENCES departments(id) ON DELETE SET NULL,
    position VARCHAR(100),
    is_active BOOLEAN DEFAULT true,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

COMMENT ON TABLE users IS 'Пользователи системы (сотрудники)';
COMMENT ON COLUMN users.employee_id IS 'Табельный номер сотрудника';
COMMENT ON COLUMN users.is_active IS 'Флаг активности учётной записи';

CREATE INDEX IF NOT EXISTS idx_users_department ON users(department_id);
CREATE INDEX IF NOT EXISTS idx_users_email ON users(email);
CREATE INDEX IF NOT EXISTS idx_users_employee_id ON users(employee_id);

-- ============================================
-- ТАБЛИЦА: password_policies (Парольные политики)
-- ============================================
CREATE TABLE IF NOT EXISTS password_policies (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name VARCHAR(100) NOT NULL,
    department_id UUID REFERENCES departments(id) ON DELETE CASCADE,
    min_length INTEGER DEFAULT 8,
    require_uppercase BOOLEAN DEFAULT true,
    require_lowercase BOOLEAN DEFAULT true,
    require_numbers BOOLEAN DEFAULT true,
    require_special_chars BOOLEAN DEFAULT true,
    max_age_days INTEGER DEFAULT 90,
    history_size INTEGER DEFAULT 5,
    prevent_common_passwords BOOLEAN DEFAULT true,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

COMMENT ON TABLE password_policies IS 'Парольные политики для отделов и организации';
COMMENT ON COLUMN password_policies.department_id IS 'NULL означает глобальную политику';
COMMENT ON COLUMN password_policies.max_age_days IS 'Срок действия пароля в днях';
COMMENT ON COLUMN password_policies.history_size IS 'Количество предыдущих паролей для проверки';

CREATE INDEX IF NOT EXISTS idx_password_policies_department ON password_policies(department_id);

-- ============================================
-- ТАБЛИЦА: user_passwords (Текущие пароли)
-- ============================================
CREATE TABLE IF NOT EXISTS user_passwords (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID REFERENCES users(id) ON DELETE CASCADE NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    salt VARCHAR(255),
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    expires_at TIMESTAMP WITH TIME ZONE,
    is_compromised BOOLEAN DEFAULT false
);

COMMENT ON TABLE user_passwords IS 'Текущие пароли пользователей (bcrypt хеши)';
COMMENT ON COLUMN user_passwords.password_hash IS 'Хеш пароля в формате bcrypt';
COMMENT ON COLUMN user_passwords.is_compromised IS 'Флаг компрометации пароля';

CREATE INDEX IF NOT EXISTS idx_user_passwords_user ON user_passwords(user_id);

-- ============================================
-- ТАБЛИЦА: password_history (История паролей)
-- ============================================
CREATE TABLE IF NOT EXISTS password_history (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID REFERENCES users(id) ON DELETE CASCADE NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    changed_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

COMMENT ON TABLE password_history IS 'История паролей для предотвращения повторного использования';

CREATE INDEX IF NOT EXISTS idx_password_history_user ON password_history(user_id);
CREATE INDEX IF NOT EXISTS idx_password_history_changed ON password_history(changed_at);

-- ============================================
-- ТАБЛИЦА: user_sessions (Сессии и токены)
-- ============================================
CREATE TABLE IF NOT EXISTS user_sessions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID REFERENCES users(id) ON DELETE CASCADE NOT NULL,
    device_id VARCHAR(255),
    device_type VARCHAR(50),
    access_token TEXT,
    refresh_token TEXT,
    ip_address VARCHAR(45),
    user_agent TEXT,
    location VARCHAR(100),
    is_active BOOLEAN DEFAULT true,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    expires_at TIMESTAMP WITH TIME ZONE,
    last_activity TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

COMMENT ON TABLE user_sessions IS 'Активные сессии пользователей';
COMMENT ON COLUMN user_sessions.device_type IS 'Тип устройства: mobile, web, desktop';
COMMENT ON COLUMN user_sessions.ip_address IS 'IP-адрес (поддержка IPv6)';

CREATE INDEX IF NOT EXISTS idx_sessions_user ON user_sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_sessions_refresh_token ON user_sessions(refresh_token);
CREATE INDEX IF NOT EXISTS idx_sessions_active ON user_sessions(is_active) WHERE is_active = true;



-- ============================================
-- ТАБЛИЦА: security_events (События безопасности)
-- ============================================
CREATE TABLE IF NOT EXISTS security_events (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID REFERENCES users(id) ON DELETE SET NULL,
    event_type VARCHAR(100) NOT NULL,
    event_status VARCHAR(50) NOT NULL,
    ip_address VARCHAR(45),
    user_agent TEXT,
    device_id VARCHAR(255),
    location VARCHAR(100),
    details JSONB,
    risk_score INTEGER DEFAULT 0,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

COMMENT ON TABLE security_events IS 'Аудит-лог событий безопасности';
COMMENT ON COLUMN security_events.event_type IS 'Тип события: login, logout, password_change, mfa_attempt и т.д.';
COMMENT ON COLUMN security_events.event_status IS 'Статус: success, failed, suspicious, blocked';
COMMENT ON COLUMN security_events.risk_score IS 'Оценка риска от 0 до 100';

CREATE INDEX IF NOT EXISTS idx_security_events_user ON security_events(user_id);
CREATE INDEX IF NOT EXISTS idx_security_events_created ON security_events(created_at);
CREATE INDEX IF NOT EXISTS idx_security_events_type ON security_events(event_type);
CREATE INDEX IF NOT EXISTS idx_security_events_status ON security_events(event_status);

-- ============================================
-- ТАБЛИЦА: locked_accounts (Заблокированные аккаунты)
-- ============================================
CREATE TABLE IF NOT EXISTS locked_accounts (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID REFERENCES users(id) ON DELETE CASCADE NOT NULL,
    reason VARCHAR(200) NOT NULL,
    locked_until TIMESTAMP WITH TIME ZONE,
    unlocked_by UUID REFERENCES users(id) ON DELETE SET NULL,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

COMMENT ON TABLE locked_accounts IS 'Заблокированные учётные записи';
COMMENT ON COLUMN locked_accounts.reason IS 'Причина блокировки: too_many_attempts, suspicious_activity и т.д.';
COMMENT ON COLUMN locked_accounts.locked_until IS 'NULL означает бессрочную блокировку';

CREATE INDEX IF NOT EXISTS idx_locked_accounts_user ON locked_accounts(user_id);

-- ============================================
-- ТАБЛИЦА: user_devices (Устройства пользователей)
-- ============================================
CREATE TABLE IF NOT EXISTS user_devices (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID REFERENCES users(id) ON DELETE CASCADE NOT NULL,
    device_id VARCHAR(255) UNIQUE NOT NULL,
    device_name VARCHAR(100),
    device_type VARCHAR(50),
    os_version VARCHAR(50),
    app_version VARCHAR(50),
    push_token TEXT,
    is_trusted BOOLEAN DEFAULT false,
    last_used TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

COMMENT ON TABLE user_devices IS 'Зарегистрированные устройства пользователей';
COMMENT ON COLUMN user_devices.device_type IS 'Тип устройства: android, ios';
COMMENT ON COLUMN user_devices.is_trusted IS 'Доверенное устройство (пропуск MFA)';

CREATE INDEX IF NOT EXISTS idx_user_devices_user ON user_devices(user_id);
CREATE INDEX IF NOT EXISTS idx_user_devices_device_id ON user_devices(device_id);

-- ============================================
-- ТАБЛИЦА: login_attempts (Попытки входа)
-- ============================================
CREATE TABLE IF NOT EXISTS login_attempts (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID REFERENCES users(id) ON DELETE CASCADE,
    email VARCHAR(255) NOT NULL,
    ip_address VARCHAR(45) NOT NULL,
    attempt_count INTEGER DEFAULT 0,
    last_attempt TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    reset_at TIMESTAMP WITH TIME ZONE
);

COMMENT ON TABLE login_attempts IS 'Отслеживание попыток входа для защиты от брутфорса';

CREATE INDEX IF NOT EXISTS idx_login_attempts_email ON login_attempts(email);
CREATE INDEX IF NOT EXISTS idx_login_attempts_ip ON login_attempts(ip_address);

-- ============================================
-- ФУНКЦИЯ: Автоматическое обновление updated_at
-- ============================================
CREATE OR REPLACE FUNCTION update_updated_at_column()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = NOW();
    RETURN NEW;
END;
$$ language 'plpgsql';

-- Триггер для таблицы users
DROP TRIGGER IF EXISTS update_users_updated_at ON users;
CREATE TRIGGER update_users_updated_at
    BEFORE UPDATE ON users
    FOR EACH ROW
    EXECUTE FUNCTION update_updated_at_column();



-- ============================================
-- НАЧАЛЬНЫЕ ДАННЫЕ
-- ============================================

-- Глобальная парольная политика по умолчанию
INSERT INTO password_policies (name, department_id, min_length, require_uppercase, require_lowercase, require_numbers, require_special_chars, max_age_days, history_size, prevent_common_passwords)
VALUES ('Глобальная политика', NULL, 8, true, true, true, true, 90, 5, true)
ON CONFLICT DO NOTHING;

-- Корневой отдел (опционально)
INSERT INTO departments (name, code, parent_department_id)
VALUES ('Головной офис', 'HQ', NULL)
ON CONFLICT DO NOTHING;

-- ============================================
-- ПРАВА ДОСТУПА (настройте под ваши нужды)
-- ============================================
-- GRANT ALL PRIVILEGES ON ALL TABLES IN SCHEMA public TO supp_user;
-- GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO supp_user;

-- ============================================
-- ИНФОРМАЦИЯ
-- ============================================
DO $$
BEGIN
    RAISE NOTICE '========================================';
    RAISE NOTICE 'СУPP Database initialized successfully!';
    RAISE NOTICE '========================================';
END
$$;
