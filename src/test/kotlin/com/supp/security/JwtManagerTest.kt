package com.supp.security

import com.supp.config.JwtConfig
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Assertions.*
import java.util.*

class JwtManagerTest {

    private lateinit var jwtManager: JwtManager
    private lateinit var config: JwtConfig

    @BeforeEach
    fun setup() {
        config = JwtConfig(
            secret = "test-secret-key-minimum-32-chars-long",
            issuer = "test-issuer",
            audience = "test-audience",
            realm = "test-realm",
            accessTokenExpiration = 15,
            refreshTokenExpiration = 10080
        )
        jwtManager = JwtManager(config)
    }

    @Test
    fun `generateTokenPair should create access and refresh tokens`() {
        val userId = UUID.randomUUID()
        val email = "test@example.com"
        val employeeId = "EMP001"
        val sessionId = UUID.randomUUID()

        val tokenPair = jwtManager.generateTokenPair(userId, email, employeeId, sessionId)

        assertNotNull(tokenPair)
        assertNotNull(tokenPair.accessToken)
        assertNotNull(tokenPair.refreshToken)
        assertTrue(tokenPair.accessToken.isNotEmpty())
        assertTrue(tokenPair.refreshToken.isNotEmpty())
    }

    @Test
    fun `validateAccessToken should return claims for valid token`() {
        val userId = UUID.randomUUID()
        val email = "test@example.com"
        val employeeId = "EMP001"
        val sessionId = UUID.randomUUID()

        val tokenPair = jwtManager.generateTokenPair(userId, email, employeeId, sessionId)
        val claims = jwtManager.validateAccessToken(tokenPair.accessToken)

        assertNotNull(claims)
        assertEquals(userId, claims.userId)
        assertEquals(email, claims.email)
        assertEquals(employeeId, claims.employeeId)
    }

    @Test
    fun `validateRefreshToken should return claims for valid token`() {
        val userId = UUID.randomUUID()
        val email = "test@example.com"
        val employeeId = "EMP001"
        val sessionId = UUID.randomUUID()

        val tokenPair = jwtManager.generateTokenPair(userId, email, employeeId, sessionId)
        val claims = jwtManager.validateRefreshToken(tokenPair.refreshToken)

        assertNotNull(claims)
        assertEquals(userId, claims.userId)
    }

    @Test
    fun `validateAccessToken should throw exception for invalid token`() {
        val invalidToken = "invalid.token.here"

        assertThrows(TokenValidationException::class.java) {
            jwtManager.validateAccessToken(invalidToken)
        }
    }

    @Test
    fun `validateRefreshToken should throw exception for invalid token`() {
        val invalidToken = "invalid.token.here"

        assertThrows(TokenValidationException::class.java) {
            jwtManager.validateRefreshToken(invalidToken)
        }
    }

    @Test
    fun `validateAccessToken should extract correct userId from token`() {
        val userId = UUID.randomUUID()
        val email = "test@example.com"
        val employeeId = "EMP001"
        val sessionId = UUID.randomUUID()

        val tokenPair = jwtManager.generateTokenPair(userId, email, employeeId, sessionId)
        val claims = jwtManager.validateAccessToken(tokenPair.accessToken)

        assertEquals(userId, claims.userId)
    }

    @Test
    fun `validateAccessToken should extract correct email from token`() {
        val userId = UUID.randomUUID()
        val email = "test@example.com"
        val employeeId = "EMP001"
        val sessionId = UUID.randomUUID()

        val tokenPair = jwtManager.generateTokenPair(userId, email, employeeId, sessionId)
        val claims = jwtManager.validateAccessToken(tokenPair.accessToken)

        assertEquals(email, claims.email)
    }

    @Test
    fun `different tokens should be generated for different users`() {
        val userId1 = UUID.randomUUID()
        val userId2 = UUID.randomUUID()
        val sessionId = UUID.randomUUID()

        val tokenPair1 = jwtManager.generateTokenPair(userId1, "user1@example.com", "EMP001", sessionId)
        val tokenPair2 = jwtManager.generateTokenPair(userId2, "user2@example.com", "EMP002", sessionId)

        assertNotEquals(tokenPair1.accessToken, tokenPair2.accessToken)
        assertNotEquals(tokenPair1.refreshToken, tokenPair2.refreshToken)
    }

    @Test
    fun `generateTokenPair should include sessionId in claims`() {
        val userId = UUID.randomUUID()
        val email = "test@example.com"
        val employeeId = "EMP001"
        val sessionId = UUID.randomUUID()

        val tokenPair = jwtManager.generateTokenPair(userId, email, employeeId, sessionId)
        val claims = jwtManager.validateAccessToken(tokenPair.accessToken)

        assertEquals(sessionId, claims.sessionId)
    }

    @Test
    fun `generateTokenPair should include employeeId in claims`() {
        val userId = UUID.randomUUID()
        val email = "test@example.com"
        val employeeId = "EMP001"
        val sessionId = UUID.randomUUID()

        val tokenPair = jwtManager.generateTokenPair(userId, email, employeeId, sessionId)
        val claims = jwtManager.validateAccessToken(tokenPair.accessToken)

        assertEquals(employeeId, claims.employeeId)
    }
}
