package com.arn.scrobble.api.teal

import io.ktor.client.HttpClient
import io.ktor.client.engine.mock.MockEngine
import io.ktor.client.engine.mock.respond
import io.ktor.http.HttpMethod
import io.ktor.http.HttpStatusCode
import io.ktor.http.Url
import io.ktor.http.content.TextContent
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.*
import kotlin.test.*

class TealBackendTest {
    private val did = "did:plc:abcdefghijklmnopqrstuvwx"
    private val pds = "https://pds.example.com"
    private val service = "https://pano.example.net"
    private val token = "secret-session-token"
    private val key = "3l7cfnrryyy22"
    private val uri = "at://$did/$TEAL_PLAY/$key"
    private val written = """{"uri":"$uri","cid":"cid"}"""

    private class Store(var value: TealSession) : TealSessionStore {
        override suspend fun load() = value
        override suspend fun save(session: TealSession) {
            value = session
        }
    }

    private fun backendSession() = TealSession(
        did, "alice.example.com", pds,
        backend = TealBackendState(service, token),
    )

    private fun appPasswordSession() =
        TealSession(did, "alice.example.com", pds, "old-access", "old-refresh")

    private fun playRecordJson() = """
        {
          "${'$'}type":"fm.teal.feed.play",
          "trackName":"Song",
          "artists":[{"artistName":"Artist"}],
          "releaseName":"Album",
          "duration":180,
          "playedTime":"2024-10-27T03:33:20Z",
          "submissionClientAgent":"pano/1"
        }
    """.trimIndent()

    private val record get() = Json.parseToJsonElement(playRecordJson()).jsonObject

    @Test fun backendSessionWritesToServiceWithTokenAndNoRefresh() = runBlocking<Unit> {
        val calls = mutableListOf<String>()
        val http = HttpClient(MockEngine { req ->
            calls += "${req.url.host}${req.url.encodedPath}"
            assertEquals(Url(service).host, req.url.host)
            assertEquals("/api/putRecord", req.url.encodedPath)
            assertEquals(HttpMethod.Post, req.method)
            assertEquals("Bearer $token", req.headers["Authorization"])
            val body = Json.parseToJsonElement((req.body as TextContent).text).jsonObject
            // The service sets the repo. The app does not send it.
            assertNull(body["repo"])
            assertEquals(TEAL_PLAY, body["collection"]?.jsonPrimitive?.content)
            assertEquals(key, body["rkey"]?.jsonPrimitive?.content)
            assertEquals(JsonNull, body["swapRecord"])
            if (calls.size == 1) respond(written)
            else respond("""{"error":"ExpiredToken"}""", HttpStatusCode.BadRequest)
        })
        http.use {
            val client = TealApiClient(it, Store(backendSession()))
            assertEquals(uri, client.write(TEAL_PLAY, key, record, true)["uri"]?.jsonPrimitive?.content)
            // An expired token error does not start a refresh for a backend session.
            val error = assertFailsWith<TealApiException> { client.write(TEAL_PLAY, key, record, true) }
            assertEquals(400, error.status)
            assertEquals(2, calls.size)
            assertTrue(calls.none { c -> c.contains("refreshSession") })
        }
    }

    @Test fun appPasswordSessionSendsNoRequestToService() = runBlocking<Unit> {
        val hosts = mutableListOf<String>()
        val http = HttpClient(MockEngine { req ->
            hosts += req.url.host
            assertEquals("/xrpc/com.atproto.repo.putRecord", req.url.encodedPath)
            assertEquals("Bearer old-access", req.headers["Authorization"])
            val body = Json.parseToJsonElement((req.body as TextContent).text).jsonObject
            assertEquals(did, body["repo"]?.jsonPrimitive?.content)
            respond(written)
        })
        http.use {
            TealApiClient(it, Store(appPasswordSession())).write(TEAL_PLAY, key, record, true)
            assertEquals(listOf(Url(pds).host), hosts)
        }
    }

    @Test fun sessionJsonFromVersion448LoadsAsAppPasswordSession() {
        val saved = """{"did":"$did","handle":"alice.example.com","pds":"$pds",""" +
            """"accessJwt":"old-access","refreshJwt":"old-refresh","id":"0b8d3f3e-1d6c-4a52-9a43-3f1b2c4d5e6f"}"""
        val session = TealApiClient.json.decodeFromString<TealSession>(saved)
        assertNull(session.backend)
        assertEquals("old-access", session.accessJwt)
        assertEquals("old-refresh", session.refreshJwt)
        assertEquals("0b8d3f3e-1d6c-4a52-9a43-3f1b2c4d5e6f", session.id)
        // A saved app password session keeps its old format.
        val encoded = Json.parseToJsonElement(TealApiClient.json.encodeToString(session)).jsonObject
        assertEquals(Json.parseToJsonElement(saved).jsonObject, encoded)
    }

    @Test fun invalidSwapFromServiceStartsDuplicateCheck() = runBlocking<Unit> {
        val calls = mutableListOf<String>()
        val http = HttpClient(MockEngine { req ->
            calls += "${req.url.host}${req.url.encodedPath}"
            when (req.url.encodedPath) {
                "/api/putRecord" -> respond("""{"error":"InvalidSwap"}""", HttpStatusCode.BadRequest)
                "/xrpc/com.atproto.repo.getRecord" -> {
                    assertNull(req.headers["Authorization"])
                    respond("""{"uri":"$uri","value":${playRecordJson()}}""")
                }
                else -> error("Unexpected request ${req.url.encodedPath}")
            }
        })
        http.use {
            val result = TealApiClient(it, Store(backendSession())).write(TEAL_PLAY, key, record, true)
            assertEquals(uri, result["uri"]?.jsonPrimitive?.content)
            assertEquals(listOf(
                "${Url(service).host}/api/putRecord",
                "${Url(pds).host}/xrpc/com.atproto.repo.getRecord",
            ), calls)
        }
    }

    @Test fun sessionEndedGivesSignInAgainMessage() = runBlocking<Unit> {
        val http = HttpClient(MockEngine {
            respond("""{"error":"SessionEnded","message":"secret detail"}""", HttpStatusCode.Unauthorized)
        })
        http.use {
            val error = assertFailsWith<TealApiException> {
                TealApiClient(it, Store(backendSession())).write(TEAL_PLAY, key, record, true)
            }
            assertEquals("SessionEnded", error.error)
            assertEquals(TEAL_SIGN_IN_AGAIN, error.message)
            assertFalse(error.message.orEmpty().contains("secret"))
        }
    }

    @Test fun createSessionSendsCodeAndVerifierAndKeepsTokenSecret() = runBlocking<Unit> {
        val http = HttpClient(MockEngine { req ->
            assertEquals("$service/api/session", req.url.toString())
            assertEquals(HttpMethod.Post, req.method)
            val body = Json.parseToJsonElement((req.body as TextContent).text).jsonObject
            assertEquals("the-code", body["code"]?.jsonPrimitive?.content)
            assertEquals("the-verifier", body["verifier"]?.jsonPrimitive?.content)
            respond("""{"session_token":"$token","did":"$did","handle":"alice.example.com","pds":"$pds"}""")
        })
        http.use {
            val session = TealBackend { request -> request(it) }.createSession(service, "the-code", "the-verifier")
            assertEquals(TealBackendState(service, token), session.backend)
            assertEquals(pds, session.pds)
            assertEquals("", session.accessJwt)
            assertFalse(session.toString().contains(token))
            assertFalse(session.backend.toString().contains(token))
        }
    }

    @Test fun invalidCodeAndDeleteSession() = runBlocking<Unit> {
        val http = HttpClient(MockEngine { req ->
            if (req.method == HttpMethod.Delete) {
                assertEquals("Bearer $token", req.headers["Authorization"])
                respond("", HttpStatusCode.NoContent)
            } else respond("""{"error":"InvalidCode"}""", HttpStatusCode.BadRequest)
        })
        http.use {
            val backend = TealBackend { request -> request(it) }
            val error = assertFailsWith<TealApiException> { backend.createSession(service, "old", "verifier") }
            assertEquals("InvalidCode", error.error)
            backend.deleteSession(TealBackendState(service, token))
        }
    }

    @Test fun challengeAndLoginUrl() {
        // Reference value from Python hashlib and base64.urlsafe_b64encode.
        assertEquals("j-XkuYCHnw7YdTXzqWKCMAaX-g7VAUm1KHHM0o6ebX8",
            TealBackend.challenge("dBjftJeZ4CVP-mJ92IZd7xpEX9YkDLBrhv3HJPfbOcw"))
        val verifier = TealBackend.newVerifier()
        assertEquals(43, verifier.length)
        assertTrue(verifier.matches(Regex("[A-Za-z0-9_-]{43}")))
        assertNotEquals(verifier, TealBackend.newVerifier())
        val challenge = TealBackend.challenge(verifier)
        val url = Url(TealBackend.loginUrl("$service/", "alice.example.com", challenge))
        assertEquals("pano.example.net", url.host)
        assertEquals("/oauth/login", url.encodedPath)
        assertEquals("alice.example.com", url.parameters["handle"])
        assertEquals(challenge, url.parameters["challenge"])
        assertFailsWith<IllegalArgumentException> { TealBackend.origin("http://pano.example.net") }
    }
}
