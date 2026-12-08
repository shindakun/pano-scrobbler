package com.arn.scrobble.api.teal

import co.touchlab.kermit.Logger
import io.ktor.client.HttpClient
import io.ktor.client.request.bearerAuth
import io.ktor.client.request.delete
import io.ktor.client.request.post
import io.ktor.client.request.setBody
import io.ktor.client.statement.bodyAsText
import io.ktor.http.ContentType
import io.ktor.http.URLBuilder
import io.ktor.http.Url
import io.ktor.http.appendPathSegments
import io.ktor.http.contentType
import io.ktor.http.isSuccess
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.put
import java.io.IOException
import java.security.MessageDigest
import java.security.SecureRandom
import kotlin.io.encoding.Base64

/** A session on the sign in service. The service holds the OAuth tokens. */
@Serializable
internal data class TealBackendState(
    val baseUrl: String,
    val sessionToken: String,
) {
    override fun toString() = "TealBackendState(baseUrl=$baseUrl)"
}

/** Client for the browser sign in service. Errors use the same names as the PDS. */
internal class TealBackend(
    private val withHttp: suspend (suspend (HttpClient) -> JsonObject) -> JsonObject,
) {
    suspend fun createSession(baseUrl: String, code: String, verifier: String): TealSession {
        require(code.isNotBlank() && verifier.isNotBlank()) { "teal.fm sign in failed. Try again." }
        val origin = origin(baseUrl)
        val response = send("session") { http ->
            http.post("$origin/api/session") {
                contentType(ContentType.Application.Json)
                setBody(buildJsonObject {
                    put("code", code)
                    put("verifier", verifier)
                }.toString())
            }
        }
        val did = response.string("did")
        require(did.startsWith("did:")) { "The service returned an invalid account." }
        return TealSession(
            did = did,
            handle = response.string("handle"),
            pds = TealApiClient.httpsOrigin(response.string("pds")),
            backend = TealBackendState(origin, response.string("session_token")),
        )
    }

    suspend fun putRecord(state: TealBackendState, body: JsonObject): JsonObject =
        send("putRecord") { http ->
            http.post("${origin(state.baseUrl)}/api/putRecord") {
                contentType(ContentType.Application.Json)
                setBody(body.toString())
                bearerAuth(state.sessionToken)
            }
        }

    suspend fun deleteSession(state: TealBackendState) {
        send("deleteSession") { http ->
            http.delete("${origin(state.baseUrl)}/api/session") {
                bearerAuth(state.sessionToken)
            }
        }
    }

    private suspend fun send(
        name: String,
        call: suspend (HttpClient) -> io.ktor.client.statement.HttpResponse,
    ): JsonObject = withHttp { http ->
        val response = call(http)
        val status = response.status.value
        val text = response.bodyAsText()
        // Never include response bodies in exceptions or logs. They can contain tokens.
        val value = runCatching { TealApiClient.json.parseToJsonElement(text).jsonObject }.getOrNull()
        if (!response.status.isSuccess()) {
            val error = if (status == 401) "SessionEnded" else
                (value?.get("error") as? JsonPrimitive)?.contentOrNull?.takeIf { it in knownErrors }
                    ?: "RequestFailed"
            Logger.w { "teal.fm service $name failed ($status, $error)" }
            throw TealApiException(error, status)
        }
        if (status == 204 || text.isBlank()) JsonObject(emptyMap())
        else value ?: throw IOException("The service returned an invalid response.")
    }

    companion object {
        private val knownErrors = setOf(
            "SessionEnded", "UpstreamError", "RateLimitExceeded", "InvalidCode",
            "InvalidRequest", "InvalidCollection", "InvalidSwap", "RecordNotFound",
        )
        private val base64Url = Base64.UrlSafe.withPadding(Base64.PaddingOption.ABSENT)

        /** 32 random bytes, base64url with no padding. */
        fun newVerifier(): String =
            base64Url.encode(ByteArray(32).also { SecureRandom().nextBytes(it) })

        /** base64url of the SHA-256 of the verifier, with no padding. */
        fun challenge(verifier: String): String =
            base64Url.encode(MessageDigest.getInstance("SHA-256").digest(verifier.toByteArray()))

        fun loginUrl(baseUrl: String, handle: String, challenge: String): String =
            URLBuilder(origin(baseUrl)).apply {
                appendPathSegments("oauth", "login")
                parameters.append("handle", handle)
                parameters.append("challenge", challenge)
            }.buildString()

        internal fun origin(baseUrl: String): String {
            val url = Url(baseUrl)
            require(url.protocol.name == "https" && url.host.isNotBlank() &&
                url.user.isNullOrEmpty() && url.encodedPath in listOf("", "/")) {
                "The sign in service must have an HTTPS origin URL."
            }
            return baseUrl.trimEnd('/')
        }
    }
}
