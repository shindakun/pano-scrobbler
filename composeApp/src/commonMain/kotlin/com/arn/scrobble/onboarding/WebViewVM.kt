package com.arn.scrobble.onboarding

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.arn.scrobble.api.UserAccountTemp
import com.arn.scrobble.api.lastfm.LastFm
import com.arn.scrobble.api.pleroma.Pleroma
import com.arn.scrobble.api.pleroma.PleromaOauthClientCreds
import com.arn.scrobble.api.teal.Teal
import com.arn.scrobble.pref.MainPrefs
import com.arn.scrobble.utils.Stuff
import com.arn.scrobble.utils.redactedMessage
import io.ktor.http.Cookie
import io.ktor.http.CookieEncoding
import io.ktor.http.Url
import io.ktor.util.date.GMTDate
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.launch
import org.jetbrains.compose.resources.getString
import pano_scrobbler.composeapp.generated.resources.Res
import pano_scrobbler.composeapp.generated.resources.teal_access_denied
import pano_scrobbler.composeapp.generated.resources.teal_scope_not_granted


class WebViewVM(
    private val userAccountTemp: UserAccountTemp?,
    private val pleromaCreds: PleromaOauthClientCreds?,
    private val tealVerifier: String? = null,
) : ViewModel() {
    val loginState = MutableStateFlow<WebViewLoginState>(WebViewLoginState.None)
    val callbackUrlAndCookies =
        MutableSharedFlow<Pair<String, Map<String, String>>>(extraBufferCapacity = 1)

    private var tunnel: Socks5ProxyTunnel? = null
    val tunnelPort: Int?
        get() = tunnel?.localPort

    init {
        platformInit()

        if (userAccountTemp != null || tealVerifier != null) {
            viewModelScope.launch {
                callbackUrlAndCookies.collect { (urlString, cookies) ->
                    val url = Url(urlString)
                    val path = url.segments.lastOrNull() ?: return@collect
                    if (url.protocol.name != Stuff.DEEPLINK_SCHEME) return@collect

                    when (path) {
                        "lastfm" -> {
                            userAccountTemp ?: return@collect
                            val token = url.parameters["token"] ?: return@collect
                            val httpUrl = Url(Stuff.LASTFM_URL)
                            val cookieObjs = cookies.mapNotNull { (name, value) ->
                                if (name.isNotBlank() && value.isNotBlank()) {
                                    Cookie(
                                        name,
                                        value,
                                        CookieEncoding.RAW,
                                        domain = httpUrl.host,
                                        path = "/",
                                        expires = GMTDate(System.currentTimeMillis() + 1000L * 60 * 60 * 24 * 30 * 11),
                                        secure = true,
                                    )
                                } else null
                            }

                            launch {
                                LastFm.authAndGetSession(
                                    userAccountTemp.copy(authKey = token),
                                    cookieObjs
                                ).let {
                                    loginFinished(it)
                                }
                            }
                        }

                        "librefm" -> {
                            userAccountTemp ?: return@collect
                            val token = url.parameters["token"] ?: return@collect

                            launch {
                                LastFm.authAndGetSession(
                                    userAccountTemp.copy(authKey = token),
                                ).let { loginFinished(it) }
                            }
                        }

                        "teal" -> {
                            val verifier = tealVerifier ?: return@collect
                            val code = url.parameters["code"]
                            val error = url.parameters["error"]
                            if (code == null && error == null) return@collect
                            launch {
                                if (code != null) {
                                    loginFinished(Teal.finishBackendLogin(code, verifier))
                                } else {
                                    loginFinished(Result.failure<Unit>(IllegalStateException(tealErrorMessage(error!!))))
                                }
                            }
                        }

                        "pleroma" -> {
                            userAccountTemp ?: return@collect
                            val token = url.parameters["code"] ?: return@collect
                            launch {
                                Pleroma.authAndGetSession(
                                    userAccountTemp.copy(authKey = token),
                                    pleromaCreds!!
                                ).let { loginFinished(it) }

                            }
                        }

                        else -> return@collect
                    }
                    platformClear()
                    loginState.value = WebViewLoginState.Processing
                }
            }
        }
    }

    private fun loginFinished(result: Result<*>) {
        loginState.value =
            if (result.isSuccess)
                WebViewLoginState.Success
            else
                WebViewLoginState.Failed(
                    result.exceptionOrNull()?.redactedMessage ?: "Unknown error"
                )
    }

    private suspend fun tealErrorMessage(error: String) = when (error) {
        "access_denied" -> getString(Res.string.teal_access_denied)
        "scope_not_granted" -> getString(Res.string.teal_scope_not_granted)
        // Show only a short, plain error code from the URL.
        else -> "teal.fm sign in failed (${error.filter { it.isLetterOrDigit() || it == '_' }.take(40)})."
    }

    fun webViewHelp() {
        loginState.value = WebViewLoginState.Unavailable
    }

    fun startProxyRelay(
        upstreamProxy: MainPrefs.ProxyPrefs,
    ): Int {
        tunnel?.close()

        // Need the local tunnel to strip auth
        val t = Socks5ProxyTunnel(
            upstreamHost = upstreamProxy.host,
            upstreamPort = upstreamProxy.port,
            username = upstreamProxy.user,
            password = upstreamProxy.pass,
            scope = viewModelScope,
        )
        val localPort = t.start()
        tunnel = t

        return localPort
    }

    override fun onCleared() {
        tunnel?.close()
        tunnel = null

        // clear cookies
        platformClear()
    }
}

expect fun WebViewVM.platformInit()

expect fun WebViewVM.platformClear()