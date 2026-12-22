package net.mustela.vpn

import android.content.Context
import org.json.JSONObject

/**
 * The Rust library (android/native). Every call that returns a String
 * returns a JSON object with "ok". connect, disconnect and the setup
 * requests block on the network: call them off the main thread.
 */
object Native {
    init {
        System.loadLibrary("mustela")
    }

    @Volatile private var ready = false

    /** Points the library at the app's private storage. Safe to call often. */
    @Synchronized
    fun ready(context: Context) {
        if (!ready) {
            val reply = JSONObject(init(context.applicationContext.filesDir.absolutePath))
            check(reply.optBoolean("ok")) { reply.optString("message") }
            ready = true
        }
    }

    @JvmStatic private external fun init(files: String): String
    @JvmStatic external fun request(action: String, first: String, second: String): String
    /** Lets the library protect sockets and create interfaces through [service]. */
    @JvmStatic external fun attach(service: Any)
    @JvmStatic external fun connect(service: Any, provider: String, options: String): String
    @JvmStatic external fun disconnect(): String
    @JvmStatic external fun detach()
    @JvmStatic external fun cancel()
    @JvmStatic external fun networkChanged()
    @JvmStatic external fun status(): String
    @JvmStatic external fun logs(): String
}

/** A JSON array's objects, for the lists the library returns. */
fun org.json.JSONArray.objects(): List<org.json.JSONObject> = (0 until length()).map(::getJSONObject)
