package net.mustela.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.os.Process
import android.os.SystemClock
import android.util.Log
import org.json.JSONObject
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors

/**
 * The VPN service. The Rust library does the tunnelling; this class owns
 * what only Android code can do: the VPN interface (establishTunnel), the
 * old kill switch's blocking interface (blockTraffic), protecting sockets (the
 * inherited protect), the foreground notification and network changes.
 *
 * The library calls establishTunnel, blockTraffic, protect, onStatusChanged and onTunnelDown
 * from its own threads. They must not block on the main thread.
 */
class MustelaVpnService : VpnService() {
    companion object {
        const val ACTION_CONNECT = "net.mustela.vpn.CONNECT"
        const val ACTION_DISCONNECT = "net.mustela.vpn.DISCONNECT"
        /** Starts or stops the old kill switch's block while disconnected. */
        const val ACTION_SETTINGS = "net.mustela.vpn.SETTINGS"
        private const val CHANNEL = "vpn"
        private const val NOTIFICATION = 1
        private const val FAILURE = 2
        private const val TAG = "MustelaVPN"
        private const val NETWORK_SETTLE_MS = 1000L
        /** After no network at all: Wi-Fi often returns a few seconds after
         *  mobile data (airplane mode off), and one reconnect beats two. */
        private const val NETWORK_RETURN_SETTLE_MS = 3000L
        /** The longest extra wait for a network Android is still validating. */
        private const val NETWORK_VALIDATION_WAIT_MS = 5000L
        // Old kill switch's interface: private addresses and the tunnel resolver's
        // address, with every route, so nothing leaves while it is up.
        private const val BLOCK_IPV4 = "10.111.0.1"
        private const val BLOCK_IPV6 = "fd6d:7573:7465:6c61::1"
        private const val TUNNEL_DNS = "198.18.53.53"
        /** How long a socket waits for Android to list a new tunnel's network. */
        private const val TUNNEL_NETWORK_WAIT_MS = 5000L

        /** The service, while it exists in this process. */
        @Volatile private var instance: MustelaVpnService? = null
        val running get() = instance != null
        /** The open screen's refresh, called on the main thread when the connection's state changes. */
        var onChange: (() -> Unit)? = null
        /**
         * Whether Android blocks connections without VPN. Android only tells the app
         * whose interface is up, so without one this is false whatever the setting is.
         */
        val lockdown get() = instance?.isLockdownEnabled ?: false

        fun start(context: Context, action: String) {
            val intent = Intent(context, MustelaVpnService::class.java).setAction(action)
            context.startForegroundService(intent)
        }
    }

    /** Connects and disconnects run here, one at a time, in order. */
    private val worker: ExecutorService = Executors.newSingleThreadExecutor { runnable ->
        Thread(runnable, "mustela-control")
    }
    private val main = Handler(Looper.getMainLooper())
    private val lock = Any()
    /** The old kill switch's interface while it blocks traffic. */
    private var blocking: ParcelFileDescriptor? = null
    /** The current tunnel's first address, and its network once Android lists it. */
    @Volatile private var tunnelAddress: String? = null
    @Volatile private var tunnelNetwork: Network? = null
    private var retries = 0
    /**
     * Retry a connect that fails, rather than report it and stop: a tunnel came up since the
     * user last asked to connect, or Android wants the VPN on (always-on) or blocks traffic without it.
     */
    @Volatile private var persistent = false
    private var retryPending: Runnable? = null
    private var callback: ConnectivityManager.NetworkCallback? = null
    private lateinit var settings: Settings

    override fun onCreate() {
        super.onCreate()
        settings = Settings(this)
        instance = this
        Native.ready(this)
        Native.attach(this)
        createChannel()
        watchNetwork()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        // Every start must call startForeground promptly.
        foreground(getString(R.string.notification_starting))
        when (intent?.action) {
            ACTION_DISCONNECT -> {
                settings.wanted = false
                cancelRetry()
                Native.cancel()
                background { stopTunnel() }
            }
            ACTION_SETTINGS -> background { if (!settings.wanted) stopTunnel() }
            // A restart after the system stopped the service: back to what
            // the user last chose.
            null -> { persistent = true; background { if (settings.wanted) connect() else stopTunnel() } }
            // ACTION_CONNECT, or an always-on start (SERVICE_INTERFACE).
            else -> {
                settings.wanted = true
                persistent = intent.action != ACTION_CONNECT || isLockdownEnabled
                retries = 0
                cancelRetry()
                Native.cancel()
                background { connect() }
            }
        }
        return START_STICKY
    }

    override fun onRevoke() {
        // Another VPN app took over, or the user turned this VPN off in
        // Settings. Android already removed the interface.
        Log.w(TAG, "VPN permission revoked")
        settings.wanted = false
        cancelRetry()
        Native.cancel()
        background {
            Native.disconnect()
            synchronized(lock) { blocking?.close(); blocking = null }
            main.post { stopForeground(STOP_FOREGROUND_REMOVE); stopSelf() }
        }
    }

    override fun onDestroy() {
        instance = null
        callback?.let { getSystemService(ConnectivityManager::class.java).unregisterNetworkCallback(it) }
        networkSettled?.let { main.removeCallbacks(it) }
        cancelRetry()
        Native.cancel()
        background { Native.detach() }
        worker.shutdown()
        synchronized(lock) { blocking?.close(); blocking = null }
        super.onDestroy()
    }

    // Called by the library -------------------------------------------------

    /**
     * Creates the VPN interface described by [json] (see tun.rs Config).
     * Returns its file descriptor, which the caller then owns, or -1.
     */
    @Suppress("unused")
    fun establishTunnel(json: String): Int {
        return try {
            val config = JSONObject(json)
            val builder = Builder()
                .setSession(config.getString("session"))
                .setMtu(config.getInt("mtu"))
                .setBlocking(false)
                .setMetered(false)
                .setUnderlyingNetworks(null)
                .setConfigureIntent(openApp())
            forEach(config, "addresses") { address, prefix -> builder.addAddress(address, prefix) }
            forEach(config, "routes") { address, prefix -> builder.addRoute(address, prefix) }
            val dns = config.getJSONArray("dns")
            for (index in 0 until dns.length()) builder.addDnsServer(dns.getString(index))
            synchronized(lock) {
                // Replaces any earlier interface of this app, including the
                // old kill switch's. Android drops the old routes about 10 ms
                // before it adds the new ones; only its own "Block
                // connections without VPN" holds traffic back meanwhile.
                tunnelNetwork = null
                tunnelAddress = null
                val interfaceFd = builder.establish() ?: return -1
                blocking?.close()
                blocking = null
                tunnelAddress = firstAddress(config)
                interfaceFd.detachFd()
            }
        } catch (error: Exception) {
            Log.e(TAG, "Could not create the VPN interface", error)
            -1
        }
    }

    /** Puts the old kill switch's interface in place: every route, nothing read. */
    @Suppress("unused")
    fun blockTraffic(): Boolean = synchronized(lock) {
        try {
            val interfaceFd = Builder()
                .setSession(getString(R.string.session_blocked))
                .addAddress(BLOCK_IPV4, 32)
                .addAddress(BLOCK_IPV6, 128)
                .addRoute("0.0.0.0", 0)
                .addRoute("::", 0)
                .addDnsServer(TUNNEL_DNS)
                .setBlocking(false)
                .setConfigureIntent(openApp())
                .establish() ?: return@synchronized false
            tunnelNetwork = null
            tunnelAddress = null
            blocking?.close()
            blocking = interfaceFd
            true
        } catch (error: Exception) {
            Log.e(TAG, "Could not block traffic", error)
            false
        }
    }

    /**
     * Binds socket [fd] to the current tunnel's network, so its traffic can
     * only go through the tunnel: if the tunnel is gone or not yet routed,
     * the socket fails instead of using the phone's own connection. Used for
     * the encrypted DNS connections. Called before the socket connects.
     */
    @Suppress("unused")
    fun bindToTunnel(fd: Int): Boolean {
        val network = findTunnelNetwork() ?: run {
            Log.w(TAG, "The tunnel's network is not ready; not using the socket")
            return false
        }
        return try {
            ParcelFileDescriptor.fromFd(fd).use { network.bindSocket(it.fileDescriptor) }
            true
        } catch (error: Exception) {
            // The network went away: look again once, without the cached one.
            if (tunnelNetwork == network) tunnelNetwork = null
            val again = findTunnelNetwork()
            if (again != null && again != network) try {
                ParcelFileDescriptor.fromFd(fd).use { again.bindSocket(it.fileDescriptor) }
                return true
            } catch (_: Exception) {}
            Log.w(TAG, "Could not bind a socket to the tunnel", error)
            false
        }
    }

    /**
     * This app's new VPN network that carries the current tunnel's address,
     * once Android routes through it. Android lists a new interface's network
     * a moment after establish(), and may refuse to bind to it, or bind
     * without routing yet, a moment longer: so wait until a socket bound to
     * it takes the tunnel's address as its own. When one interface
     * replaces another, Android keeps the same network and swaps what is behind it, so
     * a network seen before qualifies too once it routes to the new address.
     */
    private fun findTunnelNetwork(): Network? {
        tunnelNetwork?.let { return it }
        val manager = getSystemService(ConnectivityManager::class.java)
        val deadline = SystemClock.elapsedRealtime() + TUNNEL_NETWORK_WAIT_MS
        while (true) {
            val address = tunnelAddress ?: return null
            val found = ownVpnNetworks(manager).firstOrNull { network ->
                manager.getLinkProperties(network)?.linkAddresses
                        ?.any { it.address.hostAddress == address } == true &&
                    routesThrough(network, address)
            }
            if (found != null) {
                // Keep it only while it is still the current tunnel's.
                if (tunnelAddress == address) tunnelNetwork = found
                return found
            }
            if (SystemClock.elapsedRealtime() >= deadline) return null
            SystemClock.sleep(10)
        }
    }

    private fun ownVpnNetworks(manager: ConnectivityManager = getSystemService(ConnectivityManager::class.java)): Set<Network> {
        @Suppress("DEPRECATION")
        return manager.allNetworks.filterTo(HashSet()) { network ->
            val capabilities = manager.getNetworkCapabilities(network) ?: return@filterTo false
            capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN) && capabilities.ownerUid == Process.myUid()
        }
    }

    /**
     * True when a UDP socket bound to [network] gets [address] as its own on
     * connecting. A UDP connect sends nothing; it only picks the route.
     */
    private fun routesThrough(network: Network, address: String): Boolean = try {
        java.net.DatagramSocket().use { socket ->
            network.bindSocket(socket)
            val target = if (address.contains(':')) "2620:fe::fe" else "9.9.9.9"
            socket.connect(java.net.InetAddress.getByName(target), 53)
            socket.localAddress?.hostAddress == address
        }
    } catch (_: Exception) {
        false
    }

    private fun firstAddress(config: JSONObject): String? {
        val addresses = config.getJSONArray("addresses")
        if (addresses.length() == 0) return null
        // A numeric address, so no lookup: only its canonical spelling.
        return java.net.InetAddress.getByName(addresses.getString(0).substringBefore('/')).hostAddress
    }

    /** The tunnel stopped on its own after it was connected. */
    @Suppress("unused")
    fun onTunnelDown(reason: String) {
        Log.w(TAG, "Tunnel down: $reason")
        main.post {
            if (settings.wanted) scheduleRetry(reason) else background { stopTunnel() }
        }
    }

    /** A connected tunnel started reconnecting, or is connected again. */
    @Suppress("unused")
    fun onStatusChanged() = background { showStatus() }

    // Connecting -------------------------------------------------------------

    /** Queues [task] for the control thread, unless the service is ending. */
    private fun background(task: () -> Unit) {
        try { worker.execute(task) } catch (_: java.util.concurrent.RejectedExecutionException) {}
    }

    /** Runs on [worker]. */
    private fun connect(provider: String = settings.provider, options: String = settings.options()) {
        if (!settings.wanted) return
        settings.sendToLibrary()
        // With the old kill switch on, nothing leaves while the tunnel is set up;
        // setup requests use protected sockets (or Tor).
        if (settings.oldKillSwitch && !blockTraffic()) Log.w(TAG, "Kill switch interface unavailable")
        foreground(getString(R.string.notification_connecting, providerName(provider)))
        val reply = JSONObject(Native.connect(this, provider, options))
        if (reply.optBoolean("ok")) {
            retries = 0
            persistent = true
            showConnected()
            return
        }
        val message = reply.optString("message")
        if (!settings.wanted || message == "Connection cancelled.") return
        // Fallbacks (Riseup over TCP, WARP over MASQUE, another server) are the library's: it already tried them.
        main.post { scheduleRetry(message) }
    }

    /**
     * Tries again later while the user wants the VPN on. With a kill
     * switch on, traffic stays blocked meanwhile.
     */
    private fun scheduleRetry(reason: String) {
        if (!settings.wanted) return
        // As on the desktop without its kill switch.
        if (!settings.oldKillSwitch && !persistent) {
            settings.wanted = false
            notifyFailure(reason)
            background { stopTunnel() }
            return
        }
        cancelRetry()
        val delay = (2_000L shl retries.coerceAtMost(5)).coerceAtMost(60_000L)
        retries++
        foreground(getString(R.string.notification_retrying, reason))
        val retry = Runnable { retryPending = null; background { connect() } }
        retryPending = retry
        // Without any network an attempt only drains the battery: the pending retry runs when one returns (update).
        if (!offline) main.postDelayed(retry, delay)
    }

    private fun cancelRetry() {
        retryPending?.let { main.removeCallbacks(it) }
        retryPending = null
    }

    /**
     * Runs on [worker]. Stops the tunnel. With the old kill switch on, the
     * blocking interface stays (the library puts it in place first); the
     * service then keeps running so it does. Otherwise the service stops.
     */
    private fun stopTunnel() {
        Native.disconnect()
        settings.sendToLibrary()
        if (settings.oldKillSwitch) {
            if (synchronized(lock) { blocking == null } && !blockTraffic()) Log.w(TAG, "Kill switch interface unavailable")
            foreground(getString(R.string.notification_blocked))
            return
        }
        synchronized(lock) { blocking?.close(); blocking = null }
        main.post {
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
            onChange?.invoke()
        }
    }

    // Network changes --------------------------------------------------------

    /**
     * Follows the network the tunnel's own sockets use. This app's default
     * network is its own VPN, so the callback watches non-VPN networks and
     * picks the one Android prefers: validated, Wi-Fi or Ethernet first.
     */
    private fun watchNetwork() {
        val manager = getSystemService(ConnectivityManager::class.java)
        val request = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        val watcher = object : ConnectivityManager.NetworkCallback() {
            override fun onCapabilitiesChanged(network: Network, capabilities: NetworkCapabilities) {
                networks[network] = capabilities
                update()
            }
            override fun onLost(network: Network) {
                networks.remove(network)
                update()
            }
        }
        manager.registerNetworkCallback(request, watcher, main)
        callback = watcher
    }

    private val networks = HashMap<Network, NetworkCapabilities>()
    private var underlying: Network? = null
    private var watching = false

    private fun rank(capabilities: NetworkCapabilities): Int = when {
        !capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) -> 10
        capabilities.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> 0
        capabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> 1
        capabilities.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> 2
        else -> 3
    }

    /** Runs on the main thread, where the callback is delivered. */
    private fun update() {
        val best = networks.entries.minByOrNull { rank(it.value) }?.key
        if (best == underlying) return
        underlying = best
        // The first network seen is the one the service started on.
        if (!watching) { watching = true; return }
        // Networks come and go in bursts (Wi-Fi and mobile data both return
        // after airplane mode), so act once things settle: one reconnect
        // rather than one for each network.
        networkSettled?.let { main.removeCallbacks(it) }
        if (best == null) {
            // No network at all: show Reconnecting now rather than Connected.
            networkSettled = null
            offline = true
            Native.request("network_lost", "", "")
            if (settings.wanted) foreground(getString(R.string.notification_offline))
            return
        }
        if (offline) Native.request("network_found", "", "")
        val returned = android.os.SystemClock.elapsedRealtime()
        val settled = object : Runnable {
            override fun run() {
            // Wi-Fi often joins a few seconds after mobile data and is not
            // validated at first: wait for it (a few seconds at most) rather
            // than reconnect once now and again when it takes over.
            val waiting = offline && networks.values.any { !it.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) }
            if (waiting && android.os.SystemClock.elapsedRealtime() - returned < NETWORK_RETURN_SETTLE_MS + NETWORK_VALIDATION_WAIT_MS) {
                main.postDelayed(this, 500)
                return
            }
            networkSettled = null
            val returning = offline
            offline = false
            // A paused OpenVPN session resumes, MASQUE restarts, gateway
            // rankings are measured again; a pending retry runs now.
            val kept = returning && retryPending == null
            Thread({
                Native.networkChanged()
                if (kept) background { showStatus() }
            }, "mustela-network").start()
            if (retryPending != null) {
                cancelRetry()
                background { connect() }
            }
            }
        }
        networkSettled = settled
        main.postDelayed(settled, if (offline) NETWORK_RETURN_SETTLE_MS else NETWORK_SETTLE_MS)
    }
    private var networkSettled: Runnable? = null
    /** Android had no network at all, and no settled network since. */
    private var offline = false

    // Notification -----------------------------------------------------------

    private fun createChannel() {
        val channel = NotificationChannel(CHANNEL, getString(R.string.channel_name), NotificationManager.IMPORTANCE_LOW)
        channel.setShowBadge(false)
        getSystemService(NotificationManager::class.java).createNotificationChannel(channel)
    }

    private fun openApp(): PendingIntent = PendingIntent.getActivity(this, 0,
        Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
        PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)

    private fun foreground(text: String) {
        val stop = PendingIntent.getService(this, 1,
            Intent(this, MustelaVpnService::class.java).setAction(ACTION_DISCONNECT),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        val notification = Notification.Builder(this, CHANNEL)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle(getString(R.string.app_name))
            .setContentText(text)
            .setStyle(Notification.BigTextStyle().bigText(text))
            .setContentIntent(openApp())
            .setOngoing(true)
            .setCategory(Notification.CATEGORY_SERVICE)
            .addAction(Notification.Action.Builder(null, getString(R.string.disconnect), stop).build())
            .build()
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                startForeground(NOTIFICATION, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED)
            } else {
                startForeground(NOTIFICATION, notification)
            }
        } catch (error: Exception) {
            Log.e(TAG, "Could not show the VPN notification", error)
        }
        main.post { onChange?.invoke() }
    }

    /** A dismissible notice that connecting failed. */
    private fun notifyFailure(reason: String) {
        val notification = Notification.Builder(this, CHANNEL)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle(getString(R.string.notification_failed))
            .setContentText(reason)
            .setStyle(Notification.BigTextStyle().bigText(reason))
            .setContentIntent(openApp())
            .setAutoCancel(true)
            .build()
        getSystemService(NotificationManager::class.java).notify(FAILURE, notification)
    }

    /** Runs on [worker]. Shows whether a tunnel that is up carries traffic or is reconnecting. */
    private fun showStatus() {
        if (!settings.wanted || offline) return
        when (JSONObject(Native.status()).optString("state")) {
            "connected" -> showConnected()
            "reconnecting" -> foreground(getString(R.string.state_reconnecting))
        }
    }

    private fun showConnected() {
        getSystemService(NotificationManager::class.java).cancel(FAILURE)
        val status = JSONObject(Native.status())
        val place = listOf(status.optString("city"), status.optString("country"), status.optString("colo"))
            .filter { it.isNotEmpty() }.joinToString(" · ")
        val name = providerName(status.optString("provider"))
        foreground(if (place.isEmpty()) getString(R.string.notification_connected, name)
            else getString(R.string.notification_connected_at, name, place))
    }

    /** The provider's display name, from the library's provider table. */
    private fun providerName(provider: String): String =
        JSONObject(Native.request("providers", "", "")).getJSONArray("vpn").objects()
            .firstOrNull { it.getString("id") == provider }?.getString("title") ?: provider

    private inline fun forEach(config: JSONObject, key: String, add: (String, Int) -> Unit) {
        val list = config.getJSONArray(key)
        for (index in 0 until list.length()) {
            val (address, prefix) = list.getString(index).split('/', limit = 2)
            add(address, prefix.toInt())
        }
    }
}
