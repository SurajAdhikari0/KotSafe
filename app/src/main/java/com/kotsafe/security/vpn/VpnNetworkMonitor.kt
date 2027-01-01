/*
 * This file is part of KotSafe.
 *
 * KotSafe is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * KotSafe is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with KotSafe.  If not, see <http://www.gnu.org/licenses/>.
 * Copyright 2026 - KotSafe Cyber Security Project
 */

package com.kotsafe.security.vpn

import android.content.Context
import android.content.SharedPreferences
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Build
import androidx.annotation.RequiresApi
import androidx.annotation.VisibleForTesting
import com.kotsafe.security.Log
import com.kotsafe.security.R
import com.kotsafe.security.Utils
import com.kotsafe.security.model.CaptureSettings
import com.kotsafe.security.model.Prefs
import java.net.Inet4Address
import java.net.Inet6Address
import java.util.concurrent.ConcurrentHashMap

/**
 * Clean-room Kotlin network and link properties monitor for KotSafe VPN Service.
 * Tracks underlying physical network connectivity across Wi-Fi/SIM switches and
 * roaming signal dropouts without unregistering on transient loss, manages
 * DNS fallback/carrier updates (IPv4 + IPv6 roaming), and enforces Opportunistic/Strict Private DNS controls.
 */
class VpnNetworkMonitor @JvmOverloads constructor(
    private val context: Context,
    private val prefs: SharedPreferences,
    private val settings: CaptureSettings,
    private val onUnderlyingNetworkChanged: (Array<Network>?) -> Unit,
    private val onDnsServerChanged: (String) -> Unit,
    private val onPrivateDnsBlockStateChanged: (Boolean) -> Unit,
    private val onNetworkRouteReset: () -> Unit = {},
    private val onDnsServerV6Changed: (String?) -> Unit = {},
    private val shouldUseSystemDns: () -> Boolean = { true }
) {
    companion object {
        private const val TAG = "VpnNetworkMonitor"
    }

    private var networkCallback: ConnectivityManager.NetworkCallback? = null
    var underlyingNetwork: Network? = null
        private set

    var monitoredNetwork: Long = 0
        private set

    var privateDnsMode: Utils.PrivateDnsMode? = null
        private set

    var isDnsEncrypted: Boolean = false
        private set

    var isPrivateDnsBlocked: Boolean = false
        private set

    private var strictDnsNoticeShown: Boolean = false
    private var hadNetworkLoss: Boolean = false
    private var lastDnsServer: String = ""
    private var lastDnsServerV6: String? = null
    private val knownPhysicalNetworks = ConcurrentHashMap<Long, Network>()

    @RequiresApi(Build.VERSION_CODES.M)
    fun register(currentDnsServer: String) {
        if (networkCallback != null) return

        lastDnsServer = currentDnsServer
        val fallbackDns = Prefs.getDnsServerV4(prefs)
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return

        if (monitoredNetwork == 0L) {
            hadNetworkLoss = true
        }

        networkCallback = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                super.onAvailable(network)
                Log.d(TAG, "Network onAvailable: $network")
                if (!isPhysicalNetwork(cm, network)) {
                    Log.d(TAG, "Ignoring non-physical / VPN network candidate: $network")
                    return
                }
                knownPhysicalNetworks[network.networkHandle] = network
                val best = selectBestPhysicalNetwork(cm, fallback = network, excludeHandle = -1L)
                if (best != null) {
                    activatePhysicalNetwork(cm, best, fallbackDns)
                }
            }

            override fun onLost(network: Network) {
                Log.d(TAG, "onLost $network (current monitored=$monitoredNetwork)")
                knownPhysicalNetworks.remove(network.networkHandle)

                // Ignore stale onLost events from a previous/background interface (e.g. make-before-break Wi-Fi -> SIM)
                if (network.networkHandle != monitoredNetwork && network != underlyingNetwork) {
                    Log.d(TAG, "Ignoring onLost for non-active network $network")
                    return
                }

                // Check if another physical uplink (e.g. SIM or roaming cellular) is already ready
                val replacement = selectBestPhysicalNetwork(cm, fallback = null, excludeHandle = network.networkHandle)
                if (replacement != null) {
                    Log.i(TAG, "Active network $network lost; seamlessly promoting $replacement")
                    activatePhysicalNetwork(cm, replacement, fallbackDns)
                    return
                }

                // Keep callback registered so SIM / roaming signal recovery rebinds automatically!
                Log.i(TAG, "Main network $network lost (waiting for recovery, fallback DNS $fallbackDns)")
                underlyingNetwork = null
                monitoredNetwork = 0L
                hadNetworkLoss = true
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.LOLLIPOP_MR1) {
                    onUnderlyingNetworkChanged(null)
                }
                if (useSystemDnsForRoute()) {
                    emitDnsIfChanged(fallbackDns)
                    emitDnsV6IfChanged(Prefs.getDnsServerV6(prefs))
                }
                onNetworkRouteReset()
            }

            override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) {
                if (networkCapabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
                    || !networkCapabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) {
                    knownPhysicalNetworks.remove(network.networkHandle)
                    return
                }
                knownPhysicalNetworks[network.networkHandle] = network

                val best = selectBestPhysicalNetwork(cm, fallback = network, excludeHandle = -1L)
                if (best != null && (monitoredNetwork == 0L || best.networkHandle != monitoredNetwork)) {
                    Log.i(TAG, "Physical route updated via capabilities change -> $best")
                    activatePhysicalNetwork(cm, best, fallbackDns)
                } else if (network.networkHandle == monitoredNetwork) {
                    syncDnsAndLinkProperties(cm, network, fallbackDns)
                }
            }

            @RequiresApi(Build.VERSION_CODES.O)
            override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
                Log.d(TAG, "onLinkPropertiesChanged $network")
                if (network.networkHandle == monitoredNetwork) {
                    handleLinkProperties(linkProperties)
                    applyDnsFromLinkProperties(linkProperties, fallbackDns)
                }
            }
        }

        try {
            // Explicitly require NET_CAPABILITY_NOT_VPN so Android 12+ / Samsung ConnectivityService
            // never shadows this callback with our own KotSafe VPN interface (tun0).
            Log.d(TAG, "registerNetworkCallback (INTERNET + NOT_VPN)")
            cm.registerNetworkCallback(
                NetworkRequest.Builder()
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                    .build(),
                networkCallback!!
            )
        } catch (e: SecurityException) {
            // Android 11 bug: https://issuetracker.google.com/issues/175055271?pli=1
            Log.w(TAG, "registerNetworkCallback failed, DNS server detection disabled: $e")
            networkCallback = null
            emitDnsIfChanged(fallbackDns)
        }
    }

    @RequiresApi(Build.VERSION_CODES.M)
    private fun selectBestPhysicalNetwork(cm: ConnectivityManager, fallback: Network?, excludeHandle: Long): Network? {
        val candidates = ArrayList<Network>()
        for ((handle, net) in knownPhysicalNetworks) {
            if (handle != excludeHandle) candidates.add(net)
        }
        val active = try { cm.activeNetwork } catch (_: Exception) { null }
        if (active != null && active.networkHandle != excludeHandle && isPhysicalNetwork(cm, active)
            && candidates.none { it.networkHandle == active.networkHandle }) {
            candidates.add(active)
        }
        @Suppress("DEPRECATION")
        val allNets = try { cm.allNetworks } catch (_: Exception) { emptyArray() }
        for (net in allNets) {
            if (net.networkHandle != excludeHandle && isPhysicalNetwork(cm, net)
                && candidates.none { it.networkHandle == net.networkHandle }) {
                candidates.add(net)
            }
        }
        if (fallback != null && fallback.networkHandle != excludeHandle && isPhysicalNetwork(cm, fallback)
            && candidates.none { it.networkHandle == fallback.networkHandle }) {
            candidates.add(fallback)
        }

        var bestNet: Network? = null
        var bestScore = -1
        for (net in candidates) {
            val caps = try { cm.getNetworkCapabilities(net) } catch (_: Exception) { null }
            if (caps != null && (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
                    || !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                    || !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET))) {
                continue
            }
            val score = scorePhysicalNetwork(caps)
            if (score > bestScore) {
                bestScore = score
                bestNet = net
            }
        }
        return bestNet
    }

    private fun scorePhysicalNetwork(caps: NetworkCapabilities?): Int {
        if (caps == null) return 10
        val validated = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
        val isWifi = caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
        val isEthernet = caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)
        return when {
            validated && isEthernet -> 100
            validated && isWifi -> 90
            validated -> 80
            isEthernet -> 50
            isWifi -> 40
            else -> 30
        }
    }

    @RequiresApi(Build.VERSION_CODES.M)
    private fun activatePhysicalNetwork(cm: ConnectivityManager, network: Network, fallbackDns: String) {
        if (!isPhysicalNetwork(cm, network)) {
            Log.d(TAG, "Ignoring non-physical / VPN network candidate: $network")
            return
        }
        val newHandle = network.networkHandle
        val prevHandle = monitoredNetwork
        val switchedOrRecovered = hadNetworkLoss || (prevHandle != 0L && prevHandle != newHandle)

        underlyingNetwork = network
        monitoredNetwork = newHandle
        hadNetworkLoss = false

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.LOLLIPOP_MR1) {
            onUnderlyingNetworkChanged(arrayOf(network))
        }
        syncDnsAndLinkProperties(cm, network, fallbackDns)

        if (switchedOrRecovered) {
            Log.i(TAG, "Underlying physical route changed ($prevHandle -> $newHandle); resetting stale flows")
            onNetworkRouteReset()
        }
    }

    @RequiresApi(Build.VERSION_CODES.M)
    private fun isPhysicalNetwork(cm: ConnectivityManager, network: Network): Boolean {
        val caps = try { cm.getNetworkCapabilities(network) } catch (_: Exception) { null }
        if (caps != null && (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
                || !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN))) {
            return false
        }
        return true
    }

    @RequiresApi(Build.VERSION_CODES.M)
    private fun syncDnsAndLinkProperties(cm: ConnectivityManager, network: Network, fallbackDns: String) {
        val lp = try { cm.getLinkProperties(network) } catch (_: Exception) { null }
        if (lp != null) {
            handleLinkProperties(lp)
            applyDnsFromLinkProperties(lp, fallbackDns)
        } else if (useSystemDnsForRoute()) {
            val resolved = try { Utils.getDnsServer(cm, network) } catch (_: Exception) { null }
            emitDnsIfChanged(resolved ?: fallbackDns)
            val resolvedV6 = try { Utils.getDnsServerV6(cm, network) } catch (_: Exception) { null }
            emitDnsV6IfChanged(resolvedV6 ?: Prefs.getDnsServerV6(prefs))
        }
    }

    private fun useSystemDnsForRoute(): Boolean =
        shouldUseSystemDns() && (Prefs.useSystemDns(prefs) || settings.root_capture)

    private fun applyDnsFromLinkProperties(lp: LinkProperties, fallbackDns: String) {
        if (!useSystemDnsForRoute()) return
        var v4Dns: String? = null
        var v6Dns: String? = null
        for (addr in lp.dnsServers) {
            if (v4Dns == null && addr is Inet4Address) {
                v4Dns = addr.hostAddress
            } else if (v6Dns == null && addr is Inet6Address) {
                val host = addr.hostAddress
                if (host != null) {
                    val scopeIdx = host.indexOf('%')
                    v6Dns = if (scopeIdx > 0) host.substring(0, scopeIdx) else host
                }
            }
        }
        emitDnsIfChanged(v4Dns ?: fallbackDns)
        emitDnsV6IfChanged(v6Dns ?: Prefs.getDnsServerV6(prefs))
    }

    private fun emitDnsIfChanged(dns: String) {
        if (dns.isNotEmpty() && dns != lastDnsServer) {
            lastDnsServer = dns
            onDnsServerChanged(dns)
        }
    }

    private fun emitDnsV6IfChanged(dnsV6: String?) {
        val normalized = dnsV6?.trim()?.ifEmpty { null }
        if (normalized != lastDnsServerV6) {
            lastDnsServerV6 = normalized
            onDnsServerV6Changed(normalized)
        }
    }

    @VisibleForTesting
    internal fun getNetworkCallbackForTest(): ConnectivityManager.NetworkCallback? = networkCallback

    fun setMonitoredNetworkHandle(handle: Long) {
        monitoredNetwork = handle
    }

    fun handleLinkProperties(linkProperties: LinkProperties?) {
        if (linkProperties == null) return

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            privateDnsMode = Utils.getPrivateDnsMode(linkProperties)
            Log.i(TAG, "Private DNS: $privateDnsMode")

            if (settings.readFromPcap()) {
                isDnsEncrypted = false
                isPrivateDnsBlocked = false
                onPrivateDnsBlockStateChanged(false)
            } else if (!settings.root_capture && settings.auto_block_private_dns) {
                isDnsEncrypted = privateDnsMode == Utils.PrivateDnsMode.STRICT
                val opportunisticMode = privateDnsMode == Utils.PrivateDnsMode.OPPORTUNISTIC

                if (isPrivateDnsBlocked != opportunisticMode) {
                    isPrivateDnsBlocked = opportunisticMode
                    onPrivateDnsBlockStateChanged(isPrivateDnsBlocked)
                }
            } else {
                isDnsEncrypted = privateDnsMode != Utils.PrivateDnsMode.DISABLED
                isPrivateDnsBlocked = false
                onPrivateDnsBlockStateChanged(false)
            }

            if (isDnsEncrypted && !strictDnsNoticeShown) {
                strictDnsNoticeShown = true
                Utils.showToastLong(context, R.string.private_dns_message_notice)
            }
        }
    }

    fun unregister() {
        knownPhysicalNetworks.clear()
        networkCallback?.let { cb ->
            val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            try {
                Log.d(TAG, "unregisterNetworkCallback")
                cm?.unregisterNetworkCallback(cb)
            } catch (e: IllegalArgumentException) {
                Log.w(TAG, "unregisterNetworkCallback failed: $e")
            }
            networkCallback = null
        }
    }
}
