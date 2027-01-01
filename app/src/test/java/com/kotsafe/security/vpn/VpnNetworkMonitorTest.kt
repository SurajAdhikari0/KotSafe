package com.kotsafe.security.vpn

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.os.Build
import androidx.preference.PreferenceManager
import androidx.test.core.app.ApplicationProvider
import com.kotsafe.security.TestKotSafe
import com.kotsafe.security.model.CaptureSettings
import com.kotsafe.security.model.Prefs
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows
import org.robolectric.annotation.Config
import org.robolectric.shadows.ShadowNetwork
import org.robolectric.shadows.ShadowNetworkCapabilities

@RunWith(RobolectricTestRunner::class)
@Config(application = TestKotSafe::class, sdk = [Build.VERSION_CODES.TIRAMISU])
class VpnNetworkMonitorTest {

    private lateinit var context: Context

    @Before
    fun setUp() {
        context = ApplicationProvider.getApplicationContext()
        PreferenceManager.getDefaultSharedPreferences(context).edit().clear().commit()
    }

    private fun configurePhysicalNetwork(
        cm: ConnectivityManager,
        netId: Int,
        transport: Int = NetworkCapabilities.TRANSPORT_CELLULAR
    ): Network {
        val network = ShadowNetwork.newInstance(netId)
        val caps = ShadowNetworkCapabilities.newInstance()
        val shadowCaps = Shadows.shadowOf(caps)
        shadowCaps.addTransportType(transport)
        shadowCaps.addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
        shadowCaps.addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
        shadowCaps.addCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
        val shadowCm = Shadows.shadowOf(cm)
        shadowCm.setNetworkCapabilities(network, caps)
        return network
    }

    @Test
    fun makeBeforeBreakWifiToSim_preservesCallbackAndIgnoresStaleWifiLoss() {
        val prefs = PreferenceManager.getDefaultSharedPreferences(context)
        prefs.edit().putBoolean(Prefs.PREF_USE_SYSTEM_DNS, true).commit()
        val settings = CaptureSettings(context, prefs)
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager

        val wifi = configurePhysicalNetwork(cm, 101, NetworkCapabilities.TRANSPORT_WIFI)
        val sim = configurePhysicalNetwork(cm, 202, NetworkCapabilities.TRANSPORT_CELLULAR)
        Shadows.shadowOf(cm).setDefaultNetworkActive(true)

        val underlyingUpdates = mutableListOf<Array<Network>?>()
        var resetCount = 0

        val monitor = VpnNetworkMonitor(
            context,
            prefs,
            settings,
            onUnderlyingNetworkChanged = { nets -> underlyingUpdates.add(nets) },
            onDnsServerChanged = { _ -> },
            onPrivateDnsBlockStateChanged = { _ -> },
            onNetworkRouteReset = { resetCount++ }
        )

        monitor.setMonitoredNetworkHandle(wifi.networkHandle)
        monitor.register("1.1.1.1")

        val cb = monitor.getNetworkCallbackForTest()
        assertNotNull("NetworkCallback must be registered", cb)

        // Start on Wi-Fi, then SIM joins in background ("Mobile data always active"):
        // validated Wi-Fi must stay primary until Wi-Fi actually drops.
        cb!!.onAvailable(wifi)
        cb.onAvailable(sim)
        assertEquals(wifi.networkHandle, monitor.monitoredNetwork)

        // Now Wi-Fi drops -> SIM must immediately take over!
        cb.onLost(wifi)
        assertNotNull("Callback must NOT unregister on network loss", monitor.getNetworkCallbackForTest())
        assertEquals(sim.networkHandle, monitor.monitoredNetwork)
        assertEquals(sim, monitor.underlyingNetwork)
        assertTrue(resetCount >= 1)

        // Duplicate/late stale onLost for Wi-Fi must not wipe out active SIM
        val updatesBeforeStaleLoss = underlyingUpdates.size
        cb.onLost(wifi)
        assertEquals(sim.networkHandle, monitor.monitoredNetwork)
        assertEquals(sim, monitor.underlyingNetwork)
        assertEquals(updatesBeforeStaleLoss, underlyingUpdates.size)
    }

    @Test
    fun totalSignalLossFollowedByRoamingRecovery_recoversWithoutRestartingVpn() {
        val prefs = PreferenceManager.getDefaultSharedPreferences(context)
        prefs.edit().putBoolean(Prefs.PREF_USE_SYSTEM_DNS, true).commit()
        val settings = CaptureSettings(context, prefs)
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager

        val simBeforeLoss = configurePhysicalNetwork(cm, 303)
        val roamingSimAfter = configurePhysicalNetwork(cm, 404)

        val underlyingUpdates = mutableListOf<Array<Network>?>()
        var resetCount = 0

        val monitor = VpnNetworkMonitor(
            context,
            prefs,
            settings,
            onUnderlyingNetworkChanged = { nets -> underlyingUpdates.add(nets) },
            onDnsServerChanged = { _ -> },
            onPrivateDnsBlockStateChanged = { _ -> },
            onNetworkRouteReset = { resetCount++ }
        )

        monitor.setMonitoredNetworkHandle(0L)
        monitor.register("1.1.1.1")
        val cb = monitor.getNetworkCallbackForTest()!!

        // Initial SIM online
        cb.onAvailable(simBeforeLoss)
        assertEquals(simBeforeLoss.networkHandle, monitor.monitoredNetwork)

        // Enter dead roaming zone (no replacement active network)
        Shadows.shadowOf(cm).clearAllNetworks()
        Shadows.shadowOf(cm).setActiveNetworkInfo(null)
        cb.onLost(simBeforeLoss)

        assertNotNull("Monitor must stay alive during total signal loss", monitor.getNetworkCallbackForTest())
        assertEquals(0L, monitor.monitoredNetwork)
        assertNull(monitor.underlyingNetwork)
        assertNull("Underlying networks should clear on full loss", underlyingUpdates.last())
        val resetsAfterLoss = resetCount

        // Carrier roaming data signal attaches later
        val roamingSimRecovered = configurePhysicalNetwork(cm, 404)
        cb.onAvailable(roamingSimRecovered)

        assertEquals(roamingSimRecovered.networkHandle, monitor.monitoredNetwork)
        assertEquals(roamingSimRecovered, monitor.underlyingNetwork)
        assertNotNull(underlyingUpdates.last())
        assertEquals(roamingSimRecovered, underlyingUpdates.last()!![0])
        assertTrue("Recovery must trigger socket/tunnel reset", resetCount > resetsAfterLoss)
    }

    @Test
    fun vpnNetworkCandidateIsIgnored_andCustomDnsStillMonitorsRouteSwitches() {
        val prefs = PreferenceManager.getDefaultSharedPreferences(context)
        prefs.edit().putBoolean(Prefs.PREF_USE_SYSTEM_DNS, false).commit()
        val settings = CaptureSettings(context, prefs)
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager

        val physicalSim = configurePhysicalNetwork(cm, 505)
        val ownVpn = ShadowNetwork.newInstance(999)
        val vpnCaps = ShadowNetworkCapabilities.newInstance()
        Shadows.shadowOf(vpnCaps).addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
        Shadows.shadowOf(vpnCaps).addTransportType(NetworkCapabilities.TRANSPORT_VPN)
        Shadows.shadowOf(cm).setNetworkCapabilities(ownVpn, vpnCaps)

        var dnsChanged = 0
        var resetCount = 0

        val monitor = VpnNetworkMonitor(
            context,
            prefs,
            settings,
            onUnderlyingNetworkChanged = { _ -> },
            onDnsServerChanged = { dnsChanged++ },
            onPrivateDnsBlockStateChanged = { _ -> },
            onNetworkRouteReset = { resetCount++ }
        )

        monitor.register("9.9.9.9")
        val cb = monitor.getNetworkCallbackForTest()
        assertNotNull("Custom DNS mode must still register VpnNetworkMonitor", cb)

        // Own VPN network event must be ignored
        cb!!.onAvailable(ownVpn)
        assertEquals(0L, monitor.monitoredNetwork)

        // Real physical SIM switch must be adopted & reset stale sockets without overriding custom DNS
        cb.onAvailable(physicalSim)
        assertEquals(physicalSim.networkHandle, monitor.monitoredNetwork)
        assertTrue(resetCount >= 1)
        assertEquals(0, dnsChanged)
    }

    @Test
    fun exitRoutingMode_neverEmitsSystemIspDnsOnNetworkCallbacks() {
        val prefs = PreferenceManager.getDefaultSharedPreferences(context)
        prefs.edit().putBoolean(Prefs.PREF_USE_SYSTEM_DNS, true).commit()
        val settings = CaptureSettings(context, prefs)
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager

        val physicalSim = configurePhysicalNetwork(cm, 606)
        val lp = android.net.LinkProperties()
        lp.setDnsServers(
            listOf(
                java.net.InetAddress.getByName("202.166.198.1"), // sample public ISP DNS
                java.net.InetAddress.getByName("2400:1a00::1")
            )
        )
        Shadows.shadowOf(cm).setLinkProperties(physicalSim, lp)

        val dnsV4Updates = mutableListOf<String>()
        val dnsV6Updates = mutableListOf<String?>()
        var resetCount = 0

        val monitor = VpnNetworkMonitor(
            context,
            prefs,
            settings,
            onUnderlyingNetworkChanged = { _ -> },
            onDnsServerChanged = { dnsV4Updates.add(it) },
            onPrivateDnsBlockStateChanged = { _ -> },
            onNetworkRouteReset = { resetCount++ },
            onDnsServerV6Changed = { dnsV6Updates.add(it) },
            shouldUseSystemDns = { false }
        )

        monitor.register("1.1.1.1")
        val cb = monitor.getNetworkCallbackForTest()!!
        cb.onAvailable(physicalSim)
        cb.onLinkPropertiesChanged(physicalSim, lp)
        Shadows.shadowOf(cm).clearAllNetworks()
        cb.onLost(physicalSim)

        assertTrue("Exit routing must ignore system IPv4 ISP DNS", dnsV4Updates.isEmpty())
        assertTrue("Exit routing must ignore system IPv6 ISP DNS", dnsV6Updates.isEmpty())
        assertTrue("Exit routing must still monitor route resets", resetCount >= 1)
    }
}
