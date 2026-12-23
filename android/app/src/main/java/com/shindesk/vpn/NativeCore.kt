package com.shindesk.vpn

object NativeCore {
    init {
        System.loadLibrary("shindesk_android")
    }

    interface Callback {
        fun onRequestStartVpn(paramsJson: String)
        fun onRequestStopVpn()
        fun onThemeChanged(dark: Boolean)
    }

    external fun nativeStartServer(
        filesDir: String,
        cacheDir: String,
        nativeLibDir: String,
        callback: Callback
    ): Int

    external fun nativeUpdateTraffic(rxTotal: Long, txTotal: Long)

    external fun nativeOnVpnRevoked()

    external fun nativeShutdown()
}
