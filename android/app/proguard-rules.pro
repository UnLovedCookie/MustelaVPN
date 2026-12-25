# The Rust library registers natives on Native and calls these service
# methods by name through JNI (android/native/src/bridge.rs).
-keep class net.mustela.vpn.Native { *; }
-keepclassmembers class net.mustela.vpn.MustelaVpnService {
    public int establishTunnel(java.lang.String);
    public boolean blockTraffic();
    public boolean bindToTunnel(int);
    public void onTunnelDown(java.lang.String);
    public void onStatusChanged();
}
