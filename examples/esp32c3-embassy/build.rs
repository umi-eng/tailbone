fn main() {
    println!("cargo:rerun-if-env-changed=WIFI_SSID");
    println!("cargo:rerun-if-env-changed=WIFI_PASSWORD");
    println!("cargo:rerun-if-env-changed=CONTROL_URL");
    println!("cargo:rerun-if-env-changed=PREAUTH_KEY");
    println!("cargo:rerun-if-env-changed=HOSTNAME");
    println!("cargo:rerun-if-env-changed=FORCE_DERP");
}
