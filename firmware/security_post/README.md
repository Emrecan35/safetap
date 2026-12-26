# Security post

**Current prototype:** the security post is the guard's phone. The gate NodeMCU (`firmware/gate_controller/safetap_gate`) runs its own Wi-Fi network and serves the alert page at `http://192.168.4.1/`; see the gate controller README.

**Optional later step:** a second ESP8266 at the security desk with the active buzzer and a red LED (buzzer D5/GPIO14, LED D6/GPIO12). It would join the gate's Wi-Fi network and poll `/api` on the gate, so it sounds even when no phone is watching.
