# relay

Fallback data path when two peers can't connect directly. As built, the relay (`keyway-server relay`) splices KWP/1
ciphertext over TCP; it never sees plaintext. UDP, WebSocket, HTTP/2 and QUIC transports are design goals, not built. Self-hostable anywhere; in "your routing" mode an organization
runs only its own relays on its own domain and hosted relays refuse its sessions.

Features: F3, F4, F6, F9 (publishing), F11.
