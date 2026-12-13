# connector

One or more per site (an HA pair). Connects outbound only, so sites need no router ports and work behind CGNAT.
Reaches servers on its network that run no agent, resolves resource names inside the site (overlapping subnets are
fine), and terminates protocols when policy needs it: RDP/SSH/VNC/HTTP/database/Kubernetes gateways with credential
injection, command rules, recording, file and clipboard control. Sends Wake-on-LAN.

Features: F1, F5, F7, F8, F22, F23, F26–F33, F42, F61.
