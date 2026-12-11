"""TorSite — per-site Tor routing for Windows.

The app runs a local HTTP proxy and a PAC server.  Only the domains listed by
the user are sent through the Tor SOCKS5 port opened by AntiTor.exe; all other
traffic goes directly.
"""

__version__ = "1.3.0"
