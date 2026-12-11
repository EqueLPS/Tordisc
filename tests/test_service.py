from __future__ import annotations

import http.client
import json
import socket
import threading
import time
import unittest

from torsite.config import Settings
from torsite.rules import RuleBook
from torsite.service import ProxyService


class ServiceTests(unittest.TestCase):
    def test_start_stop_and_live_pac(self) -> None:
        rules = RuleBook(["example.com"])
        service = ProxyService(rules)
        settings = Settings(sites=["example.com"], proxy_port=0, pac_port=0)
        try:
            service.start(settings)
            self.assertTrue(service.running)
            self.assertGreater(service.proxy_port, 0)
            self.assertGreater(service.pac_port, 0)

            connection = http.client.HTTPConnection(
                "127.0.0.1", service.pac_port, timeout=5
            )
            connection.request("GET", "/proxy.pac")
            response = connection.getresponse()
            body = response.read().decode("utf-8")
            connection.close()
            self.assertEqual(response.status, 200)
            self.assertIn("isPlainHostName", body)
            self.assertIn(f"PROXY 127.0.0.1:{service.proxy_port}", body)

            connection = http.client.HTTPConnection(
                "127.0.0.1", service.pac_port, timeout=5
            )
            connection.request("GET", "/status")
            response = connection.getresponse()
            status = json.loads(response.read().decode("utf-8"))
            connection.close()
            self.assertEqual(status["mode"], "all")
            self.assertEqual(status["sites"], 1)

            rules.set_sites(["example.org", "example.net"])
            connection = http.client.HTTPConnection(
                "127.0.0.1", service.pac_port, timeout=5
            )
            connection.request("GET", "/status")
            response = connection.getresponse()
            status = json.loads(response.read().decode("utf-8"))
            connection.close()
            self.assertEqual(status["sites"], 2)
        finally:
            service.stop()
        self.assertFalse(service.running)

    def test_on_connection_callback_for_direct_route(self) -> None:
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.bind(("127.0.0.1", 0))
        listener.listen(8)
        listener.settimeout(0.2)
        target_port = listener.getsockname()[1]
        stop = threading.Event()

        def serve() -> None:
            while not stop.is_set():
                try:
                    connection, _ = listener.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                with connection:
                    try:
                        connection.settimeout(0.5)
                        connection.recv(4096)
                    except OSError:
                        pass

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()

        events: list[tuple[str, int, str, float]] = []
        failures: list[tuple[str, int, str, str, float]] = []
        service = ProxyService(
            RuleBook([]),
            on_connection=lambda host, port, route, latency: events.append(
                (host, port, route, latency)
            ),
            on_failure=lambda host, port, route, reason, elapsed: failures.append(
                (host, port, route, reason, elapsed)
            ),
        )
        settings = Settings(sites=[], proxy_port=0, pac_port=0)
        try:
            service.start(settings)
            client = socket.create_connection(
                ("127.0.0.1", service.proxy_port), timeout=5
            )
            client.sendall(
                f"CONNECT 127.0.0.1:{target_port} HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{target_port}\r\n\r\n".encode()
            )
            response = b""
            while b"\r\n\r\n" not in response:
                chunk = client.recv(4096)
                if not chunk:
                    break
                response += chunk
            client.close()
            self.assertIn(b"200", response)

            deadline = time.monotonic() + 2.0
            while not events and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertEqual(
                [(host, port, route) for host, port, route, _ in events],
                [("127.0.0.1", target_port, "direct")],
            )

            probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            probe.bind(("127.0.0.1", 0))
            closed_port = probe.getsockname()[1]
            probe.close()
            client = socket.create_connection(
                ("127.0.0.1", service.proxy_port), timeout=5
            )
            client.sendall(
                f"CONNECT 127.0.0.1:{closed_port} HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{closed_port}\r\n\r\n".encode()
            )
            response = b""
            while b"\r\n\r\n" not in response:
                chunk = client.recv(4096)
                if not chunk:
                    break
                response += chunk
            client.close()
            self.assertIn(b"502", response)

            deadline = time.monotonic() + 2.0
            while not failures and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertEqual(len(failures), 1)
            host, port, route, reason, elapsed = failures[0]
            self.assertEqual((host, port, route), ("127.0.0.1", closed_port, "direct"))
            self.assertIn("отклонено", reason)
            self.assertGreaterEqual(elapsed, 0.0)
        finally:
            service.stop()
            stop.set()
            listener.close()
            thread.join(1.0)


if __name__ == "__main__":
    unittest.main()
