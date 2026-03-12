"""
Network Reachability Collector

Probes connectivity to each NFS server on critical ports:
    - Port 2049 (NFS over TCP)
    - Port 111  (portmapper / rpcbind, NFSv3 only)
    - Port 20049 (NFS over RDMA, when RDMA mounts detected)

For RDMA-only servers, TCP probes to port 2049 are skipped since the
NFS traffic uses a different transport. A TCP probe to port 20049 is
used as a basic reachability check (the NFS/RDMA service typically
also accepts TCP connections on this port for control traffic).

This catches network partitions, firewall changes, and server
unavailability before they manifest as application I/O errors.
"""

from __future__ import annotations

import socket
import time

from collectors.base import BaseCollector, Finding
from utils.nfs_parsers import parse_proc_mounts


class NetworkCollector(BaseCollector):
    name = "network"

    def collect(self) -> list[Finding]:
        findings: list[Finding] = []
        mounts = parse_proc_mounts()

        connect_timeout = self._section.get("connect_timeout", 3)
        ports = self._section.get("ports", [2049, 111])

        rdma_port = self._section.get("rdma_port", 20049)

        # De-duplicate servers and track NFS versions + transports per server
        servers: dict[str, dict] = {}
        for m in mounts:
            entry = servers.setdefault(m.server, {
                "mount_points": [], "versions": set(), "transports": set(),
            })
            entry["mount_points"].append(m.mount_point)
            entry["versions"].add(m.nfs_version)
            entry["transports"].add(m.transport)

        if not servers:
            findings.append(self._info("No NFS servers to probe (no mounts found)"))
            return findings

        for server, info in servers.items():
            mount_points = info["mount_points"]
            has_v3 = any(v.startswith("3") for v in info["versions"])
            has_rdma = "rdma" in info["transports"]
            has_tcp = any(t in ("tcp", "tcp6") for t in info["transports"])
            rdma_only = has_rdma and not has_tcp

            # Build the port list for this server
            probe_ports: list[int] = []
            for port in ports:
                # Port 111 (portmapper/rpcbind) is only used by NFSv3
                if port == 111 and not has_v3:
                    self.logger.debug(
                        "Skipping portmapper probe for %s (NFSv4-only: %s)",
                        server,
                        ", ".join(sorted(info["versions"])),
                    )
                    continue
                # Port 2049 over TCP is not relevant for RDMA-only servers
                if port == 2049 and rdma_only:
                    self.logger.debug(
                        "Skipping TCP/2049 probe for %s (RDMA-only)",
                        server,
                    )
                    continue
                probe_ports.append(port)

            # Add RDMA port probe when server has RDMA mounts
            if has_rdma and rdma_port not in probe_ports:
                probe_ports.append(rdma_port)

            for port in probe_ports:
                result = self._tcp_probe(server, port, connect_timeout)
                if result["success"]:
                    findings.append(
                        self._info(
                            f"TCP/{port} reachable on {server} ({result['latency_ms']:.1f}ms)",
                            server=server,
                            data={
                                "port": port,
                                "latency_ms": result["latency_ms"],
                                "affected_mounts": mount_points,
                                "nfs_versions": sorted(info["versions"]),
                                "transports": sorted(info["transports"]),
                            },
                        )
                    )
                else:
                    # RDMA port unreachable is a warning, not an error —
                    # the TCP control channel may not be exposed.
                    severity_fn = self._warn if port == rdma_port else self._error
                    findings.append(
                        severity_fn(
                            f"TCP/{port} UNREACHABLE on {server}: {result['error']}",
                            server=server,
                            data={
                                "port": port,
                                "error": result["error"],
                                "timeout": connect_timeout,
                                "affected_mounts": mount_points,
                                "nfs_versions": sorted(info["versions"]),
                                "transports": sorted(info["transports"]),
                            },
                        )
                    )

        return findings

    # ── TCP connect probe ─────────────────────────────────────────────────
    @staticmethod
    def _tcp_probe(host: str, port: int, timeout: int) -> dict:
        """
        Attempt a TCP connect to host:port with the given timeout.

        Returns dict with ``success``, ``latency_ms``, and ``error`` keys.
        """
        result = {"success": False, "latency_ms": 0.0, "error": None}
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        start = time.monotonic()
        try:
            sock.connect((host, port))
            elapsed = (time.monotonic() - start) * 1000
            result["success"] = True
            result["latency_ms"] = round(elapsed, 2)
        except socket.timeout:
            result["error"] = "Connection timed out"
        except ConnectionRefusedError:
            result["error"] = "Connection refused"
        except OSError as exc:
            result["error"] = str(exc)
        finally:
            sock.close()
        return result
