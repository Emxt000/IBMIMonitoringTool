import asyncio
import re
import ssl
import asyncssh


async def check_port_async(host, port, timeout=1.5):
    """Async non-blocking TCP port checker to see if a service is listening."""
    try:
        _, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), timeout=timeout
        )
        writer.close()
        await writer.wait_closed()
        return "UP"
    except Exception:
        return "DOWN"


class SecureIBMiConnector:
    """Manages multi-protocol (SSH, Telnet TLS, and Plain Telnet) execution for IBM i LPARs."""

    def __init__(self, host, user, pwd):
        self.host = host
        self.user = user
        self.pwd = pwd

    async def fetch_metrics(self, mode):
        """Dispatches performance metric retrieval based on the UI dropdown mode."""
        if mode == "Force SSH (Port 22)":
            return await self._fetch_via_ssh()
        elif mode == "Force Telnet TLS (Port 992)":
            return await self._fetch_via_telnet_tls()
        elif mode == "Force Telnet Cleartext (Port 23)":
            return await self._fetch_via_telnet_cleartext()
        else:
            # Auto-fallback strategy: SSH (22) -> Telnet TLS (992) -> Plain Telnet (23)
            res, err = await self._fetch_via_ssh()
            if not err:
                return res, None

            res, err = await self._fetch_via_telnet_tls()
            if not err:
                return res, None

            return await self._fetch_via_telnet_cleartext()

    async def _fetch_via_ssh(self):
        """Attempts to gather CPU and ASP usage over SSH (Port 22)."""
        try:
            async with asyncssh.connect(
                self.host,
                username=self.user,
                password=self.pwd,
                known_hosts=None,
                connect_timeout=3,
            ) as conn:
                result = await conn.run("system 'WRKSYSSTS'", check=True)
                output = result.stdout

                cpu_m = re.search(r"% CPU used . . . . . . . :\s+([0-9.]+)", output)
                asp_m = re.search(r"% system ASP used  . . :\s+([0-9.]+)", output)

                if cpu_m and asp_m:
                    return (cpu_m.group(1), asp_m.group(1)), None
                return None, "PARSE_ERR"
        except asyncssh.PermissionDenied:
            return None, "AUTH_ERR"
        except Exception as e:
            return None, f"SSH_ERR: {e}"

    async def _fetch_via_telnet_tls(self):
        """Attempts to gather CPU and ASP usage over Secure Telnet/TLS (Port 992)."""
        try:
            ssl_ctx = ssl.create_default_context()
            ssl_ctx.check_hostname = False
            ssl_ctx.verify_mode = ssl.CERT_NONE

            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(self.host, 992, ssl=ssl_ctx),
                timeout=3.0,
            )

            await asyncio.sleep(0.5)

            # 1. Credentials
            writer.write(f"{self.user}\t{self.pwd}\r\n".encode("latin1", errors="ignore"))
            await writer.drain()
            await asyncio.sleep(0.8)

            # 2. Command execution for terminal session
            writer.write(b"WRKSYSSTS\r\n")
            await writer.drain()

            buffer = ""
            start_time = asyncio.get_event_loop().time()

            while (asyncio.get_event_loop().time() - start_time) < 3.0:
                try:
                    data = await asyncio.wait_for(reader.read(4096), timeout=0.4)
                    if not data:
                        break
                    buffer += data.decode("latin1", errors="ignore")

                    auth_failed_kw = [
                        "CPF1394",
                        "CPF1107",
                        "CPF1109",
                        "cannot sign on",
                        "not correct",
                    ]
                    if any(kw in buffer.lower() for kw in auth_failed_kw):
                        writer.close()
                        await writer.wait_closed()
                        return None, "AUTH_ERR"

                    cpu_m = re.search(r"% CPU used . . . . . . . :\s+([0-9.]+)", buffer)
                    asp_m = re.search(r"% system ASP used  . . :\s+([0-9.]+)", buffer)

                    if cpu_m and asp_m:
                        writer.close()
                        await writer.wait_closed()
                        return (cpu_m.group(1), asp_m.group(1)), None
                except asyncio.TimeoutError:
                    continue

            writer.close()
            await writer.wait_closed()
            return None, "CONN ERR"

        except Exception as e:
            return None, f"TLS_ERR: {e}"

    async def _fetch_via_telnet_cleartext(self):
        """Attempts to gather CPU and ASP usage over Standard Cleartext Telnet (Port 23)."""
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(self.host, 23),
                timeout=3.0,
            )

            await asyncio.sleep(0.5)

            # 1. Send Login Credentials
            writer.write(f"{self.user}\t{self.pwd}\r\n".encode("latin1", errors="ignore"))
            await writer.drain()
            await asyncio.sleep(0.8)

            # 2. Send WRKSYSSTS command to terminal session
            writer.write(b"\r\n\r\nWRKSYSSTS\r\n")
            await writer.drain()

            buffer = ""
            start_time = asyncio.get_event_loop().time()

            while (asyncio.get_event_loop().time() - start_time) < 3.0:
                try:
                    data = await asyncio.wait_for(reader.read(4096), timeout=0.4)
                    if not data:
                        break
                    buffer += data.decode("latin1", errors="ignore")

                    # Check for Auth Rejection
                    auth_failed_kw = [
                        "CPF1394",
                        "CPF1107",
                        "CPF1109",
                        "cannot sign on",
                        "not correct",
                    ]
                    if any(kw in buffer.lower() for kw in auth_failed_kw):
                        writer.close()
                        await writer.wait_closed()
                        return None, "AUTH_ERR"

                    # Parse CPU and ASP
                    cpu_m = re.search(r"% CPU used . . . . . . . :\s+([0-9.]+)", buffer)
                    asp_m = re.search(r"% system ASP used  . . :\s+([0-9.]+)", buffer)

                    if cpu_m and asp_m:
                        writer.close()
                        await writer.wait_closed()
                        return (cpu_m.group(1), asp_m.group(1)), None

                except asyncio.TimeoutError:
                    continue

            writer.close()
            await writer.wait_closed()
            return None, "CONN ERR"

        except Exception as e:
            return None, f"TELNET_ERR: {e}"