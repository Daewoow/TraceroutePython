import socket


WHOIS_SERVER = "whois.iana.org"


class Utils:
    @staticmethod
    def whois_lookup(ip_address):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(5)
                s.connect((WHOIS_SERVER, 43))
                s.sendall(f"{ip_address}\r\n".encode())
                response = b""
                while True:
                    data = s.recv(4096)
                    if not data:
                        break
                    response += data

            response_text = response.decode(errors="ignore")
            next_server = None
            for line in response_text.splitlines():
                if line.lower().startswith("refer:"):
                    next_server = line.split(":")[1].strip()
                    break

            if not next_server:
                return "WHOIS сервер не был найден"

            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(5)
                s.connect((next_server, 43))
                s.sendall(f"{ip_address}\r\n".encode())
                response = b""
                while True:
                    data = s.recv(4096)
                    if not data:
                        break
                    response += data

            response_text = response.decode(errors="ignore")
            asn = None
            organization = None
            for line in response_text.splitlines():
                if ":" in line:
                    key, value = line.split(":", 1)
                    key = key.lower().strip()
                    value = value.strip()
                    if "origin" in key or "as" in key:
                        asn = value
                    if "orgname" in key or "organisation" in key or "descr" in key:
                        organization = value

            asn_info = f"ASN: {asn}" if asn else "ASN: не найдено"
            org_info = f"Организация: {organization}" if organization else "Organization: не найдена"

            return f"{asn_info}, {org_info}"

        except Exception as e:
            return f"Ошибка с WHOIS: {e}"
