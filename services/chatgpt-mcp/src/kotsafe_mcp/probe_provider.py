"""A fixed provider API: never expose the account API token to a tool or device."""
import json
import httpx
from .contracts import Denied


class ProbeProvider:
    def __init__(self, config, transport=None):
        self.config = config
        self.transport = transport

    @property
    def configured(self):
        return bool(self.config.cloudflare_account_id and self.config.cloudflare_api_token)

    async def issue(self, device_id, exit_ip):
        if not self.configured: raise Denied("Measurement provider is not configured")
        url = "https://api.cloudflare.com/client/v4/accounts/" + self.config.cloudflare_account_id + "/networkquality/token"
        async with httpx.AsyncClient(timeout=5, follow_redirects=False, trust_env=False, transport=self.transport) as client:
            try:
                async with client.stream("POST", url,
                    headers={"Authorization": "Bearer " + self.config.cloudflare_api_token, "Accept-Encoding": "identity"},
                    json={"bytes": 131072, "eyeball_id": device_id, "source_ips": [exit_ip]}) as response:
                    if response.status_code != 200: raise Denied("Measurement provider declined the request")
                    body = bytearray()
                    async for chunk in response.aiter_bytes(chunk_size=4096):
                        body.extend(chunk)
                        if len(body) > 16384: raise Denied("Measurement provider response is too large")
                data = json.loads(body)
                token = data.get("result", {}).get("token")
                if (data.get("success") is not True or not isinstance(token, str)
                        or not 1 <= len(token) <= 8192 or any(c in token for c in "\r\n")):
                    raise Denied("Invalid measurement provider response")
                return {"measurement_token": token, "budget_bytes": 131072, "expires_in": 600}
            except (httpx.HTTPError, ValueError, TypeError, AttributeError, RecursionError):
                raise Denied("Measurement provider unavailable") from None
