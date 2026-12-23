import hashlib
import hmac
import json
import logging
from pathlib import Path
from typing import Collection

from httpx_retries import Retry

from ..utils import create_retrying_client, safe_json
from .constants import TOTP_DIGITS, TOTP_PERIOD, TOTP_SECRETS_URL
from .exceptions import VotifyRequestException

logger = logging.getLogger(__name__)

TOTP_REQUEST_TIMEOUT = 10
TOTP_RETRY = Retry(
    total=2,
    backoff_factor=1,
    status_forcelist=[429, 500, 502, 503, 504],
)
TOTP_SECRETS_CACHE_PATH = Path.home() / ".votify" / "totp_secrets.json"


class Totp:
    def __init__(
        self,
        version: str,
        secret: bytes,
    ) -> None:
        self.version = version
        self.secret = secret

    @classmethod
    async def initialize(cls) -> "Totp":
        error_status_code = 0
        error_text = ""

        try:
            async with create_retrying_client(
                TOTP_RETRY,
                timeout=TOTP_REQUEST_TIMEOUT,
            ) as client:
                response = await client.get(TOTP_SECRETS_URL)
            secrets = safe_json(response)
            if response.status_code == 200 and secrets:
                logger.debug(f"Received TOTP secrets: {secrets}")
                cls._write_cached_secrets(secrets)
                return cls._from_secrets(secrets)
            error_status_code = response.status_code
            error_text = response.text
        except Exception as e:
            error_text = str(e)

        cached_secrets = cls._read_cached_secrets()
        if cached_secrets:
            logger.warning(
                f"Using cached TOTP secrets from {TOTP_SECRETS_CACHE_PATH}"
            )
            return cls._from_secrets(cached_secrets)

        raise VotifyRequestException(
            name="TOTP secrets",
            response_status_code=error_status_code,
            response_text=error_text,
        )

    @classmethod
    def _from_secrets(cls, secrets: dict) -> "Totp":
        version = max(secrets.keys(), key=int)
        return cls(
            version=version,
            secret=cls.derive(secrets[version]),
        )

    @staticmethod
    def _write_cached_secrets(secrets: dict) -> None:
        try:
            TOTP_SECRETS_CACHE_PATH.parent.mkdir(parents=True, exist_ok=True)
            TOTP_SECRETS_CACHE_PATH.write_text(
                json.dumps(secrets),
                encoding="utf-8",
            )
        except OSError as e:
            logger.debug(f"Could not cache TOTP secrets: {e}")

    @staticmethod
    def _read_cached_secrets() -> dict | None:
        try:
            secrets = json.loads(
                TOTP_SECRETS_CACHE_PATH.read_text(encoding="utf-8")
            )
        except (OSError, ValueError):
            return None

        if isinstance(secrets, dict) and secrets:
            return secrets
        return None

    @staticmethod
    def derive(ciphertext: Collection[int]) -> bytes:
        return "".join(
            str(byte ^ ((i % 33) + 9)) for i, byte in enumerate(ciphertext)
        ).encode("ascii")

    def generate(self, timestamp: int) -> str:
        counter = int(timestamp) // 1000 // TOTP_PERIOD
        counter_bytes = counter.to_bytes(8, "big")

        h = hmac.new(self.secret, counter_bytes, hashlib.sha1)
        hmac_result = h.digest()

        offset = hmac_result[-1] & 0x0F
        binary = (
            (hmac_result[offset] & 0x7F) << 24
            | (hmac_result[offset + 1] & 0xFF) << 16
            | (hmac_result[offset + 2] & 0xFF) << 8
            | (hmac_result[offset + 3] & 0xFF)
        )
        result = str(binary % (10**TOTP_DIGITS)).zfill(TOTP_DIGITS)

        logger.debug(f"Generated TOTP code: {result}")

        return result
