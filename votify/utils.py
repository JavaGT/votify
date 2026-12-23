import ipaddress
import string
from json import JSONDecodeError
from typing import Any
from urllib.request import getproxies

import httpx
from httpx_retries import Retry, RetryTransport


def raise_for_status(response: httpx.Response):
    try:
        response.raise_for_status()
    except httpx.HTTPError as e:
        raise Exception(
            f"Request failed with status code {response.status_code}: {response.text}"
        )


def safe_json(response: httpx.Response) -> dict | None:
    try:
        return response.json()
    except JSONDecodeError:
        return None


def _get_environment_proxy_mounts() -> dict[str, str | None]:
    proxy_info = getproxies()
    mounts: dict[str, str | None] = {}

    for scheme in ("http", "https", "all"):
        proxy = proxy_info.get(scheme)
        if proxy:
            mounts[f"{scheme}://"] = proxy if "://" in proxy else f"http://{proxy}"

    for host in (host.strip() for host in proxy_info.get("no", "").split(",")):
        if not host:
            continue
        if host == "*":
            return {}
        if "://" in host:
            mounts[host] = None
            continue

        try:
            parsed = ipaddress.ip_address(host)
        except ValueError:
            if host.lower() == "localhost":
                mounts[f"all://{host}"] = None
            else:
                mounts[f"all://*{host}"] = None
        else:
            if parsed.version == 6:
                mounts[f"all://[{host}]"] = None
            else:
                mounts[f"all://{host}"] = None

    return mounts


def create_retrying_client(retry: Retry, **kwargs) -> httpx.AsyncClient:
    mounts: dict[str, httpx.AsyncBaseTransport | None] = {}
    for pattern, proxy in _get_environment_proxy_mounts().items():
        if proxy is None:
            mounts[pattern] = None
        else:
            mounts[pattern] = RetryTransport(
                retry=retry,
                transport=httpx.AsyncHTTPTransport(proxy=proxy),
            )

    return httpx.AsyncClient(
        transport=RetryTransport(
            retry=retry,
            transport=httpx.AsyncHTTPTransport(),
        ),
        mounts=mounts or None,
        **kwargs,
    )


class VotiyException(Exception):
    pass


class CustomStringFormatter(string.Formatter):
    def format_field(self, value: Any, format_spec: str) -> str:
        if isinstance(value, tuple) and len(value) == 2:
            actual_value, fallback_value = value
            if actual_value is None:
                return fallback_value

            try:
                return super().format_field(actual_value, format_spec)
            except Exception:
                return fallback_value

        return super().format_field(value, format_spec)
