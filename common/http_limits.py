"""Decoded-body limit shared by Guard and mail image inspection."""
import os

import requests

DEFAULT_RESPONSE_BYTES = 5 * 1024 * 1024


def response_limit() -> int:
    value = os.getenv('DETRACKIFY_MAX_RESPONSE_BYTES')
    if not value:
        return DEFAULT_RESPONSE_BYTES
    limit = int(value)
    if limit <= 0:
        raise ValueError('DETRACKIFY_MAX_RESPONSE_BYTES must be positive')
    return limit


def read_body(response, limit):
    body = bytearray()
    for chunk in response.iter_content(chunk_size=min(limit + 1, 65536)):
        if len(body) + len(chunk) > limit:
            raise requests.RequestException('Response exceeds configured byte limit')
        body.extend(chunk)
    return bytes(body)
