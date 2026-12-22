"""Optional decoded-body limit shared by Guard and mail image inspection."""
import os

import requests


def response_limit():
    value = os.getenv('DETRACKIFY_MAX_RESPONSE_BYTES')
    if not value:
        return None
    limit = int(value)
    if limit <= 0:
        raise ValueError('DETRACKIFY_MAX_RESPONSE_BYTES must be positive')
    return limit


def read_body(response, limit):
    if limit is None:
        return response.content
    body = bytearray()
    for chunk in response.iter_content(chunk_size=min(limit + 1, 65536)):
        if len(body) + len(chunk) > limit:
            raise requests.RequestException('Response exceeds configured byte limit')
        body.extend(chunk)
    return bytes(body)
