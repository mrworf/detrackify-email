"""Offline DNS for tests of cached and pre-approved Guard decisions."""
import socket
from unittest.mock import patch

import pytest


@pytest.fixture
def public_dns():
    answers = [(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('1.1.1.1', 443))]
    with patch('socket.getaddrinfo', return_value=answers):
        yield
