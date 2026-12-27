"""Compatibility with readers that only recognize a single boundary parameter."""
from email import policy
from email.parser import BytesParser
from io import BytesIO

import pytest

from detrackify_email.configuration import Configuration
from detrackify_email.detrackify import Detrackify
from detrackify_email.lmtp import DetrackifyLMTPHandler


@pytest.mark.parametrize('nested', [False, True])
@pytest.mark.parametrize('split', [False, True])
def test_long_boundary(nested, split):
    boundary = 'part_' + 'a' * 64
    parameter = (f"boundary*0*=us-ascii''{boundary[:54]};\r\n boundary*1*={boundary[54:]}"
                 if split else f'boundary="{boundary}"')
    message = (
        f'Content-Type: multipart/alternative;\r\n {parameter}; charset="UTF-8"\r\n\r\n'
        f'--{boundary}\r\nContent-Type: text/plain\r\n\r\nRun failed\r\n'
        f'--{boundary}\r\nContent-Type: text/html; charset=utf-8\r\n'
        'Content-Transfer-Encoding: quoted-printable\r\n\r\n'
        f'<p>Run failed</p>\r\n--{boundary}--\r\n'
    )
    if nested:
        message = ('Content-Type: multipart/mixed; boundary="outer"\r\n\r\n--outer\r\n'
                   + message + '\r\n--outer--\r\n')
    raw = ('MIME-Version: 1.0\r\n' + message).encode()
    config = Configuration()
    if nested:
        result = DetrackifyLMTPHandler(config, 'localhost:24')._process_message(raw)
    else:
        out = BytesIO()
        Detrackify(config).process_buffer(raw, out)
        result = out.getvalue()

    assert b'X-Detrackify:' in result
    assert b'boundary*0' not in result
    assert f'boundary="{boundary}"'.encode() in result
    msg = BytesParser(policy=policy.default).parsebytes(result)
    alt = msg.get_payload(0) if nested else msg
    assert alt.get_boundary() == boundary
    assert not any(part.defects for part in msg.walk())
    assert [part.get_content().strip() for part in alt.iter_parts()] == [
        'Run failed', '<p>Run failed</p>']
