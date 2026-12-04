"""阿里云 RPC API 签名 (HMAC-SHA1)。

服务端校验与本地签名工具共用同一套算法，避免两边实现漂移。
"""

import base64
import hashlib
import hmac
from urllib.parse import quote, unquote


def aliyun_quote(value):
    """阿里云要求的百分号编码规则。"""
    encoded = quote(str(value), safe='~')
    return encoded.replace('+', '%20').replace('*', '%2A').replace('%7E', '~')


def canonicalized_query_string(params):
    """按参数名排序后拼接 key=value，不含 Signature。"""
    return '&'.join(
        f'{aliyun_quote(key)}={aliyun_quote(params[key])}'
        for key in sorted(params.keys())
    )


def string_to_sign(method, params):
    """构造待签名字符串。"""
    query = canonicalized_query_string(params)
    return f'{method.upper()}&{aliyun_quote("/")}&{aliyun_quote(query)}'


def sign(method, params, secret):
    """对参数计算 base64(HMAC-SHA1) 签名；params 不应包含 Signature。"""
    key = (secret + '&').encode('utf-8')
    digest = hmac.new(key, string_to_sign(method, params).encode('utf-8'), hashlib.sha1).digest()
    return base64.b64encode(digest).decode('utf-8')


def verify(method, all_params, access_key, secret):
    """校验 AccessKeyId 与 Signature，不修改传入的字典。"""
    params = dict(all_params)
    if params.get('AccessKeyId') != access_key:
        return False
    if 'Signature' not in params:
        return False

    received = unquote(params.pop('Signature'))
    expected = sign(method, params, secret)
    return hmac.compare_digest(expected, received)
