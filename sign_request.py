#!/usr/bin/env python3
"""生成带阿里云签名的 alidnsSimulation 请求 URL。

用法:
    python sign_request.py Action=AddDomainRecord DomainName=test.cog RR=dev Type=A Value=1.2.3.4
    python sign_request.py Action=DescribeSubDomainRecords SubDomain=dev.test.cog

可用环境变量:
    ALIDNS_URL   服务地址，默认 https://127.0.0.1:8001/
    ALIDNS_AK    AccessKeyId，默认 abc
    ALIDNS_SK    AccessKeySecret，默认 xyz
"""

import os
import sys
from urllib.parse import urlencode

from alidns.signer import sign

BASE_URL = os.getenv('ALIDNS_URL', 'https://127.0.0.1:8001/')
ACCESS_KEY = os.getenv('ALIDNS_AK', 'abc')
SECRET_KEY = os.getenv('ALIDNS_SK', 'xyz')


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return 1

    params = {}
    for item in sys.argv[1:]:
        if '=' not in item:
            print(f'参数格式错误: {item}，应为 KEY=VALUE', file=sys.stderr)
            return 1
        key, value = item.split('=', 1)
        params[key] = value

    params['AccessKeyId'] = ACCESS_KEY
    params['Signature'] = sign('GET', params, SECRET_KEY)

    separator = '&' if '?' in BASE_URL else '?'
    print(BASE_URL + separator + urlencode(params))
    return 0


if __name__ == '__main__':
    sys.exit(main())
