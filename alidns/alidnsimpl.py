"""模拟阿里云 DNS (Alidns) OpenAPI 的本地网关。"""

import json
import os
import uuid
from contextlib import contextmanager

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from sqlalchemy import (
    BigInteger,
    Column,
    DateTime,
    Integer,
    String,
    Text,
    create_engine,
    func,
)
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker
import etcd3

from .signer import verify as verify_signature

# --- 配置：均可用环境变量覆盖 ---
MYSQL_URL = os.getenv('ALIDNS_MYSQL_URL', 'mysql+pymysql://root:root@127.0.0.1:33306/dns_db')
ETCD_HOST = os.getenv('ALIDNS_ETCD_HOST', 'localhost')
EXPECTED_AK = os.getenv('ALIDNS_AK', 'abc')
EXPECTED_SK = os.getenv('ALIDNS_SK', 'xyz')
ETCD_PREFIX = '/skydns'


# --- 数据库模型：与 README 中的建表 SQL 保持一致 ---
Base = declarative_base()


class AliyunDnsRecord(Base):
    __tablename__ = 'aliyun_dns_record'

    id = Column(BigInteger, primary_key=True, autoincrement=True)
    record_id = Column(String(64), unique=True, nullable=False)
    email = Column(String(128))
    cluster_id = Column(String(64))
    sub_domain = Column(String(128), nullable=False)
    domain_name = Column(String(128), nullable=False)
    public_ip = Column(String(64), nullable=False)
    type = Column(String(10), default='A')
    status = Column(String(20), default='Enable')
    line = Column(String(20), default='default')
    ttl = Column(Integer, default=600)
    weight = Column(Integer, default=1)
    description = Column(Text)
    cluster_name = Column(String(128))
    create_time = Column(DateTime, server_default=func.current_timestamp())


engine = create_engine(MYSQL_URL, pool_pre_ping=True)
SessionLocal = sessionmaker(bind=engine)

# etcd3 客户端为懒连接，构造时不会真正建连；连接错误会在实际读写时抛出
etcd = etcd3.client(host=ETCD_HOST)

app = FastAPI()


def error_response(code, message, request_id, status_code):
    return JSONResponse(
        status_code=status_code,
        content={'Code': code, 'Message': message, 'RequestId': request_id},
    )


def as_int(value, default):
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


# --- Etcd 联动 ---
# 每条解析记录使用独立子键 /skydns/{反序域名}/{RR}/{RecordId}，
# CoreDNS 会递归读取该前缀下的所有子键，从而对同一 RR 返回多条 A 记录。
def rr_base_key(rr, domain):
    domain_with_dot = domain if domain.endswith('.') else f'{domain}.'
    parts = domain_with_dot.strip('.').split('.')
    reverse_path = '/'.join(reversed(parts))
    return f'{ETCD_PREFIX}/{reverse_path}/{rr}'


def rr_prefix(rr, domain):
    return rr_base_key(rr, domain) + '/'


def snapshot_rr(rr, domain):
    """保存变更前该 RR 下的全部 etcd 键值，供失败时回滚。"""
    base = rr_base_key(rr, domain)
    entries = []
    legacy, _ = etcd.get(base)
    if legacy is not None:
        entries.append((base, legacy))
    for value, metadata in etcd.get_prefix(rr_prefix(rr, domain)):
        entries.append((metadata['key'], value))
    return {'base': base, 'prefix': rr_prefix(rr, domain), 'entries': entries}


def restore_rr(snapshot):
    try:
        etcd.delete_prefix(snapshot['prefix'])
        etcd.delete(snapshot['base'])
        for key, value in snapshot['entries']:
            etcd.put(key, value)
    except Exception as exc:
        print(f'Warning: failed to restore etcd state: {exc}')


def refresh_rr(db, rr, domain):
    """按数据库当前状态重建该 RR 下的全部 etcd 子键。"""
    etcd.delete_prefix(rr_prefix(rr, domain))
    etcd.delete(rr_base_key(rr, domain))  # 兼容并清理旧版无子键格式
    rows = db.query(AliyunDnsRecord).filter_by(
        sub_domain=rr, domain_name=domain, status='Enable').all()
    for row in rows:
        key = f'{rr_prefix(rr, domain)}{row.record_id}'
        etcd.put(key, json.dumps({'host': row.public_ip, 'ttl': as_int(row.ttl, 600)}))


@contextmanager
def db_etcd_transaction(db, rr_pairs):
    """先同步 etcd 再提交数据库；任一步失败则回滚数据库并还原 etcd。"""
    pairs = list(dict.fromkeys(rr_pairs))
    snapshots = [(rr, domain, snapshot_rr(rr, domain)) for rr, domain in pairs]
    try:
        yield
        db.commit()
    except Exception:
        db.rollback()
        for _, _, snapshot in snapshots:
            restore_rr(snapshot)
        raise


async def collect_params(request):
    """统一收集 Query、form 与 JSON 中的参数，消除对参数位置的依赖。"""
    params = dict(request.query_params)
    content_type = request.headers.get('Content-Type', '')
    if request.method == 'POST':
        if 'application/x-www-form-urlencoded' in content_type or 'multipart/form-data' in content_type:
            form = await request.form()
            params.update({k: v for k, v in form.items()})
        elif 'application/json' in content_type:
            try:
                body = await request.json()
                if isinstance(body, dict):
                    params.update({str(k): str(v) for k, v in body.items()})
            except Exception:
                pass
    return params


@app.api_route('/', methods=['GET', 'POST'])
async def alidns_gateway(request: Request):
    params = await collect_params(request)
    request_id = str(uuid.uuid4()).upper()

    if not verify_signature(request.method, params, EXPECTED_AK, EXPECTED_SK):
        return error_response('SignatureDoesNotMatch', 'Request signature mismatch.', request_id, 403)

    action = params.get('Action')
    db = SessionLocal()
    try:
        # 1. AddDomainRecord
        if action == 'AddDomainRecord':
            rr = params.get('RR')
            domain = params.get('DomainName')
            value = params.get('Value')
            if not all([rr, domain, value]):
                return error_response('InvalidParameter', 'RR, DomainName and Value are required.', request_id, 400)

            rid = str(uuid.uuid4().int)[:14]
            record = AliyunDnsRecord(
                record_id=rid, sub_domain=rr, domain_name=domain, public_ip=value,
                type=params.get('Type', 'A'), status='Enable',
                line=params.get('Line', 'default'), ttl=as_int(params.get('TTL'), 600),
                weight=as_int(params.get('Weight'), 1), email=params.get('Email'),
                cluster_id=params.get('ClusterId'), cluster_name=params.get('ClusterName'),
                description=params.get('Description'),
            )
            with db_etcd_transaction(db, [(rr, domain)]):
                db.add(record)
                refresh_rr(db, rr, domain)
            return {'RequestId': request_id, 'RecordId': rid}

        # 2. DescribeSubDomainRecords
        if action == 'DescribeSubDomainRecords':
            sub_domain = params.get('SubDomain', '').strip('.')
            if not sub_domain:
                return error_response('InvalidParameter', 'SubDomain is required.', request_id, 400)
            labels = sub_domain.split('.')
            rr = labels[0]
            domain = '.'.join(labels[1:]) if len(labels) > 1 else None

            query = db.query(AliyunDnsRecord).filter_by(sub_domain=rr)
            if domain:
                query = query.filter_by(domain_name=domain)
            records = query.all()
            return {
                'RequestId': request_id,
                'TotalCount': len(records),
                'DomainRecords': {'Record': [{
                    'RecordId': r.record_id, 'RR': r.sub_domain, 'Type': r.type,
                    'Value': r.public_ip, 'DomainName': r.domain_name, 'Status': r.status,
                    'TTL': r.ttl, 'Line': r.line, 'Weight': r.weight,
                } for r in records]},
            }

        # 3. DeleteSubDomainRecords
        if action == 'DeleteSubDomainRecords':
            rr = params.get('RR')
            domain = params.get('DomainName')
            if not rr or not domain:
                return error_response('InvalidParameter', 'RR and DomainName are required.', request_id, 400)
            with db_etcd_transaction(db, [(rr, domain)]):
                db.query(AliyunDnsRecord).filter_by(
                    sub_domain=rr, domain_name=domain).delete(synchronize_session=False)
                refresh_rr(db, rr, domain)
            return {'RequestId': request_id}

        # 4. UpdateDomainRecord
        if action == 'UpdateDomainRecord':
            rid = params.get('RecordId')
            record = db.query(AliyunDnsRecord).filter_by(record_id=rid).first()
            if not record:
                return error_response('InvalidRecordId.NotFound', f'RecordId {rid} not found.', request_id, 404)
            old_pair = (record.sub_domain, record.domain_name)
            new_rr = params.get('RR', old_pair[0])
            new_domain = params.get('DomainName', old_pair[1])

            with db_etcd_transaction(db, [old_pair, (new_rr, new_domain)]):
                record.sub_domain = new_rr
                record.domain_name = new_domain
                for key, field in (('Value', 'public_ip'), ('Type', 'type'), ('Line', 'line')):
                    if key in params:
                        setattr(record, field, params[key])
                for key, field in (('TTL', 'ttl'), ('Weight', 'weight')):
                    if key in params:
                        setattr(record, field, as_int(params[key], getattr(record, field)))
                refresh_rr(db, old_pair[0], old_pair[1])
                if (new_rr, new_domain) != old_pair:
                    refresh_rr(db, new_rr, new_domain)
            return {'RequestId': request_id, 'RecordId': rid}

        # 5. SetDomainRecordStatus
        if action == 'SetDomainRecordStatus':
            rid = params.get('RecordId')
            status = params.get('Status')
            if status not in ('Enable', 'Disable'):
                return error_response('InvalidParameter', 'Status must be Enable or Disable.', request_id, 400)
            record = db.query(AliyunDnsRecord).filter_by(record_id=rid).first()
            if not record:
                return error_response('InvalidRecordId.NotFound', f'RecordId {rid} not found.', request_id, 404)
            with db_etcd_transaction(db, [(record.sub_domain, record.domain_name)]):
                record.status = status
                refresh_rr(db, record.sub_domain, record.domain_name)
            return {'RequestId': request_id}

        return error_response('InvalidAction', f'Unsupported Action: {action}.', request_id, 400)

    except Exception as exc:
        print(f'Error: {exc}')
        return error_response('InternalError', str(exc), request_id, 500)
    finally:
        db.close()


if __name__ == '__main__':
    import uvicorn
    uvicorn.run(app, host='0.0.0.0', port=8000)
