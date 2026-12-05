模拟阿里云 DNS 管理服务，可使用 alidns SDK 管理域名。服务将解析记录写入 MySQL 和 etcd，CoreDNS 从 etcd 读取并提供解析。

## 安装

```bash
pip install fastapi uvicorn etcd3 sqlalchemy pymysql
```

可能需要降低 protobuf 版本。

## 配置

以下配置支持环境变量覆盖（不设置则使用默认值）：

| 环境变量 | 默认值 | 说明 |
| --- | --- | --- |
| `ALIDNS_MYSQL_URL` | `mysql+pymysql://root:root@127.0.0.1:33306/dns_db` | 数据库连接串 |
| `ALIDNS_ETCD_HOST` | `localhost` | etcd 地址 |
| `ALIDNS_AK` | `abc` | AccessKeyId |
| `ALIDNS_SK` | `xyz` | AccessKeySecret |
| `ALIDNS_URL` | `https://127.0.0.1:8001/` | 签名工具使用的服务地址 |
| `ALIDNS_STRICT_DOMAIN` | （空，关闭） | 设为 `1` 后，添加/查询记录前校验域名已通过 `AddDomain` 登记（对齐真实阿里云行为） |

数据库 schema：

```sql
CREATE TABLE `aliyun_dns_record` (
  `id` BIGINT NOT NULL AUTO_INCREMENT,
  `record_id` VARCHAR(64) NOT NULL COMMENT '阿里云解析记录ID',
  `email` VARCHAR(128) DEFAULT NULL COMMENT '所属用户邮箱',
  `cluster_id` VARCHAR(64) DEFAULT NULL COMMENT '集群ID',
  `sub_domain` VARCHAR(128) NOT NULL COMMENT '主机记录(RR)',
  `domain_name` VARCHAR(128) NOT NULL COMMENT '域名名称',
  `public_ip` VARCHAR(64) NOT NULL COMMENT '解析到的IP',
  `type` VARCHAR(10) DEFAULT 'A' COMMENT '解析类型',
  `status` VARCHAR(20) DEFAULT 'Enable' COMMENT '状态: Enable/Disable',
  `line` VARCHAR(20) DEFAULT 'default',
  `ttl` INT DEFAULT 600,
  `weight` INT DEFAULT 1,
  `description` TEXT,
  `cluster_name` VARCHAR(128) DEFAULT NULL,
  `create_time` TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uk_record_id` (`record_id`),
  INDEX `idx_email_cluster` (`email`, `cluster_id`),
  INDEX `idx_sub_domain` (`sub_domain`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE `aliyun_dns_domain` (
  `id` BIGINT NOT NULL AUTO_INCREMENT,
  `domain_id` VARCHAR(64) NOT NULL COMMENT '阿里云域名ID',
  `domain_name` VARCHAR(128) NOT NULL COMMENT '域名名称',
  `email` VARCHAR(128) DEFAULT NULL,
  `cluster_id` VARCHAR(64) DEFAULT NULL,
  `cluster_name` VARCHAR(128) DEFAULT NULL,
  `remark` VARCHAR(256) DEFAULT NULL,
  `create_time` TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uk_domain_id` (`domain_id`),
  UNIQUE KEY `uk_domain_name` (`domain_name`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
```

## CoreDNS

```bash
cat > /opt/mysql/dnsconf/Corefile <<'EOF'
. {
    etcd {
        path /skydns
        endpoint http://localhost:2379
        fallthrough
    }
    log
    errors
    forward . 8.8.8.8 114.114.114.114
}
EOF

docker run -d \
  --name coredns \
  --restart always \
  -p 53:53/udp \
  -p 53:53/tcp \
  -v /opt/mysql/dnsconf/Corefile:/etc/coredns/Corefile \
  coredns/coredns:latest \
  -conf /etc/coredns/Corefile
```

解析记录在 etcd 中按 `/skydns/{反序域名}/{RR}/{RecordId}` 存放，同一个 RR 的多条记录会形成多个子键，CoreDNS 会全部返回，可实现 DNS 轮询。

## 验证请求

服务启用了阿里云 HMAC-SHA1 签名校验，直接裸调 curl 会返回 403。用仓库自带的 `sign_request.py` 生成带签名的 URL：

```bash
# 添加记录
URL=$(python sign_request.py Action=AddDomainRecord DomainName=test.cog RR=dev Type=A Value=1.2.3.4)
curl -k "$URL"

# 查询（按完整子域名查询，已按域名隔离）
URL=$(python sign_request.py Action=DescribeSubDomainRecords SubDomain=dev.test.cog)
curl -k "$URL"

# 更新（RecordId 换成上一步返回的）
URL=$(python sign_request.py Action=UpdateDomainRecord RecordId=10832296992754 RR=dev Value=5.6.7.8 Type=A)
curl -k "$URL"

# 禁用 / 启用
URL=$(python sign_request.py Action=SetDomainRecordStatus RecordId=10832296992754 Status=Disable)
curl -k "$URL"
URL=$(python sign_request.py Action=SetDomainRecordStatus RecordId=10832296992754 Status=Enable)
curl -k "$URL"

# 删除
URL=$(python sign_request.py Action=DeleteSubDomainRecords DomainName=test.cog RR=dev)
curl -k "$URL"

# 按记录 ID 删除单条
URL=$(python sign_request.py Action=DeleteDomainRecord RecordId=10832296992754)
curl -k "$URL"

# 查询单条记录详情
URL=$(python sign_request.py Action=DescribeDomainRecordInfo RecordId=10832296992754)
curl -k "$URL"

# 按域名分页列出记录（支持 Type / RRKeyWord / KeyWord 过滤）
URL=$(python sign_request.py Action=DescribeDomainRecords DomainName=test.cog PageNumber=1 PageSize=20)
curl -k "$URL"

# --- 域名管理 ---

# 添加域名（严格模式下必须先登记域名才能添加记录）
URL=$(python sign_request.py Action=AddDomain DomainName=test.cog)
curl -k "$URL"

# 列出域名（分页，支持 KeyWord 过滤）
URL=$(python sign_request.py Action=DescribeDomains PageNumber=1 PageSize=20)
curl -k "$URL"

# 查询单个域名信息
URL=$(python sign_request.py Action=DescribeDomainInfo DomainName=test.cog)
curl -k "$URL"

# 删除域名（同时删除该域名下的全部解析记录及 etcd 数据）
URL=$(python sign_request.py Action=DeleteDomain DomainName=test.cog)
curl -k "$URL"

dig @127.0.0.1 dev.test.cog
```

`-k` 用于忽略自签证书校验。若直连 8000 端口绕过 nginx，设置 `ALIDNS_URL=http://127.0.0.1:8000/` 即可。

## 证书

自签发证书需换成 der 格式导入信任列表：

```bash
openssl x509 -in /etc/nginx/conf.d/cert.pem -out cert.der -outform DER
keytool -import -alias mycert -keystore $JAVA_HOME/jre/lib/security/cacerts -file cert.der
```
