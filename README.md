# get-server-certs

[English](#english) | [中文](#中文)

---

## English

A lightweight, zero-dependency Go CLI tool to fetch TLS certificate chains presented by an HTTPS server during the TLS handshake, export them as PEM `.cer` files, and inspect certificate metadata and mTLS client CA names.

### Features

- **Flexible target formats**: accepts `https://host`, `https://host:port`, `host` (defaults to port `443`), and `host:port`.
- **Certificate export**:
  - `./cert-chain.cer`: full certificate chain in PEM format.
  - `./cert0.cer`, `./cert1.cer`, ...: each certificate saved individually in handshake order (starting from the leaf certificate).
- **Certificate chain inspection**: prints each certificate's `Subject` and `Issuer` starting from the leaf certificate.
- **Self-signed root check**: prints a `Warning` if the last certificate in the chain is not self-signed.
- **mTLS client CA inspection**: prints the `Acceptable client certificate CA names` sent by the server during the TLS handshake (compatible with TLS 1.2 / TLS 1.3 and strict mTLS servers), or `No client certificate CA names sent` if none were provided.

### Build

Requires Go 1.23+ (uses only the Go standard library; builds statically with `CGO_ENABLED=0`).

```bash
make
# or
CGO_ENABLED=0 go build -ldflags="-s -w" -o get-server-certs .
```

### Usage

```bash
./get-server-certs <host|host:port|https://host[:port]>
```

Examples:

```bash
./get-server-certs https://www.baidu.com
./get-server-certs https://www.baidu.com:8443
./get-server-certs www.baidu.com
./get-server-certs www.baidu.com:8443
```

### Example Output

```text
Certificate chain:
cert0.cer:
  Subject: CN=baidu.com,O=Beijing Baidu Netcom Science Technology Co.\, Ltd.,L=Beijing,ST=Beijing,C=CN
  Issuer:  CN=GlobalSign RSA OV SSL CA 2018,O=GlobalSign nv-sa,C=BE
cert1.cer:
  Subject: CN=GlobalSign RSA OV SSL CA 2018,O=GlobalSign nv-sa,C=BE
  Issuer:  CN=GlobalSign,OU=GlobalSign Root CA - R3,O=GlobalSign
cert2.cer:
  Subject: CN=GlobalSign,OU=GlobalSign Root CA - R3,O=GlobalSign
  Issuer:  CN=GlobalSign Root CA,OU=Root CA,O=GlobalSign nv-sa,C=BE
Warning: cert2.cer (last certificate in chain) is not self-signed

No client certificate CA names sent
```

Generated files in the current directory:

- `cert-chain.cer`
- `cert0.cer`
- `cert1.cer`
- `cert2.cer`

### Test

```bash
make test
```

---

## 中文

一个轻量级、零外部依赖的 Go 命令行工具，用于获取 HTTPS 网站在 TLS 握手阶段提供的服务端证书链，将其导出为 PEM 格式的 `.cer` 文件，并在控制台输出证书信息与 mTLS 客户端证书 CA 列表。

### 功能特性

- **灵活的参数格式**：支持 `https://域名`、`https://域名:端口`、`域名`（默认端口 `443`）、`域名:端口`。
- **证书导出**：
  - `./cert-chain.cer`：完整证书链（PEM 格式）。
  - `./cert0.cer`、`./cert1.cer` 等：按握手顺序（从叶子证书开始）分别保存的单个证书文件。
- **证书链信息展示**：从叶子证书开始，依次输出每个证书的 `Subject` 和 `Issuer`。
- **根证书自签名检查**：如果证书链中的最后一个证书不是自签名的，打印 `Warning` 提示。
- **客户端证书 CA 列表**：输出服务端在 TLS 握手时发送的 `Acceptable client certificate CA names`（兼容 TLS 1.2 / TLS 1.3 及严格 mTLS 场景）；若服务端未发送，则输出 `No client certificate CA names sent`。

### 编译

需要 Go 1.23+（仅使用标准库，默认 `CGO_ENABLED=0` 静态编译）：

```bash
make
# 或
CGO_ENABLED=0 go build -ldflags="-s -w" -o get-server-certs .
```

### 使用方法

```bash
./get-server-certs <host|host:port|https://host[:port]>
```

示例：

```bash
./get-server-certs https://www.baidu.com
./get-server-certs https://www.baidu.com:8443
./get-server-certs www.baidu.com
./get-server-certs www.baidu.com:8443
```

### 输出示例

```text
Certificate chain:
cert0.cer:
  Subject: CN=baidu.com,O=Beijing Baidu Netcom Science Technology Co.\, Ltd.,L=Beijing,ST=Beijing,C=CN
  Issuer:  CN=GlobalSign RSA OV SSL CA 2018,O=GlobalSign nv-sa,C=BE
cert1.cer:
  Subject: CN=GlobalSign RSA OV SSL CA 2018,O=GlobalSign nv-sa,C=BE
  Issuer:  CN=GlobalSign,OU=GlobalSign Root CA - R3,O=GlobalSign
cert2.cer:
  Subject: CN=GlobalSign,OU=GlobalSign Root CA - R3,O=GlobalSign
  Issuer:  CN=GlobalSign Root CA,OU=Root CA,O=GlobalSign nv-sa,C=BE
Warning: cert2.cer (last certificate in chain) is not self-signed

No client certificate CA names sent
```

当前目录下会生成：

- `cert-chain.cer`
- `cert0.cer`
- `cert1.cer`
- `cert2.cer`

### 运行测试

```bash
make test
```
