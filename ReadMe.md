<div align="center">
    <img src="./assets/logo.png" alt="logo" width="250" />
  <br>
  <sup>高性能、低内存、零延迟、安全且简单易用的开源游戏加速器</sup>
</div>

<p align="center">
  <strong>简体中文</strong> | <a href="./ReadMe_EN.md">English</a>
</p>

# 点击下载，开箱即用

|      平台      | 下载                                                                                                                | 说明                                                       |
| :------------: | ------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------- |
| 🖥️ **Windows** | [⬇ 下载安装包](https://github.com/RealBikiniBottom/QuicProxy/releases/latest/download/QuicProxy-Windows-Setup.exe) | `.exe` 安装程序                                            |
| 📱 **Android** | [⬇ 下载 APK](https://github.com/RealBikiniBottom/QuicProxy/releases/latest/download/QuicProxy-Android.apk)         | `.apk` APP                                                 |
|   📱 **iOS**   | [⬇ App Store](https://apps.apple.com/us/app/quicproxy/id6775813506?l=zh-Hans-CN)                                   | 仅对非中国大陆区苹果 ID 开放                               |
|  🍎 **macOS**  | [⬇ App Store](https://apps.apple.com/us/app/quicproxy/id6775813506?l=zh-Hans-CN)                                   |                                                            |
|  🐧 **Linux**  | [安装教程](./doc/linux.md) 和 [搭建节点](#三步搭建属于自己的节点)                                                   | 有无 gui 的 Linux 都可以用                                 |
| 🛜 **软路由**  | 参考[安装教程](./doc/linux.md)                                                                                      | 包含 [Web 面板](https://github.com/spongebob888/quicboard) |

> “代理娱乐圈”内唯一一个全栈可控的项目，从 Web 到 iOS、三大平台、软路由 **全部支持**。

## 简单易用(Out of the box)

得益于 JLS，不需要购买域名、不需要自己生成证书；小白友好，不需要任何配置东西：

> 1. 下载
> 2. 安装
> 3. 导入订阅
> 4. 启动

只有 4 步直接使用我们推荐的最佳实践：

> - 精确的国内国外分流
> - 不泄露 DNS 查询
> - 自动选择最佳节点

## 三步搭建属于自己的节点

在 Linux 服务器上运行以下命令，一键安装：

```bash
curl -fsSL https://raw.githubusercontent.com/RealBikiniBottom/QuicProxy/master/server_install.sh | sudo bash
```

脚本会自动完成，输出[订阅链接](https://github.com/RealBikiniBottom/QuicProxy/discussions/2)，复制粘贴到客户端即可使用。具体使用教程参考[这里](./doc/server.md)。

## 支持的协议

入站：

- Socks5
- HTTP
- Tun
- Shadowquic
- AnyTLS
- AnyTLS-JLS
- Trojan
- VMess
- Shadowsocks
- DNS（DNS-over-HTTPS，RFC 8484，支持 JLS）

出站：

- Shadowquic （推荐）
- Socks5
- AnyTLS
- AnyTLS-JLS
- Trojan
- Shadowsocks
- Vmess
- Hysteria2

## 全程零延迟

对于一条需要代理的 TCP 链接：

- 其他 TCP 方案（例如说 Trojan）：需要先建立 TCP （三次握手，消耗 1.5 RTT），然后建立 TLS （消耗 1 RTT）。

- 其他 QUIC 方案（例如说 Hysteria2）：使用已经建立的 Connection 发送 Stream 请求 （无需 RTT），若 Connection 中断则需要 1 RTT 去恢复。

- 我们的方案：使用 QUIC Connection Early Data，即使是断开了 Connection，依然不需要任何 RTT 就能恢复正常传输。

**弱网高可用**，尤其合适网络经常变化的地方，比如说在高铁上信号基站经常切换，Shadowquic 丝滑切换，用户感受不到切换重连的卡顿

## 精确的分流

<!-- Geosite 充斥着各种莫名奇妙的域名，依赖 Geosite 分流是一个掩耳盗铃的做法。 -->

使用具有极高精确度的 Geoip 来分流域名。并且使用 KV-Cache 来缓存分流结果，下次遇到同样的域名，无需再次查询 DNS 和 Geoip，消耗极低的时间即可完成分流。

## 先进的拥塞算法

> 正在等待上游适配

使用 BBRv3，更快的启动延迟、稳定的发送窗口、在移动端（信号强弱经常变化）的表现更加亮眼！

## UDP 友好

Full Cone 且使用 UDP Extension，完美解决代理 QUIC 速度慢等历史遗留问题，加密且无序传输 UDP，更加符合 UDP 的特点，对游戏更加友好。

## 低内存

只专注一件事，把他做到极致(Do one thing and do it well)，去掉莫名其妙的功能，回归本质。从头开始编写代码，精心调校，在性能、内存、能耗、安全性、易用性中不断 Tradeoff。

即使是开启了 tun，在日常重度使用中，内存几乎没有超过 20MB，积极保持低于苹果要求的 50MB 的限制。

## 机场主友好

使用开放友好的 MIT 开源协议，随意修改且随意闭源，想干啥就干啥。

免费提供后端 API 控制用户，支持添加/删除用户并查询流量，适用于 trojan / anytls / shadowquic inbound：

- `GET /users`：列出所有用户及其流量
- `POST /users`：添加或更新用户，body `{"username":"alice","password":"secret"}`
- `DELETE /users?username=alice`：删除用户并断开其连接
- `GET /users/stats?username=alice&clear=true`：查询单个用户流量；`clear=true` 时原子地取值并清零，不传 `username` 返回全部用户

以上接口由核心 API（`api` 配置）提供，沿用 `Authorization: <password>` 鉴权。用户可通过配置文件顶层的 `users` 或 inbound 的 `users` 预置，运行时新增的用户与流量会持久化到 observe 的 cache。

核心 API 同时提供订阅分发能力，节点链接由各 inbound 动态生成，无需手工维护：

- `GET /sub?username=alice&password=secret`：公开接口（无需 API 密码），按用户返回 sq / anytls / trojan 节点订阅，并在 `subscription-userinfo` 响应头中携带该用户已用流量；默认不限流量、不限时间（`total=0; expire=0`），但持续统计耗费流量
- `GET /qr?text=<url>`：将文本渲染为终端二维码（半块字符，两行模块合并为一行，宽度适配 80 列终端），需 API 密码鉴权

订阅使用 `subscription` 配置指定对外主机与元信息，例如：

```json5
"subscription": {
  "host": "1.2.3.4",             // 写入节点链接的公网地址，支持字符串或数组
  "name": "MyNode",              // 可选，节点名前缀
  "update_interval": 24,         // 可选，profile-update-interval 响应头（小时）
  "web_page_url": "https://..."  // 可选，profile-web-page-url 响应头
}
```

`host` 也可以是数组以同时下发多个地址（IPv6 节点优先，节点名会带上 `-IPv4` / `-IPv6` 后缀）：

```json5
"subscription": {
  "host": ["2001:db8::1", "1.2.3.4"]
}
```

我们保证：所有项目都不会出现机场、VPN、VPS、IP 代理等将自己客户引流到其他竞争对手的广告。

## 捐助

[Github Issue](https://github.com/RealBikiniBottom/QuicProxy/issues) 仅接受 Bug 报告且必须包含详细的复现步骤，如果你不确定是否为 Bug、有好的意见、使用问题等，请移步到 [讨论区](https://github.com/RealBikiniBottom/QuicProxy/discussions)。

QuicProxy 是一个完全免费的软件，出现任何问题都不承担任何责任；节点、订阅并不由 QuicProxy 提供。

为了维持健康发展，我们接受自愿捐款，付费用户会被开发者重视、可以加入小团体群聊、想要什么功能直接跟开发者谈。
