# iPhone 抓包调试

## 启动和停止

本机使用 Windows 原生 Python 3.12 和 mitmproxy 12.3.1。WSL 虽已启用镜像网络，Windows 可以直接监听移动热点地址，也能直接使用 Clash Verge 的混合端口，因此采用 Windows。2026-12-02 的热点地址为 `192.168.137.1`，抓包入口为 TCP `18880`，上游为电脑回环地址 `127.0.0.1:7897`。

首次在新电脑使用时，在仓库目录安装依赖。

```powershell
$captureHome = Join-Path $env:LOCALAPPDATA 'iPhoneCapture'
uv venv --python 3.12 (Join-Path $captureHome 'venv')
$capturePython = Join-Path $captureHome 'venv\Scripts\python.exe'
uv pip install --python $capturePython -r capture/requirements.txt
```

日常启动时把地址填成热点或局域网的实际地址。省略 `--listen` 时只监听电脑回环。使用局域网地址时，`--client` 指定可连接的 iPhone IPv4。Clash Verge 应先启动。`--direct` 可使用 Windows 当前路由，不显式走 Clash HTTP 端口。若 Clash TUN 开着，Windows 路由仍可能经过它。

```powershell
$capturePython = Join-Path $env:LOCALAPPDATA 'iPhoneCapture\venv\Scripts\python.exe'
$captureListen = '192.168.137.1'
$captureClient = Read-Host 'iPhone 当前 Wi-Fi 的 IPv4 地址'
& $capturePython capture/lab.py start --batch zhihu-baseline --listen $captureListen --client $captureClient
& $capturePython capture/lab.py status
& $capturePython capture/lab.py list
& $capturePython capture/lab.py stop
```

使用唯一批次名，手动把广告出现的时间和页面记到批次中。测试结束后，iPhone 把 Wi-Fi 的「配置代理」关掉，再恢复 Quantumult X。暂时不用抓包时可以关闭 mitmproxy 根证书的完全信任，需要时重新打开。

如果换了 Wi-Fi 或手机地址变了，按新地址启动批次。如果国内站点经 Clash 按域名连接失败，而使用该站点当前合法的 DNS 地址能成功，可在本批次增加 `--resolve 域名=IPv4`。它只改发给 Clash 的 CONNECT 地址，仍验证原域名的 HTTPS 证书。CDN 地址会变，使用前需要重新查证。图片站点和正文 API 可能走不同网络路径。图片打不开时，可先在 iPhone 关闭 Wi-Fi 代理并恢复圈 X，核对正常使用的原路径。

## 手机连接与覆盖范围

1. 手机连电脑热点或两台设备接入可互访的同一 Wi-Fi，关闭 Quantumult X 连接。到「设置 → Wi-Fi → 当前网络的 ⓘ → 配置代理 → 手动」，填电脑地址和 `18880`，认证关闭。
2. Safari 访问 `http://mitm.it` 下载 iOS 描述文件，在「设置 → 通用 → VPN 与设备管理」中安装，再在「设置 → 通用 → 关于本机 → 证书信任设置」开启完全信任。访问 `https://example.com/`，用批次记录确认收到 HTTPS 响应体。 [Apple 证书信任说明](https://support.apple.com/zh-cn/102390)
3. 打开目标 App，记录进入页面、刷新、切换回答以及广告出现的时刻。首次测试使用无候选规则的批次，尽量复现同一个页面。

手机设置的是普通显式 HTTP 代理，mitmproxy 通过 Clash 的 HTTP 端口转发。两端端口分开，圈 X、WireGuard 与 Wi-Fi 代理按测试切换。显式代理适合遵循 iOS 代理设置的 HTTP 和 HTTPS 请求。应用直连、原生 UDP 和 HTTP/3 可能不进入该入口。需要验证覆盖差异时，可另开 WireGuard 批次，使用官方客户端把 iPhone 流量送到电脑的 UDP `51820`。WireGuard 的 IPv6 支持有限，去往目标的路由依赖 Windows，和本轮已有的 Clash HTTP 上游是两种接法。证书锁定或业务层加密仍可能限制内容读取。 [mitmproxy 模式说明](https://docs.mitmproxy.org/stable/concepts/modes/)

默认解密并保存 `zhihu.com` 及子域、测试域 `example.com`、`httpbin.org` 和 `mitm.it`。其他连接可先从 CONNECT 事件确认主机，再通过 `--scope` 指定获准分析的主机正则。换成微信、脉脉等目标时先用小范围主机规则。`--save-filter` 可在主机范围内进一步限定保存内容。

## 查询、比较和验证规则

```powershell
& $capturePython capture/lab.py mark zhihu-baseline '切换到下一条回答，看到插入卡片'
& $capturePython capture/lab.py events zhihu-baseline
& $capturePython capture/lab.py query zhihu-baseline --filter '~d zhihu\.com & ~u /feeds' --schema
& $capturePython capture/lab.py query zhihu-baseline --filter '~bq AD_ZHI_PLUS | ~bs ad_info'
& $capturePython capture/lab.py query zhihu-baseline --filter '~hq User-Agent & ~hs application/json' --limit 10
& $capturePython capture/lab.py compare zhihu-baseline zhihu-candidate --filter '~d zhihu\.com'
```

`--since` 和 `--until` 接收带时区的 ISO 时间，如 `2026-12-02T13:30:00+08:00`。代理会持续写入已完成的请求和响应。`query --schema` 展示 JSON 字段路径、类型和固定的广告标记，支持 JSON 字符串内嵌对象。`compare` 汇总新增或缺少的接口、状态码、次数及响应字段。字段与广告分类都是排查线索，归因需要对照复现。 [mitmproxy 过滤语法](https://docs.mitmproxy.org/stable/concepts/filters/)

候选规则保存成一个本机 Python addon。先用离线样本核对匹配范围和 JSON 形状，再停止基线批次，用相同的地址和范围开新批次，额外加 `--addon <Python文件>`。该批次会留存脚本副本和 SHA-256，抓包记录变更后的响应。响应规则按目标域、路径、HTTP 方法、状态和字段类型精确匹配，只改已证实的广告字段。候选脚本可设置 `flow.comment`，再用 `query --filter '~comment 规则名'` 查实际命中，也可用 `logging.warning` 把规则名、flow ID 和修改计数写入本机 `proxy.log`。复现后比对页面、回答切换、分页与评论。关掉候选批次并按原参数启动基线即可回退。

事件文件里的 `connect` 表示手机把目标连接送到代理。`tls_failed_client` 和 `tls_failed_server` 分别记录手机一侧和目标一侧的 TLS 失败。只有 CONNECT 的请求可能是范围外的隧道流量或提前断开。完全绕过代理的请求无法出现在抓包文件中，可结合手机操作时刻和后续模式对照，在 `mark` 中记明缺口。超过 8 MB 的实体由代理流式转发，抓包可能只保留元数据。无法解析成 JSON 的内容仍可按原生过滤器检索。

迁入 Quantumult X 时，要用测试后的精确域名和 URL 模式核对 `[mitm]`、规则顺序和脚本格式。合成空对象、清空 JSON 字段和单纯拦素材会产生不同的客户端行为。保留分页和正常卡片，生成新手机配置后再验一次，只有手机确认有效的规则才进入正式仓库发布。 [Quantumult X 官方配置样例](https://github.com/crossutility/Quantumult-X/blob/master/sample.conf)

## 本机数据

抓包原件、日志、候选规则副本、运行状态和 CA 都在 `%LOCALAPPDATA%\iPhoneCapture`，批次在 `batches`，CA 在 `ca`。抓包原件可能含 Cookie、Token、URL 参数、设备信息或私人内容。默认查询结果显示方法、域名、路径概形、状态码和 JSON 结构，跳过常见凭据字段和值。它仍是本机调试输出，共享前要逐项复核。只提交工具源码、文档、合成样本或已验证规则。根证书私钥和任何原始抓包均留在本机。
