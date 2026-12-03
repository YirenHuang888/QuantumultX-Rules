# iPhone 无缝抓包与热加载调试

本套工具全部复用 `%LOCALAPPDATA%\iPhoneCapture` 隔离目录与手机已信任的 mitmproxy CA，实现**零导出、零上传、零手动改手机分流**的抓包分析与规则迭代。

## 首次环境准备

使用 Windows 原生 Python 3.12 与 `mitmproxy 12.3.1`（`ruamel.yaml` 与 `cryptography` 随 mitmproxy 一并安装，无需额外依赖）：

```powershell
$captureHome = Join-Path $env:LOCALAPPDATA 'iPhoneCapture'
uv venv --python 3.12 (Join-Path $captureHome 'venv')
$capturePython = Join-Path $captureHome 'venv\Scripts\python.exe'
uv pip install --python $capturePython -r capture/requirements.txt
```

如需初始化本机热加载规则文件，可复制模板：

```powershell
Copy-Item capture/candidate_rules.example.yaml (Join-Path $env:LOCALAPPDATA 'iPhoneCapture\candidate_rules.yaml')
```

---

## Clash TUN 开着时启动 Windows 移动热点

在这台电脑上，Windows 热点共享物理 `WLAN` 时会开启该网卡的 IPv4 转发，与 Clash TUN 的路由冲突。固定出口到 `WLAN` 虽能让部分代理流量恢复，但国内 `DIRECT` 仍可能超时，不能视为修复。

实测可用的方式是先关闭普通热点、保持 TUN 开启，再用 [hotspot.ps1](hotspot.ps1) 将热点上游显式设为 `Mihomo`。本机热点网关是 `192.168.137.1`。脚本会在启动前后同时检查电脑的国内直连和外网访问；启动后检测失败会尝试关闭热点。手机端联网和抓包端口仍需分别实测。

```powershell
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File capture/hotspot.ps1 -Action Toggle
```

同一命令再执行一次即可关闭；也可以用 `Start`、`Stop` 或 `Status` 明确指定操作。默认端口为 `7897`，不同环境可通过 `-ProxyPort` 指定本机 Clash HTTP/混合端口。

## 两阶段工作流

### 一次性手机端配置（做完永久复用，换 App 零手动改配置）

通过 `scripts/build_config.py --target me`（或 `--build-all`）生成的自用配置已自带以下 3 条调试入口（默认固定指向 Windows 移动热点 IP `192.168.137.1`，平时均为关闭状态）：

```powershell
$py = Join-Path $env:LOCALAPPDATA 'iPhoneCapture\venv\Scripts\python.exe'
& $py capture/rule_sync.py qx-snippet
```

包含 3 处最小配置：
1. `[server_local]`：`http=192.168.137.1:18880, tag=PC-Mitmproxy`
2. `[filter_remote]` 顶部：`https://192.168.137.1:18881/filter/capture-scope.list, tag=PC-Lab抓包范围, force-policy=PC-Mitmproxy, enabled=false`（根据电脑当前 `--preset` 自动生成对应 App 域名列表，无需手写 `[filter_local]`）
3. `[rewrite_remote]`：`https://192.168.137.1:18881/rewrite/candidates.conf, tag=PC-Lab候选规则, enabled=false`

> 所有抓包 App 预设统一维护在 [app_presets.yaml](app_presets.yaml)（当前已预置 `zhihu`、`bilibili`、`nhentai`、`wechat`、`maimai`、`ads-sdk`、`all`）。

### 阶段 1：抓包分析 & 热加载试规则（手机 0 改配置）

1. **按目标 App 启动抓包**（例如抓 B 站传 `--preset bilibili`，抓知乎传 `--preset zhihu`）：

```powershell
$py = Join-Path $env:LOCALAPPDATA 'iPhoneCapture\venv\Scripts\python.exe'
& $py capture/lab.py netinfo
& $py capture/launcher.py start --preset bilibili
# 或单独启动抓包批次：
# & $py capture/lab.py start --preset bilibili --batch bilibili-live
```

常用参数：
- `--preset zhihu|bilibili|nhentai|wechat|maimai|ads-sdk|all`：切换目标 App（同时驱动 mitmproxy `--allow-hosts` 与 `/filter/capture-scope.list`）。
- `--wireguard`：备用 WireGuard 模式（UDP `51820`），用于捕获绕过 HTTP 代理或走 UDP/QUIC 的 App；配置保存在 `%LOCALAPPDATA%\iPhoneCapture\ca\wireguard.conf`。
- `--direct`：跳过 Clash 上游，直接按 Windows 路由转发。

2. **手机操作与实时检索**：
   - 在 QX 远程分流里**刷新并打开** `PC-Lab抓包范围`，临时关闭 QX 的 **MitM** 与 **重写**（防双重解密）；
   - 如果是摸底完全未知域名的 App，电脑选 `--preset all`，手机直接把 QX 运行模式临时切到「全部代理 → `PC-Mitmproxy`」；
   - 刷 App 触发广告后检索脱敏实时索引：

```powershell
& $py capture/lab.py recent --seconds 60
& $py capture/lab.py recent --seconds 60 --ads-only
& $py capture/lab.py mark "信息流刷到广告"
```

3. **热加载试规则（无需重启抓包）**：
   - 直接编辑 `%LOCALAPPDATA%\iPhoneCapture\candidate_rules.yaml`，保存后 **1 秒内自动生效**；
   - 也可用历史批次离线回放并用本机 `jq` 交叉验证：

```powershell
& $py capture/lab.py test-rules
```

### 阶段 2：QX 实机验收 & 按 App 合入正式规则

1. **本地 HTTPS 规则热推送服务**（默认 `18881` 端口，零缓存实时订阅）：
   - `/filter/capture-scope.list`：当前 `--preset` 动态抓包分流范围（支持 `?preset=bilibili` 覆盖）。
   - `/rewrite/candidates.conf`：当前启用的候选重写规则。
   - `/rewrite/dev.conf` / `/rewrite/prod.conf`：支持 `?app=zhihu` / `?app=bilibili` 查看对应 App 规则。
   - `/filter/dev.list`：支持 `?app=zhihu` 查看对应 App 分流规则。

2. **手机实机验收**：
   - 抓完后在 QX 关闭 `PC-Lab抓包范围`，重新打开 QX 的 **MitM** 与 **重写**；
   - 打开并刷新 `PC-Lab候选规则` 实机验收。

3. **合入对应 App 正式文件 & 提交前脱敏检查**：

```powershell
& $py capture/rule_sync.py compile                                            # 预览编译结果并校验 jq
& $py capture/rule_sync.py promote --app bilibili --id bilibili-feed-ad --dry-run
& $py capture/rule_sync.py promote --app bilibili --id bilibili-feed-ad        # 写入 rewrite/bilibili.conf
& $py capture/rule_sync.py check-secrets                                      # 发布前敏感信息与禁止文件扫描
```

---

## 历史批次检索与对比

```powershell
& $py capture/lab.py list
& $py capture/lab.py presets
& $py capture/lab.py events
& $py capture/lab.py query <batch> --filter '~d bilibili\.com' --schema
& $py capture/lab.py stop
& $py capture/rule_sync.py serve-stop
```

## 本机数据与安全边界

- 抓包原件（`traffic.mitm`）、实时索引（`live.jsonl`）、事件日志（`events.jsonl`）、热加载规则（`candidate_rules.yaml`）、CA 根证书私钥及本地 HTTPS 证书全部保存在 `%LOCALAPPDATA%\iPhoneCapture`，与公开 Git 仓库物理隔离。
