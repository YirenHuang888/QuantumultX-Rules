# iPhone 无缝抓包与热加载调试

本套工具全部复用 `%LOCALAPPDATA%\iPhoneCapture` 隔离目录与手机已信任的 mitmproxy CA，实现**零导出、零上传、零复制粘贴**的抓包分析与规则迭代。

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

## 两阶段工作流

### 一次性手机端配置（做完永久复用）

运行下方命令按当前局域网/热点 IP 自动生成 Quantumult X 片段，一次性加入手机配置即可：

```powershell
$py = Join-Path $env:LOCALAPPDATA 'iPhoneCapture\venv\Scripts\python.exe'
& $py capture/rule_sync.py qx-snippet
```

包含两处最小改动：
1. `[server_local]` + `[policy]`：指向电脑抓包端口 `18880` 的 `PC-Mitmproxy` 节点与 `PC-Lab` 策略组（平时选 `direct`，调试时切到 `PC-Mitmproxy`）。
2. `[rewrite_remote]`：订阅电脑本地 HTTPS 规则地址（复用手机已信任的 mitmproxy CA，免去 GitHub Raw 缓存延迟）。

### 阶段 1：抓包分析 & 热加载试规则（手机 0 改动）

1. **一键启动抓包**（自动检测本机局域网/热点 IP、同子网放行、Clash Verge `127.0.0.1:7897` 上游、热加载 `candidate_rules.yaml`）：

```powershell
$py = Join-Path $env:LOCALAPPDATA 'iPhoneCapture\venv\Scripts\python.exe'
& $py capture/lab.py netinfo                     # 检查自动检测的 IP、子网与 Clash 端口
& $py capture/lab.py start --batch zhihu-live    # 默认 --preset zhihu（含第三方广告 SDK 域名）
```

常用参数：
- `--preset zhihu|zhihu-core|wechat|maimai|ads-sdk|all`：按 App 切换抓包解密范围预设（`--scope` 可自定义正则覆盖）。
- `--wireguard`：备用 WireGuard 模式（UDP `51820`），用于捕获绕过 HTTP 代理或走 UDP/QUIC 的 App；配置保存在 `%LOCALAPPDATA%\iPhoneCapture\ca\wireguard.conf`。
- `--direct`：跳过 Clash 上游，直接按 Windows 当前路由转发。
- `--client <iPhone_IP>`：可选收紧为仅放行单台手机 IP（省略时自动放行当前同子网私网客户端）。

2. **手机操作与实时检索**：
   - 在 QX 中把 `PC-Lab` 切到 `PC-Mitmproxy`，并临时关闭 QX 的 `MitM` 与 `重写` 避免双重解密冲突。
   - 正常刷 App，看到广告后用一条命令查最近 60 秒的实时脱敏索引（直接读取实时落盘的 `live.jsonl`，无需停止抓包）：

```powershell
& $py capture/lab.py recent --seconds 60
& $py capture/lab.py recent --seconds 60 --ads-only
& $py capture/lab.py recent --seconds 120 --grep adjson
& $py capture/lab.py mark "回答间刷到插入广告"
```

3. **热加载试规则（无需重启抓包）**：
   - 直接编辑 `%LOCALAPPDATA%\iPhoneCapture\candidate_rules.yaml`（支持 `reject-dict`、`reject-200`、`delete-fields`、`filter-array`、`clean-embedded-json`、`jq`），保存后 **1 秒内自动生效**，命中次数和清理条数实时写入 `events.jsonl` 与 `live.jsonl`。
   - 也可以先在历史批次上离线回放并用本机 `jq` 交叉验证与 QX 的 100% 等价性：

```powershell
& $py capture/lab.py test-rules iphone-zhihu-baseline-03
```

### 阶段 2：QX 实机验收 & 同步 GitHub（手机点一下更新）

1. **启动本地 HTTPS 规则热推送服务**（默认 `18881` 端口，使用手机已信任的 CA 自动签发证书）：

```powershell
& $py capture/rule_sync.py serve-start
& $py capture/rule_sync.py serve-status
```

提供以下零缓存实时订阅地址：
- `/rewrite/candidates.conf`：仅包含启用的候选规则（推荐叠加在现有本地配置上验收，零冲突）。
- `/rewrite/dev.conf`：合并 `rewrite/rewrite.conf` 与候选规则。
- `/rewrite/prod.conf`：仅 `rewrite/rewrite.conf`。
- `/filter/dev.list`：`filter/filter.list`。

2. **手机实机验收**：
   - 在 QX 把 `PC-Lab` 切回 `direct`，重新打开 QX 的 `MitM` 与 `重写`。
   - 在 QX `[rewrite_remote]` 点一下「更新远程重写」拉取最新候选规则并实机验证。

3. **合入正式规则 & 提交前脱敏检查**：

```powershell
& $py capture/rule_sync.py compile                                            # 预览编译结果并校验 jq
& $py capture/rule_sync.py promote --id zhihu-next-render-ad --dry-run        # 预览合入 rewrite.conf
& $py capture/rule_sync.py promote --id zhihu-next-render-ad                  # 写入 rewrite/rewrite.conf
& $py capture/rule_sync.py check-secrets                                      # 发布前敏感信息与禁止文件扫描
```

---

## 历史批次检索与对比

原有离线分析命令全部保留且兼容：

```powershell
& $py capture/lab.py list
& $py capture/lab.py presets
& $py capture/lab.py events
& $py capture/lab.py query iphone-zhihu-baseline-03 --filter '~d zhihu\.com & ~u next-render' --schema
& $py capture/lab.py compare zhihu-baseline zhihu-candidate --filter '~d zhihu\.com'
& $py capture/lab.py stop
& $py capture/rule_sync.py serve-stop
```

## 本机数据与安全边界

- 抓包原件（`traffic.mitm`）、实时索引（`live.jsonl`）、事件日志（`events.jsonl`）、热加载规则（`candidate_rules.yaml`）、CA 根证书私钥及本地 HTTPS 证书全部保存在 `%LOCALAPPDATA%\iPhoneCapture`，与公开 Git 仓库物理隔离。
- 提交到 GitHub 前务必运行 `capture/rule_sync.py check-secrets` 与 `git diff --cached`，确保绝不包含抓包原件、Cookie、Token、私钥或节点订阅凭据。
