# Quantumult X 个人规则

本仓库用于维护个人 Quantumult X 去广告与分流规则，核心思路是**按 App 拆分、按需挂载为独立远程订阅**，尽量保持主配置 `*_local` 极简干净，同时**无需往手机 `Scripts` 目录手动复制任何脚本文件**（需 Quantumult X 1.5.3+）。

## 设计理念：按 App 拆分的模块化远程订阅

不把所有规则都集中写死在主配置的 `[filter_local]` 和 `[rewrite_local]` 中，也不堆砌难以排查的黑盒外部去广告合集，而是**按单个 App 维度按需拆分远程链接**，分别挂载到 `[filter_remote]` 与 `[rewrite_remote]`：

- **按需配对，不建空文件**：
  - 需要拦截独立广告域名/HTTPDNS IP 且清洗主站响应体的 App，拆出 `filter/<app>.list` + `rewrite/<app>.conf`（如**知乎**、**nhentai**）；
  - 公共第三方广告 SDK（穿山甲、优量汇、快手、百度等）收口到透明精简的 `filter/ads-sdk.list`，知乎、B 站等所有 App 共用，随时可一键开关；
  - 后续扩展 **B 站** 等新 App 时，按同样规范按需新增对应文件并挂入远程订阅即可。
- **独立管理启停**：在 Quantumult X 中可按单个 App 单独开启或关闭对应的分流/重写订阅，排查问题互不干扰。
- **针对性维护更新**：某个 App 的广告接口变化时，只需修改该 App 对应的远程规则文件并在客户端刷新订阅，无需改动或重新导入整份主配置。
- **主配置保持极简**：`[filter_local]` 仅保留 5 条局域网直连与 `final` 兜底（`geoip, cn, direct` 放在 `[filter_remote]` 最底部 `filter/geoip-cn.list`，防止抢先放行国内 `ip-cidr` 拦截规则）；`[rewrite_local]` 保持为空；`[mitm]` 域名由各 `[rewrite_remote]` 文件顶部自动合并。

配置组织示意：

```ini
[filter_remote]
# 按 App 独立挂载的分流规则 + 精简第三方广告 SDK
https://raw.githubusercontent.com/YirenHuang888/QuantumultX-Rules/main/filter/zhihu.list, tag=知乎分流, force-policy=reject, update-interval=86400, opt-parser=false, enabled=true
https://raw.githubusercontent.com/YirenHuang888/QuantumultX-Rules/main/filter/nhentai.list, tag=nhentai分流, force-policy=reject, update-interval=86400, opt-parser=false, enabled=true
https://raw.githubusercontent.com/YirenHuang888/QuantumultX-Rules/main/filter/ads-sdk.list, tag=第三方广告SDK分流, force-policy=reject, update-interval=86400, opt-parser=false, enabled=true
# 国内直连（域名 + 末尾兜底国内 IP）
https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/0b6897dc17e0c513d25449c935a9694818e32f0c/rule/QuantumultX/China/China.list, tag=国内直连, force-policy=direct, update-interval=86400, opt-parser=false, enabled=true
https://raw.githubusercontent.com/YirenHuang888/QuantumultX-Rules/main/filter/geoip-cn.list, tag=国内IP直连, force-policy=direct, update-interval=86400, opt-parser=false, enabled=true

[rewrite_remote]
# 按 App 独立挂载的重写规则（顶部 hostname 会自动合并进 MITM）
https://raw.githubusercontent.com/YirenHuang888/QuantumultX-Rules/main/rewrite/zhihu.conf, tag=知乎重写, update-interval=86400, opt-parser=false, enabled=true
https://raw.githubusercontent.com/YirenHuang888/QuantumultX-Rules/main/rewrite/nhentai.conf, tag=nhentai重写, update-interval=86400, opt-parser=false, enabled=true
```

## 仓库文件一览

| 文件 | 用途 |
| --- | --- |
| [config.example.conf](config.example.conf) | **完整逐行注释的脱敏远程订阅模板**（补上机场订阅即可直接导入） |
| [filter/zhihu.list](filter/zhihu.list) | 知乎远程分流：拦截 HTTPDNS IPv4/IPv6，防止绕过域名分流与重写 |
| [filter/nhentai.list](filter/nhentai.list) | nhentai 远程分流：拦截右下角浮窗与外链第三方广告联盟域名 |
| [filter/ads-sdk.list](filter/ads-sdk.list) | 精简国内第三方广告 SDK 分流（穿山甲/优量汇/快手/百度等，多 App 共用） |
| [filter/geoip-cn.list](filter/geoip-cn.list) | 国内 IP 兜底直连（置于 `[filter_remote]` 末尾，确保不抢跑上方国内 `ip-cidr` 拦截） |
| [rewrite/zhihu.conf](rewrite/zhihu.conf) | 知乎远程重写（8 条规则：禁 HTTPDNS、SDK 预加载、开屏、推荐流、悬浮窗、热榜、回答间、回答底部） |
| [rewrite/nhentai.conf](rewrite/nhentai.conf) | nhentai 远程重写（2 条规则：阻断 `/api/v2/zones/(i\|h\|pu)` 弹窗源头 + 清空 `/api/v2/zones` 横幅 HTML） |
| [scripts/zhihu.js](scripts/zhihu.js) | 知乎大响应体（~430 KB 首页推荐流与悬浮层）远程脚本，由 `rewrite/zhihu.conf` 通过 HTTPS URL 自动拉取缓存 |
| [scripts/sources.json](scripts/sources.json) | 上游国内直连规则（`China.list`）的固定提交与 SHA-256 校验值 |
| [scripts/build_config.py](scripts/build_config.py) | 结合仓库外私有底稿生成极简远程订阅版（`--mode remote`）或全离线打包版（`--mode local`） |
| [capture/README.md](capture/README.md) | iPhone 无缝抓包、动态 App 抓包范围订阅、热加载试规则与本地 HTTPS 验收 |

---

## 一、直接使用带注释的模板（适合分享或从零配置）

直接查看或下载 [config.example.conf](config.example.conf)：
- 所有区域与每一条规则均已附带中文用途注释；
- 导入 Quantumult X 后，在 `[server_remote]` 填入自己的节点订阅，更新全部远程资源并生成信任 MITM 证书即可。

---

## 二、通过脚本生成私有配置

私有底稿（含节点订阅与 MITM 证书）及生成结果始终放在公开仓库外（如 `../fack-ads-private/local-first/`）：

```powershell
# 1) 自用极简版（附带固定热点 IP 192.168.137.1 的 PC-Lab 抓包调试入口，默认关闭）
python scripts/build_config.py --mode remote --include-lab `
  --base ../fack-ads-private/local-first/base.private.conf `
  --output ../fack-ads-private/local-first/config.clean.conf

# 2) 从零部署 / 分享给第二台手机的极简版（去掉旧证书与调试入口）
python scripts/build_config.py --mode remote --fresh-certificate `
  --base ../fack-ads-private/local-first/base.private.conf `
  --output ../fack-ads-private/local-first/config.clean.share.conf

# 3) 如需完全离线打包版（将个人规则与国内直连快照全部内嵌），可使用 --mode local
python scripts/build_config.py --mode local `
  --base ../fack-ads-private/local-first/base.private.conf `
  --cache ../fack-ads-private/upstream-20261202 `
  --output ../fack-ads-private/local-first/config.phone.conf
```

---

## 三、从零开始在手机上配齐（3 步）

> 无需往手机 `Scripts` 目录拷任何本地脚本文件：小响应体接口走原生 `reject` / `reject-dict` / `jsonjq-response-body`，知乎首页 430 KB 推荐流与悬浮层通过远程 HTTPS URL 自动拉取 [scripts/zhihu.js](scripts/zhihu.js)。

1. **导入配置**：在 Quantumult X 点右下角风车 →「配置文件」→ 先导出当前配置作备份 → 再点「导入配置」选择配置文件。
2. **拉取远程规则与信任证书**：
   - 点「更新全部节点资源 / 远程分流 / 远程重写」，QX 会自动拉取远程规则与脚本；
   - 新设备请在「MITM」中生成并安装本机证书，再到 iOS「设置 → 通用 → 关于本机 → 证书信任设置」开启完全信任。
3. **打开开关验收**：确认 Quantumult X 主界面的 **「重写」** 和 **「MitM」** 开关均已开启，杀掉目标 App 后台重开验收。

---

## 四、私下分享与安全边界

- 给第二台手机分享时，只分享 `--fresh-certificate` 生成的配置（已清除个人 MITM 证书与口令）；对外分享请使用脱敏后的 [config.example.conf](config.example.conf)（不含机场订阅）。
- 节点订阅链接、密码、证书、口令与抓包原件均严格保存在仓库外；每次提交前运行脱敏检查：

```powershell
& "$env:LOCALAPPDATA\iPhoneCapture\venv\Scripts\python.exe" capture/rule_sync.py check-secrets
git diff --cached --stat
```

## 上游归属

固定版本国内直连分流来自 [blackmatrix7/ios_rule_script](https://github.com/blackmatrix7/ios_rule_script)（锁定提交与哈希见 [scripts/sources.json](scripts/sources.json)）；知乎脚本 [scripts/zhihu.js](scripts/zhihu.js) 许可见 [scripts/LICENSE.app2smile.txt](scripts/LICENSE.app2smile.txt)。
